using Santalla.Core.Abstractions;
using Santalla.Core.Config;
using Santalla.Core.Models;
using Santalla.Data;
using Santalla.Intel.Http;
using Santalla.Intel.Secrets;

namespace Santalla.Intel.VirusTotal;

public sealed record VirusTotalStatus(bool Enabled, bool KeyConfigured, string MaskedKey, int UsedToday, int DailyQuota, long Pending, string? LastError);

/// <summary>
/// Proveedor de reputación VirusTotal: caché local → cuota → API → persistencia → cola de pendientes.
/// Los resultados de VT son una señal de puntuación; nunca se convierten directamente en firmas.
/// </summary>
public sealed class VirusTotalProvider : IReputationProvider
{
    private readonly VirusTotalSettings _settings;
    private readonly IntelStore _store;
    private readonly SecretStore _secrets;
    private readonly ISantallaLog _log;
    private readonly RateLimiter _limiter;
    private readonly VirusTotalClient _client;
    private string? _lastError;

    public VirusTotalProvider(VirusTotalSettings settings, IntelStore store, SecretStore secrets, ISantallaLog log, HttpClient? http = null)
    {
        _settings = settings;
        _store = store;
        _secrets = secrets;
        _log = log;
        _limiter = new RateLimiter(store, VirusTotalClient.SourceName, settings.RequestsPerMinute, settings.RequestsPerDay);
        _client = new VirusTotalClient(http ?? HttpHelper.CreateClient(), () => _secrets.Get(SecretStore.VirusTotalKey), settings.BaseUrl);
    }

    public string Name => VirusTotalClient.SourceName;
    public bool IsConfigured => _settings.Enabled && !_settings.LicenseBlocked && _secrets.Has(SecretStore.VirusTotalKey);
    public VirusTotalClient Client => _client;

    public VirusTotalStatus Status() => new(
        _settings.Enabled, _secrets.Has(SecretStore.VirusTotalKey), SecretStore.Mask(_secrets.Get(SecretStore.VirusTotalKey)),
        _limiter.UsedToday, _settings.RequestsPerDay, _store.CountPending(Name), _lastError);

    public async Task<ReputationReport?> LookupHashAsync(string sha256, CancellationToken ct)
    {
        sha256 = Core.Validation.NormalizeSha256(sha256) ?? throw new ArgumentException("SHA-256 inválido", nameof(sha256));
        var cached = _store.GetReport(sha256, Name);
        if (cached is not null) return cached;
        if (!IsConfigured) return null;

        if (!await _limiter.TryAcquireAsync(TimeSpan.FromSeconds(70), ct))
        {
            _store.EnqueueLookup(sha256, Name, "cuota agotada");
            return _store.GetReport(sha256, Name, includeExpired: true);
        }

        try
        {
            var report = await _client.GetFileReportAsync(sha256, ct);
            _store.SaveReport(report, Ttl(report));
            _store.DequeueLookup(sha256, Name);
            _lastError = null;
            return report;
        }
        catch (ApiException ex)
        {
            _lastError = ex.Message;
            _store.LogError(Name, ex.Message);
            if (ex.Transient) _store.EnqueueLookup(sha256, Name, ex.Message);
            else _log.Warn($"VirusTotal: {ex.Message}");
            // Sin red/cuota: se usa el último informe conocido aunque haya caducado.
            return _store.GetReport(sha256, Name, includeExpired: true);
        }
    }

    /// <summary>Procesa la cola de consultas pendientes respetando la cuota.</summary>
    public async Task<int> ProcessPendingAsync(int max, CancellationToken ct)
    {
        var done = 0;
        foreach (var sha in _store.PendingLookups(Name, max))
        {
            if (_limiter.RemainingToday == 0) break;
            var r = await LookupHashAsync(sha, ct);
            if (r is not null && r.RetrievedAt > DateTimeOffset.UtcNow.AddMinutes(-5)) done++;
        }
        return done;
    }

    /// <summary>Caducidad según riesgo: los resultados maliciosos cambian poco, los limpios/desconocidos sí.</summary>
    private TimeSpan Ttl(ReputationReport r) => r switch
    {
        { Malicious: > 0 } when r.Malicious >= 5 => TimeSpan.FromDays(_settings.CacheDaysMalicious),
        { Malicious: > 0 } or { Suspicious: > 0 } => TimeSpan.FromDays(_settings.CacheDaysSuspicious),
        _ => TimeSpan.FromDays(_settings.CacheDaysClean),
    };

    public IReadOnlyList<Finding> Interpret(ReputationReport r, ScoringPolicy policy)
    {
        if (!r.Found) return [];
        var list = new List<Finding>();
        var top = r.ThreatLabel ?? r.EngineDetections.Values.FirstOrDefault();

        if (r.Malicious >= policy.VirusTotalMaliciousEngines)
        {
            list.Add(new Finding
            {
                Engine = Name,
                Category = FindingCategory.Reputation,
                RuleId = "vt.malicious",
                Weight = Math.Min(100, 70 + r.Malicious),
                ThreatName = top,
                Description = $"{r.Malicious}/{r.EnginesTotal} motores lo detectan",
                Evidence = string.Join("; ", r.EngineDetections.Take(5).Select(kv => $"{kv.Key}: {kv.Value}")),
            });
        }
        else if (r.Malicious > 0 || r.Suspicious > 0)
        {
            // Pocas detecciones: posible falso positivo; aporte limitado.
            list.Add(new Finding
            {
                Engine = Name,
                Category = FindingCategory.Reputation,
                RuleId = "vt.low_detection",
                Weight = Math.Min(policy.VirusTotalLowDetectionCap, r.Malicious * policy.VirusTotalPointsPerEngine + r.Suspicious * 3),
                Confidence = 0.9,
                ThreatName = top,
                Description = $"{r.Malicious} detecciones y {r.Suspicious} sospechosos de {r.EnginesTotal} motores",
                Evidence = string.Join("; ", r.EngineDetections.Take(5).Select(kv => $"{kv.Key}: {kv.Value}")),
            });
        }
        else if (r.EnginesTotal >= policy.VirusTotalMinEnginesForClean && (r.Reputation ?? 0) >= 0
                 && r.FirstSubmissionDate is { } first && first < DateTimeOffset.UtcNow.AddDays(-90))
        {
            // Limpio por sí solo NO basta: se exige antigüedad (>90 días sin detecciones) y reputación no negativa.
            list.Add(new Finding
            {
                Engine = Name,
                Category = FindingCategory.Reputation,
                RuleId = "vt.clean_established",
                Weight = policy.ReputationCleanBonus,
                Description = $"Sin detecciones en {r.EnginesTotal} motores, conocido desde {first:yyyy-MM-dd}",
            });
        }

        if (r.Reputation is < -10)
            list.Add(new Finding
            {
                Engine = Name,
                Category = FindingCategory.Reputation,
                RuleId = "vt.community_negative",
                Weight = 10,
                Description = $"Reputación comunitaria negativa ({r.Reputation})",
            });
        return list;
    }
}
