using System.Collections.Concurrent;
using Santalla.Core.Config;
using Santalla.Core.Models;
using Santalla.Engine;
using Santalla.Host;

namespace Santalla.Protection;

public sealed record OpResult(bool Ok, string Message)
{
    /// <summary>Rechazada por falta de privilegios: la interfaz puede ofrecer reiniciarse como administrador.</summary>
    public bool NeedsElevation { get; init; }

    public static OpResult Fail(string message) => new(false, message);
    public static OpResult Done(string message) => new(true, message);
}

public sealed record ScanSummaryInfo(int Files, int Malicious, int Suspicious, int Unknown, int Errors, double Seconds, bool Cancelled);

/// <summary>Estado de un análisis en curso. <see cref="Results"/> son los resultados nuevos desde el índice pedido.</summary>
public sealed record ScanJobStatus(long JobId, bool Done, int FilesScanned, int Detections, string? CurrentFile,
    IReadOnlyList<ScanResult> Results, int NextIndex, ScanSummaryInfo? Summary, string? Error);

/// <summary>Cambios de configuración que pueden pedir la GUI o la CLI (solo los campos no nulos).</summary>
public sealed record SettingsPatch
{
    public ThreatAction? OnMalicious { get; init; }
    public ThreatAction? OnSuspicious { get; init; }
    public int? MaliciousThreshold { get; init; }
    public int? SuspiciousThreshold { get; init; }
    public int? VirusTotalMaliciousEngines { get; init; }
    public bool? VirusTotalEnabled { get; init; }
    public bool? ClamAvEnabled { get; init; }
    public UsageProfile? Profile { get; init; }
    public List<string>? UserOptIn { get; init; }
    public string? UpdateChannel { get; init; }
    public string? UpdatePublicKeyPem { get; init; }

    /// <summary>Valida y aplica sobre la configuración viva; null si es correcto, si no el motivo.</summary>
    public string? ApplyTo(SantallaSettings s)
    {
        var mal = MaliciousThreshold ?? s.Scoring.MaliciousThreshold;
        var sus = SuspiciousThreshold ?? s.Scoring.SuspiciousThreshold;
        if (mal is < 1 or > 100 || sus is < 1 or > 100 || sus >= mal) return "Umbrales no válidos (1–100, sospechoso < malicioso)";
        if (VirusTotalMaliciousEngines is < 1) return "Número de motores de VirusTotal no válido";
        if (UserOptIn?.Any(id => FeedLicensing.Catalog.All(f => f.Id != id)) == true) return "Fuente desconocida en la lista de activación";
        if (UpdatePublicKeyPem is { Length: > 0 } pem)
        {
            try { using var k = System.Security.Cryptography.ECDsa.Create(); k.ImportFromPem(pem); }
            catch (Exception ex) when (ex is ArgumentException or System.Security.Cryptography.CryptographicException) { return "Clave pública PEM no válida"; }
        }
        if (OnMalicious is { } om) s.Actions.OnMalicious = om;
        if (OnSuspicious is { } os) s.Actions.OnSuspicious = os;
        (s.Scoring.MaliciousThreshold, s.Scoring.SuspiciousThreshold) = (mal, sus);
        if (VirusTotalMaliciousEngines is { } vte) s.Scoring.VirusTotalMaliciousEngines = vte;
        if (VirusTotalEnabled is { } vt) s.VirusTotal.Enabled = vt;
        if (ClamAvEnabled is { } clam) s.ClamAv.Enabled = clam;
        if (Profile is { } p) s.Licensing.Profile = p;
        if (UserOptIn is { } opt) s.Licensing.UserOptIn = opt.Distinct().ToList();
        if (UpdateChannel is not null) s.Updates.Channel = UpdateChannel.Length == 0 ? null : UpdateChannel;
        if (UpdatePublicKeyPem is { Length: > 0 }) s.Updates.PublicKeyPem = UpdatePublicKeyPem;
        s.ApplyLicensing();
        return null;
    }

    public override string ToString() =>
        string.Join(" ", new (string, object?)[]
        {
            ("onMalicious", OnMalicious), ("onSuspicious", OnSuspicious), ("mal", MaliciousThreshold), ("sus", SuspiciousThreshold),
            ("vtEngines", VirusTotalMaliciousEngines), ("vt", VirusTotalEnabled), ("clamav", ClamAvEnabled), ("profile", Profile),
            ("optIn", UserOptIn is null ? null : string.Join(",", UserOptIn)), ("channel", UpdateChannel),
            ("publicKey", UpdatePublicKeyPem is null ? null : "nueva"),
        }.Where(x => x.Item2 is not null).Select(x => $"{x.Item1}={x.Item2}"));
}

/// <summary>
/// Operaciones que modifican el estado protegido. Con el servicio instalado las ejecuta el servicio (único escritor,
/// con comprobación de identidad); sin él, la propia instancia (modo independiente: desarrollo, laboratorio).
/// </summary>
public interface ISantallaBackend
{
    /// <summary>True si las operaciones las ejecuta el servicio.</summary>
    bool IsService { get; }
    Task<long> StartScanAsync(ScanKind kind, IReadOnlyList<string>? paths, bool useReputation, bool useCache = true);
    Task<ScanJobStatus?> PollScanAsync(long jobId, int since);
    Task CancelScanAsync(long jobId);
    Task<OpResult> QuarantineAsync(string path, string sha256, string reason, string? threatName);
    Task<IReadOnlyList<QuarantineEntry>> QuarantineListAsync();
    Task<OpResult> RestoreAsync(long id, string? alternatePath, bool whitelist);
    Task<OpResult> DeleteQuarantineAsync(long id);
    Task<OpResult> VerifyQuarantineAsync();
    Task<OpResult> WhitelistAsync(string sha256, string reason, bool add);
    Task<OpResult> ExclusionAsync(string path, bool add);
    Task<OpResult> UpdateSettingsAsync(SettingsPatch patch);
    /// <summary>Guarda (o borra con null) una credencial de API; el valor nunca se registra.</summary>
    Task<OpResult> SetSecretAsync(string name, string? value);
    Task<OpResult> RunFeedsAsync(bool force);
    Task<OpResult> ClamAvUpdateAsync();
    Task<OpResult> CheckUpdatesAsync();
    Task<OpResult> ApplyPackageAsync(string packagePath);
    Task<OpResult> RollbackAsync();
    /// <summary>Marca como revisadas las alertas abiertas (requiere administrador con el servicio).</summary>
    Task<OpResult> CloseAlertsAsync(string? pathPrefix = null);
}

/// <summary>Análisis en segundo plano con resultados consultables por sondeo (lo usan el servicio y el modo local).</summary>
public sealed class ScanJobManager
{
    private const int MaxResults = 5000;
    private readonly ConcurrentDictionary<long, Job> _jobs = new();
    private long _next;

    private sealed class Job
    {
        public readonly List<ScanResult> Results = [];
        public readonly CancellationTokenSource Cts = new();
        public volatile ScanProgress? Progress;
        public ScanSummaryInfo? Summary;
        public string? Error;
        public bool Done;
        public DateTime FinishedAt;
        public IDisposable? Owner;
    }

    /// <summary>Resultados que interesan al usuario: amenazas y ejecutables desconocidos (no los seguros).</summary>
    public static bool Reportable(ScanResult r) =>
        r.Assessment.Verdict >= Verdict.Suspicious || (r.Assessment.Verdict == Verdict.Unknown && r.Target.ContainerPath is null);

    /// <summary><paramref name="owner"/> se libera al terminar (p. ej. la identidad del usuario que pidió el análisis).</summary>
    public long Start(SantallaRuntime rt, ScanKind kind, IReadOnlyList<string> paths, bool useReputation, Func<string, bool>? include = null, IDisposable? owner = null, bool useCache = true)
    {
        Cleanup();
        var id = Interlocked.Increment(ref _next);
        var job = new Job { Owner = owner };
        _jobs[id] = job;
        var request = new ScanRequest
        {
            Kind = kind,
            Paths = paths,
            UseReputation = useReputation,
            UseCache = useCache,
            Include = include,
            OnResult = r =>
            {
                if (!Reportable(r)) return;
                lock (job.Results) if (job.Results.Count < MaxResults) job.Results.Add(r);
            },
        };
        var progress = new Progress<ScanProgress>(p => job.Progress = p);
        _ = Task.Run(async () =>
        {
            try
            {
                var s = await rt.Scanner.ScanAsync(request, progress, job.Cts.Token).ConfigureAwait(false);
                job.Summary = new ScanSummaryInfo(s.FilesScanned,
                    s.Detections.Count(d => d.Assessment.Verdict == Verdict.Malicious),
                    s.Detections.Count(d => d.Assessment.Verdict == Verdict.Suspicious),
                    s.Unknown, s.Errors, (s.Finished - s.Started).TotalSeconds, s.Cancelled);
            }
            catch (Exception ex)
            {
                job.Error = ex.Message;
                rt.Log.Error($"Análisis #{id} falló", ex);
            }
            finally
            {
                job.Done = true;
                job.FinishedAt = DateTime.UtcNow;
                job.Owner?.Dispose();
            }
        });
        return id;
    }

    public ScanJobStatus? Poll(long id, int since, int max = 200)
    {
        if (!_jobs.TryGetValue(id, out var job)) return null;
        List<ScanResult> page;
        lock (job.Results) page = job.Results.Skip(Math.Max(0, since)).Take(max).ToList();
        var p = job.Progress;
        var done = job.Done && since + page.Count >= job.Results.Count;
        return new ScanJobStatus(id, done, p?.FilesScanned ?? 0, p?.Detections ?? 0, p?.CurrentFile, page, Math.Max(0, since) + page.Count,
            done ? job.Summary : null, job.Error);
    }

    public void Cancel(long id)
    {
        if (_jobs.TryGetValue(id, out var job)) job.Cts.Cancel();
    }

    private void Cleanup()
    {
        foreach (var (id, job) in _jobs)
            if (job.Done && DateTime.UtcNow - job.FinishedAt > TimeSpan.FromHours(1)) _jobs.TryRemove(id, out _);
    }
}

/// <summary>Modo independiente (sin servicio): la propia instancia hace los cambios.</summary>
public sealed class LocalBackend(SantallaRuntime rt) : ISantallaBackend
{
    private readonly ScanJobManager _jobs = new();

    public bool IsService => false;

    public Task<long> StartScanAsync(ScanKind kind, IReadOnlyList<string>? paths, bool useReputation, bool useCache = true) =>
        Task.FromResult(_jobs.Start(rt, kind, ResolvePaths(kind, paths), useReputation, useCache: useCache));

    public static IReadOnlyList<string> ResolvePaths(ScanKind kind, IReadOnlyList<string>? paths) => kind switch
    {
        ScanKind.Quick => ScanLocations.QuickScan(),
        ScanKind.Full => ScanLocations.FullScan(),
        _ => paths ?? [],
    };

    public Task<ScanJobStatus?> PollScanAsync(long jobId, int since) => Task.FromResult(_jobs.Poll(jobId, since));

    public Task CancelScanAsync(long jobId)
    {
        _jobs.Cancel(jobId);
        return Task.CompletedTask;
    }

    public Task<OpResult> QuarantineAsync(string path, string sha256, string reason, string? threatName) =>
        Run(() => Operations.Quarantine(rt, path, sha256, reason, threatName));

    public Task<IReadOnlyList<QuarantineEntry>> QuarantineListAsync() => Task.FromResult(rt.Quarantine.List());

    public Task<OpResult> RestoreAsync(long id, string? alternatePath, bool whitelist) => Run(() => Operations.Restore(rt, id, alternatePath, whitelist));
    public Task<OpResult> DeleteQuarantineAsync(long id) => Run(() => Operations.Delete(rt, id));
    public Task<OpResult> VerifyQuarantineAsync() => Run(() => Operations.Verify(rt));
    public Task<OpResult> WhitelistAsync(string sha256, string reason, bool add) => Run(() => Operations.Whitelist(rt, sha256, reason, add));
    public Task<OpResult> ExclusionAsync(string path, bool add) => Run(() => Operations.Exclusion(rt, path, add));
    public Task<OpResult> UpdateSettingsAsync(SettingsPatch patch) => Run(() => Operations.UpdateSettings(rt, patch));
    public Task<OpResult> SetSecretAsync(string name, string? value) => Run(() => Operations.SetSecret(rt, name, value));
    public Task<OpResult> RunFeedsAsync(bool force) => Operations.RunFeedsAsync(rt, force, CancellationToken.None);
    public Task<OpResult> ClamAvUpdateAsync() => Operations.ClamAvUpdateAsync(rt, CancellationToken.None);
    public Task<OpResult> CheckUpdatesAsync() => Operations.CheckUpdatesAsync(rt, CancellationToken.None);
    public Task<OpResult> ApplyPackageAsync(string packagePath) => Operations.ApplyPackageAsync(rt, packagePath, CancellationToken.None);
    public Task<OpResult> RollbackAsync() => Run(() => Operations.Rollback(rt));
    public Task<OpResult> CloseAlertsAsync(string? pathPrefix = null) => Run(() => Operations.CloseAlerts(rt, Environment.UserName, pathPrefix));

    private static Task<OpResult> Run(Func<OpResult> op) => Task.Run(op);
}

/// <summary>Implementación común de las operaciones: la usan el modo local y el servicio.</summary>
public static class Operations
{
    public static OpResult Quarantine(SantallaRuntime rt, string path, string sha256, string reason, string? threatName)
    {
        try
        {
            var q = rt.Quarantine.Isolate(path, sha256, reason, threatName);
            rt.Db.Operational.ResolveIncidents(sha256, "Quarantine", "Quarantined");
            return OpResult.Done($"En cuarentena (#{q.Id})");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            return OpResult.Fail(ex.Message);
        }
    }

    public static OpResult Restore(SantallaRuntime rt, long id, string? alternatePath, bool whitelist)
    {
        try
        {
            var sha = rt.Quarantine.List().FirstOrDefault(q => q.Id == id)?.Sha256;
            var path = rt.Quarantine.Restore(id, alternatePath);
            if (whitelist && sha is not null)
            {
                rt.Db.Operational.AddWhitelist(sha, "restaurado desde cuarentena por el usuario");
                rt.Log.Audit("WHITELIST_ADD", $"{sha} (restauración #{id})");
            }
            return OpResult.Done(path);
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or KeyNotFoundException
                                       or System.Security.Cryptography.CryptographicException or UnauthorizedAccessException)
        {
            return OpResult.Fail(ex.Message);
        }
    }

    public static OpResult Delete(SantallaRuntime rt, long id)
    {
        try
        {
            rt.Quarantine.DeletePermanently(id);
            return OpResult.Done($"Elemento #{id} eliminado definitivamente");
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or KeyNotFoundException or UnauthorizedAccessException)
        {
            return OpResult.Fail(ex.Message);
        }
    }

    public static OpResult Verify(SantallaRuntime rt)
    {
        var results = rt.Quarantine.Verify();
        var bad = results.Where(r => !r.Ok).ToList();
        return bad.Count == 0
            ? OpResult.Done($"{results.Count} elementos verificados correctamente.")
            : OpResult.Fail(string.Join("\n", bad.Select(b => $"#{b.Id}: {b.Detail}")));
    }

    public static OpResult Whitelist(SantallaRuntime rt, string sha256, string reason, bool add)
    {
        if (!Core.Validation.IsSha256(sha256)) return OpResult.Fail("SHA-256 no válido");
        if (add) rt.Db.Operational.AddWhitelist(sha256.ToLowerInvariant(), Core.Validation.Clip(reason, 300) ?? "");
        else rt.Db.Operational.RemoveWhitelist(sha256.ToLowerInvariant());
        rt.Log.Audit(add ? "WHITELIST_ADD" : "WHITELIST_REMOVE", $"{sha256} {Core.Validation.Clip(reason, 200)}");
        return OpResult.Done(add ? "Añadido a la lista blanca" : "Retirado de la lista blanca");
    }

    public static OpResult Exclusion(SantallaRuntime rt, string path, bool add)
    {
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path)) return OpResult.Fail("La exclusión debe ser una ruta absoluta");
        var full = Path.GetFullPath(path).TrimEnd('\\');
        if (full.Length <= 3) return OpResult.Fail("No se puede excluir una unidad completa");
        var list = rt.Settings.Exclusions;
        if (add && !list.Contains(full, StringComparer.OrdinalIgnoreCase)) list.Add(full);
        if (!add) list.RemoveAll(e => e.TrimEnd('\\').Equals(full, StringComparison.OrdinalIgnoreCase));
        rt.SaveSettings();
        rt.Log.Audit(add ? "EXCLUSION_ADD" : "EXCLUSION_REMOVE", full);
        return OpResult.Done(add ? "Exclusión añadida" : "Exclusión retirada");
    }

    public static OpResult UpdateSettings(SantallaRuntime rt, SettingsPatch patch)
    {
        if (patch.ApplyTo(rt.Settings) is { } error) return OpResult.Fail(error);
        rt.SaveSettings();
        rt.Log.Audit("SETTINGS_SAVED", patch.ToString());
        return OpResult.Done("Configuración guardada");
    }

    public static readonly string[] SecretNames = [Intel.Secrets.SecretStore.VirusTotalKey, Intel.Secrets.SecretStore.AbuseChKey];

    public static OpResult SetSecret(SantallaRuntime rt, string name, string? value)
    {
        if (!SecretNames.Contains(name)) return OpResult.Fail("Credencial desconocida");
        if (value is null)
        {
            rt.Secrets.Remove(name);
            rt.Log.Audit("SECRET_CLEARED", name);
            return OpResult.Done("Credencial eliminada");
        }
        value = value.Trim();
        if (value.Length is < 16 or > 200 || value.Any(c => !char.IsLetterOrDigit(c) && c != '-' && c != '_'))
            return OpResult.Fail("La clave no tiene un formato válido");
        rt.Secrets.Set(name, value);
        rt.Log.Audit("SECRET_SET", $"{name} {Intel.Secrets.SecretStore.Mask(value)}");
        return OpResult.Done("Credencial guardada (cifrada con DPAPI)");
    }

    public static async Task<OpResult> RunFeedsAsync(SantallaRuntime rt, bool force, CancellationToken ct)
    {
        var r = await rt.Feeds.RunDueAsync(force, only: null, ct).ConfigureAwait(false);
        return new OpResult(r.All(x => x.Result.Ok),
            r.Count == 0 ? "Todo al día" : string.Join("; ", r.Select(x => $"{x.Feed}: {(x.Result.Ok ? "ok" : x.Result.Message)}")));
    }

    public static async Task<OpResult> ClamAvUpdateAsync(SantallaRuntime rt, CancellationToken ct)
    {
        if (rt.Settings.ClamAv.OfficialLicenseBlocked) return OpResult.Fail("Las bases oficiales de ClamAV no están activadas en el perfil de uso de este equipo");
        var (ok, output) = await rt.ClamAvManager.UpdateSignaturesAsync(false, ct).ConfigureAwait(false);
        return new OpResult(ok, Core.Validation.Clip(output, 3000) ?? "");
    }

    public static async Task<OpResult> CheckUpdatesAsync(SantallaRuntime rt, CancellationToken ct)
    {
        try
        {
            var r = await rt.Updater.CheckAndApplyAsync(ct).ConfigureAwait(false);
            return new OpResult(r.Success, r.Message);
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or HttpRequestException or System.Text.Json.JsonException)
        {
            return OpResult.Fail("Actualización: " + ex.Message);
        }
    }

    public static async Task<OpResult> ApplyPackageAsync(SantallaRuntime rt, string packagePath, CancellationToken ct)
    {
        try
        {
            var r = await rt.Updater.ApplyPackageAsync(packagePath, false, ct).ConfigureAwait(false);
            return new OpResult(r.Success, r.Message);
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or System.IO.InvalidDataException or System.Text.Json.JsonException)
        {
            return OpResult.Fail(ex.Message);
        }
    }

    public static OpResult CloseAlerts(SantallaRuntime rt, string reviewer, string? pathPrefix = null)
    {
        if (pathPrefix is not null && !Path.IsPathFullyQualified(pathPrefix)) return OpResult.Fail("El prefijo debe ser una ruta absoluta");
        var n = rt.Db.Operational.CloseOpenAlerts(reviewer, pathPrefix);
        rt.Log.Audit("ALERTS_CLOSED", $"{n} alertas revisadas por {reviewer}{(pathPrefix is null ? "" : $" (ruta {pathPrefix})")}");
        return OpResult.Done($"{n} alerta(s) marcadas como revisadas");
    }

    public static OpResult Rollback(SantallaRuntime rt)
    {
        var r = rt.Updater.Rollback();
        return new OpResult(r.Success, r.Message);
    }
}

/// <summary>Cómo se conectan la GUI y la CLI a los datos según haya servicio instalado o no.</summary>
public static class ClientRuntime
{
    public static (SantallaRuntime Runtime, ISantallaBackend Backend) Create()
    {
        // Un directorio explícito (laboratorio, Manager, pruebas) siempre es independiente.
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("SANTALLA_HOME")) && ServiceBackend.ServiceInstalled())
        {
            var rt = new SantallaRuntime(SantallaPaths.Installed(), RuntimeMode.Client);
            return (rt, new ServiceBackend());
        }
        var local = new SantallaRuntime(SantallaPaths.Default(), RuntimeMode.Standalone);
        return (local, new LocalBackend(local));
    }
}
