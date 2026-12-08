using Santalla.Core.Config;
using Santalla.Core.Models;
using Santalla.Engine.Hashing;

namespace Santalla.Engine.ClamAv;

/// <summary>Motor de firmas ClamAV vía clamd. Si clamd no responde, el motor queda no disponible.</summary>
public sealed class ClamAvEngine : PerFileEngine
{
    private readonly ClamdClient _client;
    private readonly ClamAvSettings _settings;
    private string _version = "unavailable";
    private DateTime _lastProbe = DateTime.MinValue;
    private bool _available;

    public ClamAvEngine(ClamAvSettings settings)
    {
        _settings = settings;
        _client = new ClamdClient(settings.Host, settings.Port, TimeSpan.FromSeconds(settings.TimeoutSeconds));
    }

    private static readonly string WindowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows) + Path.DirectorySeparatorChar;

    public override string Name => "ClamAV";
    protected override int Parallelism => 4;

    public override bool IsAvailable
    {
        get
        {
            Probe();
            return _available;
        }
    }

    public override string ContentVersion
    {
        get
        {
            Probe();
            return _version;
        }
    }

    public ClamdClient Client => _client;

    /// <summary>Comprueba clamd como mucho cada 30 s (evita penalizar análisis si está caído).</summary>
    public void Probe(bool force = false)
    {
        if (!_settings.Enabled) { _available = false; return; }
        if (!force && DateTime.UtcNow - _lastProbe < TimeSpan.FromSeconds(30)) return;
        _lastProbe = DateTime.UtcNow;
        // Task.Run: la sonda puede llamarse desde el hilo de interfaz (GUI) y no debe capturar su contexto.
        _available = Task.Run(() => _client.PingAsync()).GetAwaiter().GetResult();
        if (_available)
        {
            try
            {
                // "ClamAV 1.5.5/28204/fecha" → la versión de daily identifica las firmas cargadas.
                var v = Task.Run(() => _client.VersionAsync()).GetAwaiter().GetResult();
                var parts = v.Split('/');
                _version = parts.Length >= 2 ? $"{parts[0].Replace("ClamAV ", "")}/{parts[1]}" : v;
            }
            catch (Exception)
            {
                _version = "unknown";
            }
        }
    }

    protected override IReadOnlyList<Finding> Analyze(ScanTarget t, CancellationToken ct)
    {
        if (!_available) return [];
        // ClamAV tarda ~0,4 s por PE grande (desempaquetado profundo). Los archivos de Windows firmados por el
        // catálogo del sistema (protegidos por WRP) se omiten aquí; el resto de motores sí los analiza.
        if (_settings.SkipWindowsCatalogSigned && t.ContainerPath is null &&
            t.PhysicalPath.StartsWith(WindowsDir, StringComparison.OrdinalIgnoreCase) &&
            Heuristics.DigitalSignatureEngine.Verify(t.PhysicalPath) is (0, "catalog"))
            return [];
        if (t.Hashes.Size > _settings.MaxStreamBytes)
            return [Incomplete(Name, $"tamaño {t.Hashes.Size} supera el límite de streaming de clamd")];

        using var fs = FileHasher.OpenShared(t.PhysicalPath);
        ClamdScanResult r;
        try
        {
            r = _client.ScanStreamAsync(fs, ct).GetAwaiter().GetResult();
        }
        catch (Exception ex) when (ex is System.Net.Sockets.SocketException or TimeoutException or OperationCanceledException && !ct.IsCancellationRequested)
        {
            _available = false;
            return [Incomplete(Name, "clamd no responde: " + ex.Message)];
        }

        if (r.Error is not null) return [Incomplete(Name, r.Error)];
        if (!r.Infected) return [];
        var pua = r.Signature!.StartsWith("PUA.", StringComparison.OrdinalIgnoreCase);
        var test = r.Signature.Contains("Test-Signature", StringComparison.OrdinalIgnoreCase) || r.Signature.Contains("Test.File", StringComparison.OrdinalIgnoreCase);
        return
        [
            new Finding
            {
                Engine = Name,
                Category = FindingCategory.ClamAv,
                RuleId = "clamav:" + r.Signature,
                // El peso definitivo lo aplica el RiskScorer según ScoringPolicy (PUA vs malware).
                Weight = pua ? 45 : 90,
                Confidence = pua ? 0.8 : 0.95,
                ThreatName = r.Signature,
                Description = test ? "Archivo de prueba antivirus" : pua ? "Aplicación potencialmente no deseada" : "Firma ClamAV",
            },
        ];
    }
}
