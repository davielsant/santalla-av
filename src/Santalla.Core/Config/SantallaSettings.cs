using System.Text.Json;
using System.Text.Json.Serialization;
using Santalla.Core.Models;

namespace Santalla.Core.Config;

/// <summary>Configuración persistida en <c>settings.json</c> del directorio de datos.</summary>
public sealed class SantallaSettings
{
    public ScoringPolicy Scoring { get; set; } = new();
    public ActionPolicy Actions { get; set; } = new();
    public ScanLimits Limits { get; set; } = new();
    public YaraSettings Yara { get; set; } = new();
    public ClamAvSettings ClamAv { get; set; } = new();
    public VirusTotalSettings VirusTotal { get; set; } = new();
    public AbuseChSettings AbuseCh { get; set; } = new();
    public UpdateSettings Updates { get; set; } = new();
    /// <summary>Rutas o patrones excluidos (prefijo de ruta, sin distinguir mayúsculas).</summary>
    public List<string> Exclusions { get; set; } = [];

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    public static SantallaSettings Load(string path)
    {
        if (!File.Exists(path))
        {
            var s = new SantallaSettings();
            s.Save(path);
            return s;
        }
        return JsonSerializer.Deserialize<SantallaSettings>(File.ReadAllText(path), JsonOptions) ?? new SantallaSettings();
    }

    public void Save(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(this, JsonOptions));
        File.Move(tmp, path, overwrite: true);
    }
}

/// <summary>
/// Parámetros del sistema de puntuación. Puntuación final 0..100:
/// ≥ <see cref="MaliciousThreshold"/> → Malicioso, ≥ <see cref="SuspiciousThreshold"/> → Sospechoso.
/// </summary>
public sealed class ScoringPolicy
{
    public int MaliciousThreshold { get; set; } = 70;
    public int SuspiciousThreshold { get; set; } = 35;

    /// <summary>Mínimo de motores VT para considerar el informe por sí solo como malicioso.</summary>
    public int VirusTotalMaliciousEngines { get; set; } = 5;
    /// <summary>Puntos por motor VT cuando hay menos detecciones que el umbral.</summary>
    public int VirusTotalPointsPerEngine { get; set; } = 10;
    /// <summary>Tope de lo que VT puede aportar por debajo del umbral (evita FP de 1-2 motores).</summary>
    public int VirusTotalLowDetectionCap { get; set; } = 40;
    /// <summary>Motores mínimos que deben haber analizado el archivo para usarlo como evidencia de limpieza.</summary>
    public int VirusTotalMinEnginesForClean { get; set; } = 50;

    /// <summary>Tope total de la heurística: sola nunca llega a Malicioso por defecto.</summary>
    public int HeuristicCap { get; set; } = 60;
    public int ClamAvWeight { get; set; } = 90;
    public int ClamAvPuaWeight { get; set; } = 45;
    public int TrustedSignatureBonus { get; set; } = -30;
    public int ReputationCleanBonus { get; set; } = -25;

    /// <summary>
    /// Si es true, un ejecutable/script sin hallazgos solo es Seguro con evidencia positiva
    /// (firma digital válida, lista blanca o reputación limpia); si no, queda Desconocido.
    /// </summary>
    public bool RequireTrustEvidenceForExecutables { get; set; } = true;
}

public sealed class ActionPolicy
{
    public ThreatAction OnMalicious { get; set; } = ThreatAction.Ask;
    public ThreatAction OnSuspicious { get; set; } = ThreatAction.Log;
}

public sealed class ScanLimits
{
    public long MaxFileSizeBytes { get; set; } = 256L * 1024 * 1024;
    public int MaxArchiveDepth { get; set; } = 2;
    public long MaxArchiveEntryBytes { get; set; } = 64L * 1024 * 1024;
    public long MaxArchiveTotalBytes { get; set; } = 256L * 1024 * 1024;
    public int MaxArchiveEntries { get; set; } = 2000;
    /// <summary>Ratio descomprimido/comprimido a partir del cual se considera bomba ZIP.</summary>
    public int MaxCompressionRatio { get; set; } = 200;
    public int BatchSize { get; set; } = 128;
    public int HashParallelism { get; set; } = Math.Max(1, Environment.ProcessorCount / 2);
}

public sealed class YaraSettings
{
    /// <summary>Directorio con yara64.exe y yarac64.exe. Vacío = buscar junto al programa / tools\yara.</summary>
    public string? BinDirectory { get; set; }
    public int TimeoutSeconds { get; set; } = 60;
    public int Threads { get; set; } = 4;
}

public sealed class ClamAvSettings
{
    public bool Enabled { get; set; } = true;
    public string Host { get; set; } = "127.0.0.1";
    public int Port { get; set; } = 3310;
    public int TimeoutSeconds { get; set; } = 60;
    /// <summary>Directorio con clamd/freshclam. Vacío = autodetección.</summary>
    public string? BinDirectory { get; set; }
    public long MaxStreamBytes { get; set; } = 100L * 1024 * 1024;
}

public sealed class VirusTotalSettings
{
    /// <summary>Desactivado por defecto: requiere clave propia del usuario (ver docs/VIRUSTOTAL.md).</summary>
    public bool Enabled { get; set; }
    public string BaseUrl { get; set; } = "https://www.virustotal.com/api/v3/";
    /// <summary>Valores de la API pública; ajustar al contratar la Private API.</summary>
    public int RequestsPerMinute { get; set; } = 4;
    public int RequestsPerDay { get; set; } = 500;
    /// <summary>Consultar VT solo para objetos Sospechosos/Desconocidos ejecutables.</summary>
    public bool OnlyInconclusive { get; set; } = true;
    public int CacheDaysMalicious { get; set; } = 30;
    public int CacheDaysClean { get; set; } = 3;
    public int CacheDaysSuspicious { get; set; } = 1;
    public SubmissionPolicy Submission { get; set; } = new();
}

/// <summary>Envío de archivos a VT: deshabilitado salvo política explícita + confirmación por archivo.</summary>
public sealed class SubmissionPolicy
{
    public bool Allowed { get; set; }
    public long MaxBytes { get; set; } = 32L * 1024 * 1024;
    public List<string> AllowedExtensions { get; set; } =
        [".exe", ".dll", ".scr", ".com", ".msi", ".ps1", ".vbs", ".js", ".jse", ".vbe", ".wsf", ".hta", ".bat", ".cmd", ".jar"];
}

/// <summary>
/// abuse.ch: Feodo Tracker y YARAify son CC0 (uso comercial libre). MalwareBazaar, ThreatFox y
/// URLhaus requieren Auth-Key y, para uso comercial, suscripción de pago (Spamhaus). Por eso solo se
/// activan con clave y confirmación explícita de uso no comercial (ver docs/LICENSES.md).
/// </summary>
public sealed class AbuseChSettings
{
    public bool FeodoEnabled { get; set; } = true;
    public bool YaraifyEnabled { get; set; } = true;
    /// <summary>El operador declara uso no comercial (o suscripción contratada) para MB/ThreatFox/URLhaus.</summary>
    public bool NonCommercialUseAcknowledged { get; set; }
    /// <summary>Usar MalwareBazaar como proveedor de reputación por hash en el cliente.</summary>
    public bool UseForLookups { get; set; }
    /// <summary>Licencias de reglas YARA aceptadas para un producto distribuible.</summary>
    public List<string> AcceptedRuleLicenses { get; set; } =
        ["CC0", "CC0 1.0", "CC BY 4.0", "CC-BY-4.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "BSD", "Apache-2.0", "Apache 2.0", "DRL 1.1", "Detection Rule License 1.1"];
}

public sealed class UpdateSettings
{
    /// <summary>Canal: carpeta local/UNC o URL https que contiene <c>latest.json</c>.</summary>
    public string? Channel { get; set; }
    /// <summary>Clave pública ECDSA P-256 (PEM) que firma los paquetes.</summary>
    public string? PublicKeyPem { get; set; }
    public int KeepBackups { get; set; } = 3;
}
