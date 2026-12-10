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
    public FeedSettings Feeds { get; set; } = new();
    public RealTimeSettings RealTime { get; set; } = new();
    public UpdateSettings Updates { get; set; } = new();
    /// <summary>Perfil de uso (comercial / personal) que decide qué fuentes de terceros pueden activarse.</summary>
    public LicensingSettings Licensing { get; set; } = new();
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
            var fresh = new SantallaSettings();
            fresh.Save(path);
            return fresh.ApplyLicensing();
        }
        var text = File.ReadAllText(path);
        var s = JsonSerializer.Deserialize<SantallaSettings>(text, JsonOptions) ?? new SantallaSettings();
        // Instalaciones anteriores al perfil de uso: conservan sus fuentes (uso personal) en vez de perderlas en silencio.
        if (System.Text.Json.Nodes.JsonNode.Parse(text) is System.Text.Json.Nodes.JsonObject o && !o.ContainsKey("licensing"))
        {
            s.Licensing.Profile = UsageProfile.PersonalResearch;
            try { s.Save(path); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        return s.ApplyLicensing();
    }

    /// <summary>Lectura sin efectos secundarios (cliente sin permiso de escritura): no crea ni migra el archivo.</summary>
    public static SantallaSettings LoadReadOnly(string path)
    {
        if (!File.Exists(path)) return new SantallaSettings().ApplyLicensing();
        var text = File.ReadAllText(path);
        var s = JsonSerializer.Deserialize<SantallaSettings>(text, JsonOptions) ?? new SantallaSettings();
        if (System.Text.Json.Nodes.JsonNode.Parse(text) is System.Text.Json.Nodes.JsonObject o && !o.ContainsKey("licensing"))
            s.Licensing.Profile = UsageProfile.PersonalResearch;
        return s.ApplyLicensing();
    }

    /// <summary>Marca (sin guardar) las fuentes que el perfil de uso no permite; los motores y fuentes lo consultan.</summary>
    public SantallaSettings ApplyLicensing()
    {
        bool Blocked(string id) => !FeedLicensing.Allowed(id, Licensing);
        ClamAv.OfficialLicenseBlocked = Blocked(FeedLicensing.ClamAvOfficial);
        ClamAv.DatabaseAllowed = file => !Blocked(FeedLicensing.ClamAvDatabaseFeed(file));
        Feeds.SaneSecurityBlocked = Blocked(FeedLicensing.SaneSecurity);
        Feeds.SaneSecurityThirdPartyBlocked = Blocked(FeedLicensing.SaneSecurityThirdParty);
        Feeds.RfxnBlocked = Blocked(FeedLicensing.Rfxn);
        Feeds.VirusShareBlocked = Blocked(FeedLicensing.VirusShare);
        Feeds.LolDriversBlocked = Blocked(FeedLicensing.LolDrivers);
        AbuseCh.FeodoBlocked = Blocked(FeedLicensing.Feodo);
        AbuseCh.YaraifyBlocked = Blocked(FeedLicensing.Yaraify);
        AbuseCh.CommercialFeedsBlocked = Blocked(FeedLicensing.AbuseChCommercial);
        VirusTotal.LicenseBlocked = Blocked(FeedLicensing.VirusTotalPublic);
        AbuseCh.ExcludedRuleLicenses = Licensing.Profile == UsageProfile.Commercial ? FeedLicensing.NotForProprietaryProducts : [];
        Limits.ApplyProfile();
        return this;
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
    /// <summary>
    /// Firmas no oficiales (SaneSecurity, R-fx y bases de terceros): solas dejan el archivo en Sospechoso; necesitan
    /// otra evidencia para llegar a Malicioso. Medido en uso real: falsos positivos de Porcupine.Phishing sobre un ZIP
    /// propio y de una firma de webshell PHP de R-fx sobre un paquete de reglas WAF.
    /// </summary>
    public int ClamAvUnofficialWeight { get; set; } = 60;
    public int TrustedSignatureBonus { get; set; } = -30;
    public int ReputationCleanBonus { get; set; } = -25;

    /// <summary>
    /// Si es true, un ejecutable/script sin hallazgos solo es Seguro con evidencia positiva
    /// (firma digital válida, lista blanca o reputación limpia); si no, queda Desconocido.
    /// </summary>
    public bool RequireTrustEvidenceForExecutables { get; set; } = true;

    /// <summary>
    /// Un archivo con firma digital válida detectado por una sola fuente queda como Sospechoso (sin terminar
    /// procesos ni cuarentena) hasta que otra fuente independiente lo confirme. Evita falsos positivos de una
    /// firma genérica sobre software legítimo firmado; la lista negra del usuario siempre prevalece.
    /// </summary>
    public bool RequireCorroborationForSigned { get; set; } = true;
}

public sealed class ActionPolicy
{
    public ThreatAction OnMalicious { get; set; } = ThreatAction.Ask;
    public ThreatAction OnSuspicious { get; set; } = ThreatAction.Log;
}

/// <summary>Perfiles de rendimiento (Fase B). Custom respeta los valores escritos a mano en settings.json.</summary>
public enum PerformanceProfile
{
    LowImpact,
    Balanced,
    Intensive,
    Custom,
}

public sealed class ScanLimits
{
    public PerformanceProfile Profile { get; set; } = PerformanceProfile.Balanced;
    /// <summary>Ejecutar los motores de un lote a la vez (ClamAV y YARA esperan E/S; medido: ×4 en System32).</summary>
    public bool ParallelEngines { get; set; } = true;

    /// <summary>
    /// Aplica el perfil. Bajo consumo: un hilo de hash, motores en serie, lotes pequeños y sin analizar archivos de más
    /// de 64 MiB ni comprimidos anidados. Intensivo: todos los núcleos, lotes grandes, archivos de hasta 512 MiB y tres
    /// niveles de comprimidos. La seguridad básica (todos los motores, todas las reglas) es la misma en los tres.
    /// </summary>
    public ScanLimits ApplyProfile()
    {
        var cores = Environment.ProcessorCount;
        switch (Profile)
        {
            case PerformanceProfile.LowImpact:
                (ParallelEngines, HashParallelism, BatchSize, MaxFileSizeBytes, MaxArchiveDepth) = (false, 1, 32, 64L * 1024 * 1024, 1);
                break;
            case PerformanceProfile.Balanced:
                (ParallelEngines, HashParallelism, BatchSize, MaxFileSizeBytes, MaxArchiveDepth) = (true, Math.Max(1, cores / 2), 128, 256L * 1024 * 1024, 2);
                break;
            case PerformanceProfile.Intensive:
                (ParallelEngines, HashParallelism, BatchSize, MaxFileSizeBytes, MaxArchiveDepth) = (true, Math.Max(1, cores), 256, 512L * 1024 * 1024, 3);
                break;
        }
        return this;
    }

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
    /// <summary>Calculado del perfil de uso: las bases oficiales no se descargan si no está permitido.</summary>
    [JsonIgnore] public bool OfficialLicenseBlocked { get; set; }
    /// <summary>
    /// Calculado del perfil de uso: si clamd puede cargar una base (por nombre de archivo). Las bases presentes en el
    /// disco pero no permitidas (copiadas a mano o de una instalación anterior con otro perfil) no se cargan.
    /// </summary>
    [JsonIgnore] public Func<string, bool> DatabaseAllowed { get; set; } = _ => true;
    public bool Enabled { get; set; } = true;
    public string Host { get; set; } = "127.0.0.1";
    public int Port { get; set; } = 3310;
    public int TimeoutSeconds { get; set; } = 60;
    /// <summary>Directorio con clamd/freshclam. Vacío = autodetección.</summary>
    public string? BinDirectory { get; set; }
    public long MaxStreamBytes { get; set; } = 100L * 1024 * 1024;
    /// <summary>Omitir en ClamAV los archivos de %WINDIR% firmados por el catálogo de Windows (rendimiento).</summary>
    public bool SkipWindowsCatalogSigned { get; set; } = true;
}

public sealed class VirusTotalSettings
{
    /// <summary>La API pública de VirusTotal no puede usarse en productos comerciales.</summary>
    [JsonIgnore] public bool LicenseBlocked { get; set; }
    /// <summary>
    /// Modelo por equipo: cada instalación consulta con su propia clave gratuita (cuota pública 4/min, 500/día).
    /// Solo actúa si hay clave configurada en este equipo.
    /// </summary>
    public bool Enabled { get; set; } = true;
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
/// abuse.ch. Modelo por equipo: cada instalación usa su propia Auth-Key gratuita para MalwareBazaar,
/// ThreatFox y URLhaus (se activan solas al configurar la clave). Feodo Tracker y YARAify no necesitan clave.
/// </summary>
public sealed class AbuseChSettings
{
    [JsonIgnore] public bool FeodoBlocked { get; set; }
    [JsonIgnore] public bool YaraifyBlocked { get; set; }
    /// <summary>MalwareBazaar, ThreatFox y URLhaus: gratis solo sin fines de lucro.</summary>
    [JsonIgnore] public bool CommercialFeedsBlocked { get; set; }
    [JsonIgnore] public IReadOnlyList<string> ExcludedRuleLicenses { get; set; } = [];
    public bool FeodoEnabled { get; set; } = true;
    public bool YaraifyEnabled { get; set; } = true;
    public bool MalwareBazaarEnabled { get; set; } = true;
    public bool ThreatFoxEnabled { get; set; } = true;
    public bool UrlhausEnabled { get; set; } = true;
    /// <summary>Usar MalwareBazaar como proveedor de reputación por hash (si hay Auth-Key).</summary>
    public bool UseForLookups { get; set; } = true;
    /// <summary>
    /// Licencias de reglas YARA aceptadas al redistribuirlas en paquetes. Las licencias NC/ND
    /// (no comercial / sin derivados) obligan al autor de la regla, no a la plataforma: se aceptan
    /// solo si <see cref="AcceptNonCommercialRuleLicenses"/> es true.
    /// </summary>
    public List<string> AcceptedRuleLicenses { get; set; } =
    [
        "CC0", "CC0 1.0", "CC BY 4.0", "CC-BY-4.0", "CC BY-SA 4.0", "CC-BY-SA-4.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "BSD",
        "Apache-2.0", "Apache 2.0", "Apache License 2.0", "DRL 1.1", "Detection Rule License 1.1", "Detection Rule License (DRL) 1.1",
        "GPL-2.0", "GPL-3.0", "GPLv2", "GPLv3", "LGPL-3.0", "Elastic License v2", "Elastic License 2.0",
    ];
    public bool AcceptNonCommercialRuleLicenses { get; set; }

    /// <summary>Licencias aceptadas tras aplicar el perfil de uso (sin GPL ni Elastic en el perfil comercial).</summary>
    [JsonIgnore] public IReadOnlyCollection<string> EffectiveRuleLicenses =>
        AcceptedRuleLicenses.Except(ExcludedRuleLicenses, StringComparer.OrdinalIgnoreCase).ToList();
    /// <summary>Las licencias no comerciales nunca se aceptan en el perfil comercial.</summary>
    [JsonIgnore] public bool EffectiveAcceptNonCommercial => AcceptNonCommercialRuleLicenses && ExcludedRuleLicenses.Count == 0;
}

/// <summary>
/// Fuentes de firmas que cada equipo descarga directamente (sin pasar por el Manager): son datos de
/// firmas ya curados por su proveedor, no reglas que deban validarse antes de activarse.
/// </summary>
public sealed class FeedSettings
{
    [JsonIgnore] public bool SaneSecurityBlocked { get; set; }
    [JsonIgnore] public bool SaneSecurityThirdPartyBlocked { get; set; }
    [JsonIgnore] public bool RfxnBlocked { get; set; }
    [JsonIgnore] public bool VirusShareBlocked { get; set; }
    [JsonIgnore] public bool LolDriversBlocked { get; set; }
    /// <summary>Firmas no oficiales de ClamAV (SaneSecurity, R-fx LMD) cargadas por clamd.</summary>
    public bool ClamAvUnofficialEnabled { get; set; } = true;
    /// <summary>"malware" (por defecto) o "all" (añade bases de phishing/spam orientadas a correo).</summary>
    public string ClamAvUnofficialProfile { get; set; } = "malware";
    public string SaneSecurityMirror { get; set; } = "https://mirror.rollernet.us/sanesecurity/";
    public int ClamAvUnofficialIntervalHours { get; set; } = 6;

    /// <summary>Listas públicas de MD5 de VirusShare (≈67 M de hashes, ≈1 GB en disco).</summary>
    public bool VirusShareEnabled { get; set; } = true;
    /// <summary>0 = todas las listas; N = solo las N más recientes.</summary>
    public int VirusShareMaxFiles { get; set; }
    public int VirusShareIntervalHours { get; set; } = 24;

    /// <summary>LOLDrivers: drivers vulnerables y maliciosos (BYOVD).</summary>
    public bool LolDriversEnabled { get; set; } = true;
    public int LolDriversIntervalHours { get; set; } = 24;

    /// <summary>abuse.ch (MalwareBazaar/ThreatFox/URLhaus/Feodo) descargado en cada equipo.</summary>
    public int AbuseChIntervalHours { get; set; } = 1;
}

/// <summary>Protección en tiempo real (monitor en espacio de usuario, Fase 2).</summary>
public sealed class RealTimeSettings
{
    public bool Enabled { get; set; } = true;
    /// <summary>Vigilar todas las unidades fijas (si no, solo carpetas de usuario, temporales e inicio).</summary>
    public bool WatchAllFixedDrives { get; set; } = true;
    /// <summary>Vigilar Descargas, Escritorio, temporales e inicio aunque no se vigilen todas las unidades.</summary>
    public bool WatchDefaultUserFolders { get; set; } = true;
    public List<string> ExtraPaths { get; set; } = [];
    /// <summary>Tiempo sin cambios antes de analizar un archivo (evita analizar descargas a medias).</summary>
    public int SettleMilliseconds { get; set; } = 1500;
    public int MaxQueue { get; set; } = 20000;
    public int Workers { get; set; } = 2;
    /// <summary>Acción en tiempo real ante un malicioso (por defecto cuarentena, reversible).</summary>
    public ThreatAction OnMalicious { get; set; } = ThreatAction.Quarantine;
    public bool ProcessMonitor { get; set; } = true;
    public bool PersistenceMonitor { get; set; } = true;
    public int PersistenceIntervalSeconds { get; set; } = 30;
    public bool TamperMonitor { get; set; } = true;
    /// <summary>Archivos señuelo para detectar cifrado masivo (ransomware).</summary>
    public bool RansomwareCanaries { get; set; } = true;
    /// <summary>Umbral de cambios por minuto en carpetas de usuario que dispara la alerta de ransomware.</summary>
    public int RansomwareChangesPerMinute { get; set; } = 300;
    public bool NetworkMonitor { get; set; } = true;
    public int NetworkIntervalSeconds { get; set; } = 30;
    /// <summary>Consultar reputación (VirusTotal/MalwareBazaar) automáticamente para ejecutables desconocidos.</summary>
    public bool AutoEnrichUnknown { get; set; } = true;
}

public sealed class UpdateSettings
{
    /// <summary>Canal: carpeta local/UNC o URL https que contiene <c>latest.json</c>.</summary>
    public string? Channel { get; set; }
    /// <summary>Clave pública ECDSA P-256 (PEM) que firma los paquetes.</summary>
    public string? PublicKeyPem { get; set; }
    public int KeepBackups { get; set; } = 3;
    /// <summary>Intervalo de comprobación del canal de paquetes firmados.</summary>
    public int CheckIntervalHours { get; set; } = 4;
}
