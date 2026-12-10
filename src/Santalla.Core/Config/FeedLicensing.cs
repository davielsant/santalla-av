namespace Santalla.Core.Config;

/// <summary>Uso previsto de esta instalación. Determina qué fuentes de terceros pueden activarse.</summary>
public enum UsageProfile
{
    /// <summary>Producto comercial: solo fuentes cuyos términos permiten claramente el uso comercial.</summary>
    Commercial,
    /// <summary>Uso personal, no comercial, en el equipo del propio usuario (investigación).</summary>
    PersonalResearch,
}

/// <summary>Estado de licencia de una fuente para el uso comercial (ver docs/COMMERCIAL_FEEDS.md).</summary>
public enum FeedLicenseStatus
{
    Approved,
    ApprovedWithAttribution,
    /// <summary>Uso permitido si cada equipo descarga directamente del proveedor; requiere que el usuario lo active.</summary>
    DirectDownloadOnly,
    PersonalResearchOnly,
    Rejected,
    /// <summary>Términos insuficientemente claros: nunca se activa sola en el perfil comercial.</summary>
    PendingReview,
}

public sealed record FeedLicense(string Id, string Name, FeedLicenseStatus Status, string License, string TermsUrl);

/// <summary>Catálogo de fuentes y regla única de activación según el perfil de uso.</summary>
public static class FeedLicensing
{
    public const string ClamAvOfficial = "clamav-official";
    public const string SaneSecurity = "sanesecurity";
    public const string SaneSecurityThirdParty = "sanesecurity-thirdparty";
    public const string Rfxn = "rfxn";
    public const string VirusShare = "virusshare";
    public const string LolDrivers = "loldrivers";
    public const string Feodo = "feodo";
    public const string Yaraify = "yaraify";
    public const string AbuseChCommercial = "abusech-mb-tf-urlhaus";
    public const string VirusTotalPublic = "virustotal-public";

    /// <summary>Verificado el 2026-12-08 en las páginas oficiales de cada proveedor.</summary>
    public static readonly IReadOnlyList<FeedLicense> Catalog =
    [
        new(ClamAvOfficial, "ClamAV oficial (main/daily/bytecode)", FeedLicenseStatus.PendingReview,
            "No declarada para el contenido de las bases", "https://docs.clamav.net/faq/faq-freshclam.html"),
        new(SaneSecurity, "SaneSecurity (bases propias)", FeedLicenseStatus.DirectDownloadOnly,
            "Términos propios: uso comercial gratuito, sin copia ni redistribución", "https://sanesecurity.com/legal/"),
        new(SaneSecurityThirdParty, "Bases de terceros distribuidas por SaneSecurity (bofhland, Porcupine, OITC winnow)", FeedLicenseStatus.PendingReview,
            "Términos de cada autor no publicados", "https://sanesecurity.com/usage/signatures/"),
        new(Rfxn, "R-fx Linux Malware Detect", FeedLicenseStatus.PendingReview,
            "GPL-2.0 el software; sin licencia declarada para las firmas", "https://www.rfxn.com/projects/linux-malware-detect/"),
        new(VirusShare, "VirusShare (listas MD5)", FeedLicenseStatus.PersonalResearchOnly,
            "Sin términos de uso comercial; acceso por invitación", "https://virusshare.com/about"),
        new(LolDrivers, "LOLDrivers", FeedLicenseStatus.Approved, "Apache-2.0", "https://github.com/magicsword-io/LOLDrivers"),
        new(Feodo, "Feodo Tracker (abuse.ch)", FeedLicenseStatus.Approved, "CC0 (§3.4); prohibido entrenar IA sin consentimiento (§7.3)",
            "https://abuse.ch/terms-of-use/"),
        new(Yaraify, "YARAify (abuse.ch), filtrado por licencia de cada regla", FeedLicenseStatus.ApprovedWithAttribution,
            "Plataforma CC0; cada regla con su licencia (yarahub_license)", "https://abuse.ch/terms-of-use/"),
        new(AbuseChCommercial, "MalwareBazaar / ThreatFox / URLhaus", FeedLicenseStatus.Rejected,
            "Gratis solo sin fines de lucro; uso comercial con suscripción Spamhaus", "https://abuse.ch/terms-of-use/"),
        new(VirusTotalPublic, "VirusTotal API pública", FeedLicenseStatus.Rejected,
            "La API pública no puede usarse en productos comerciales", "https://docs.virustotal.com/reference/public-vs-premium-api"),
    ];

    public static FeedLicense Get(string id) => Catalog.First(f => f.Id == id);

    /// <summary>
    /// Perfil personal: todo (uso no comercial en el propio equipo). Perfil comercial: Approved/ApprovedWithAttribution
    /// automáticamente; DirectDownloadOnly y PendingReview solo si el usuario lo activa expresamente en su equipo
    /// (descarga directa del proveedor, sin redistribución); PersonalResearchOnly y Rejected nunca.
    /// </summary>
    public static bool Allowed(string id, LicensingSettings s)
    {
        if (s.Profile == UsageProfile.PersonalResearch) return true;
        return Get(id).Status switch
        {
            FeedLicenseStatus.Approved or FeedLicenseStatus.ApprovedWithAttribution => true,
            FeedLicenseStatus.DirectDownloadOnly or FeedLicenseStatus.PendingReview => s.UserOptIn.Contains(id, StringComparer.OrdinalIgnoreCase),
            _ => false,
        };
    }

    /// <summary>
    /// Fuente de una base de firmas de ClamAV según su nombre de archivo: main/daily/bytecode son las oficiales; rfxn.*
    /// es R-fx; las de autores terceros que distribuye SaneSecurity se reconocen por su prefijo; el resto de bases no
    /// oficiales que gestiona Santalla son de SaneSecurity.
    /// </summary>
    public static string ClamAvDatabaseFeed(string fileName)
    {
        var name = Path.GetFileNameWithoutExtension(fileName);
        if (name.Equals("main", StringComparison.OrdinalIgnoreCase) || name.Equals("daily", StringComparison.OrdinalIgnoreCase)
            || name.Equals("bytecode", StringComparison.OrdinalIgnoreCase)) return ClamAvOfficial;
        if (name.StartsWith("rfxn", StringComparison.OrdinalIgnoreCase)) return Rfxn;
        string[] thirdParty = ["bofhland", "porcupine", "winnow", "MiscreantPunch"];
        return thirdParty.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase)) ? SaneSecurityThirdParty : SaneSecurity;
    }

    /// <summary>Licencias de reglas YARA que no se aceptan en el perfil comercial aunque estén en la lista configurada.</summary>
    public static readonly string[] NotForProprietaryProducts =
        ["GPL-2.0", "GPL-3.0", "GPLv2", "GPLv3", "LGPL-3.0", "Elastic License v2", "Elastic License 2.0"];
}

public sealed class LicensingSettings
{
    public UsageProfile Profile { get; set; } = UsageProfile.Commercial;
    /// <summary>Fuentes DirectDownloadOnly/PendingReview que el usuario de este equipo decidió activar (perfil comercial).</summary>
    public List<string> UserOptIn { get; set; } = [];
}
