namespace Santalla.Core.Models;

/// <summary>Veredicto final de un objeto analizado.</summary>
public enum Verdict
{
    /// <summary>Información insuficiente para emitir un veredicto.</summary>
    Unknown = 0,
    /// <summary>Sin indicadores relevantes conocidos y con evidencia suficiente.</summary>
    Safe = 1,
    /// <summary>Existen indicadores que requieren investigación.</summary>
    Suspicious = 2,
    /// <summary>Evidencias suficientes de actividad maliciosa.</summary>
    Malicious = 3,
}

/// <summary>Gravedad de una detección (independiente de la certeza: un ransomware sospechoso sigue siendo crítico).</summary>
public enum Severity
{
    None = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

/// <summary>Origen de un hallazgo; determina cómo lo pondera el <c>RiskScorer</c>.</summary>
public enum FindingCategory
{
    HashSignature,
    Blacklist,
    Whitelist,
    Yara,
    ClamAv,
    Heuristic,
    Reputation,
    DigitalSignature,
    Behavior,
    /// <summary>Miembro de un archivo comprimido con veredicto no seguro.</summary>
    ArchiveMember,
    Info,
}

public enum ValidationState
{
    Proposed = 0,
    Validated = 1,
    Approved = 2,
    Active = 3,
    Rejected = 4,
    FalsePositive = 5,
    Expired = 6,
}

public enum IndicatorType
{
    Sha256,
    Sha1,
    Md5,
    Url,
    Domain,
    Ip,
    IpPort,
}

public enum ScanKind
{
    Quick,
    Full,
    Custom,
    RealTime,
}

public enum ThreatAction
{
    /// <summary>Solo registrar.</summary>
    Log,
    /// <summary>Preguntar al usuario (GUI) / no actuar (CLI sin --quarantine).</summary>
    Ask,
    /// <summary>Aislar en cuarentena (reversible).</summary>
    Quarantine,
}
