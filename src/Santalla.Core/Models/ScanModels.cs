namespace Santalla.Core.Models;

public sealed record FileHashes(string Sha256, string Sha1, string Md5, long Size);

/// <summary>
/// Objeto a analizar. <see cref="PhysicalPath"/> siempre apunta a un archivo legible en disco
/// (para miembros de un ZIP es una copia temporal); <see cref="LogicalPath"/> es lo que ve el usuario.
/// </summary>
public sealed class ScanTarget
{
    public required string PhysicalPath { get; init; }
    public required string LogicalPath { get; init; }
    public required FileHashes Hashes { get; init; }
    /// <summary>Ruta del contenedor (zip) si el objeto es un miembro extraído.</summary>
    public string? ContainerPath { get; init; }
    public int Depth { get; init; }

    public string Extension => Path.GetExtension(LogicalPath).ToLowerInvariant();
    public override string ToString() => LogicalPath;
}

/// <summary>Un indicio aportado por un motor o una fuente.</summary>
public sealed record Finding
{
    public required string Engine { get; init; }
    public required FindingCategory Category { get; init; }
    /// <summary>Identificador de la regla, firma o indicador.</summary>
    public required string RuleId { get; init; }
    /// <summary>Peso 0..100 (negativo = señal de confianza).</summary>
    public required int Weight { get; init; }
    /// <summary>Confianza 0..1 de la fuente en este hallazgo.</summary>
    public double Confidence { get; init; } = 1.0;
    public string? ThreatName { get; init; }
    public string? Description { get; init; }
    public string? Evidence { get; init; }
}

/// <summary>Informe de reputación normalizado (VirusTotal, MalwareBazaar, …).</summary>
public sealed record ReputationReport
{
    public required string Source { get; init; }
    public required string Sha256 { get; init; }
    /// <summary>false = la fuente no conoce el hash (no implica limpio).</summary>
    public bool Found { get; init; }
    public string? Md5 { get; init; }
    public string? Sha1 { get; init; }
    public string? FileName { get; init; }
    public string? FileType { get; init; }
    public long? Size { get; init; }
    public DateTimeOffset? LastAnalysisDate { get; init; }
    public DateTimeOffset? FirstSubmissionDate { get; init; }
    public int Malicious { get; init; }
    public int Suspicious { get; init; }
    public int Undetected { get; init; }
    public int Harmless { get; init; }
    public int? Reputation { get; init; }
    public string? ThreatLabel { get; init; }
    public string? ThreatCategory { get; init; }
    public string? Family { get; init; }
    public IReadOnlyDictionary<string, string> EngineDetections { get; init; } = new Dictionary<string, string>();
    public IReadOnlyList<string> Tags { get; init; } = [];
    public DateTimeOffset RetrievedAt { get; init; } = DateTimeOffset.UtcNow;
    /// <summary>JSON original (recortado) para auditoría.</summary>
    public string? RawJson { get; init; }

    public int EnginesTotal => Malicious + Suspicious + Undetected + Harmless;
}

/// <summary>Resultado de la puntuación de riesgo.</summary>
public sealed record Assessment
{
    public required Verdict Verdict { get; init; }
    public required int Score { get; init; }
    public string? ThreatName { get; init; }
    public required IReadOnlyList<Finding> Findings { get; init; }
    public required IReadOnlyList<string> Explanation { get; init; }
    public Severity Severity { get; init; }
    /// <summary>Acción recomendada al usuario (la acción automática la decide la política, no este texto).</summary>
    public string? RecommendedAction { get; init; }
    /// <summary>Familias de evidencia independientes que aportan riesgo (hash, firma, regla, heurística, reputación…).</summary>
    public IReadOnlyList<string> EvidenceFamilies { get; init; } = [];
    public DateTimeOffset AssessedAt { get; init; } = DateTimeOffset.UtcNow;
}

public sealed record ScanResult
{
    public required ScanTarget Target { get; init; }
    public required Assessment Assessment { get; init; }
    public ReputationReport? Reputation { get; init; }
    public bool FromCache { get; init; }
    public string? Error { get; init; }
    public long? QuarantineId { get; set; }
    public ThreatAction ActionTaken { get; set; } = ThreatAction.Log;
}

public sealed record ScanSummary
{
    public required long ScanId { get; init; }
    public required ScanKind Kind { get; init; }
    public required DateTimeOffset Started { get; init; }
    public required DateTimeOffset Finished { get; init; }
    public int FilesScanned { get; init; }
    public int Errors { get; init; }
    public int Skipped { get; init; }
    public int Unknown { get; init; }
    public required IReadOnlyList<ScanResult> Detections { get; init; }
    public bool Cancelled { get; init; }
}

public sealed record ScanProgress(int FilesScanned, int Detections, string? CurrentFile);
