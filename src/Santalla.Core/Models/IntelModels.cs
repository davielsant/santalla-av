namespace Santalla.Core.Models;

/// <summary>Indicador de compromiso normalizado (cualquier fuente).</summary>
public sealed record Indicator
{
    public required IndicatorType Type { get; init; }
    /// <summary>Valor normalizado (hashes en minúsculas, URL tal cual, IP canónica).</summary>
    public required string Value { get; init; }
    public required string Source { get; init; }
    public string? Family { get; init; }
    public string? Classification { get; init; }
    /// <summary>0..1</summary>
    public double Confidence { get; init; }
    public DateTimeOffset FirstSeen { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastSeen { get; init; } = DateTimeOffset.UtcNow;
    public string? Evidence { get; init; }
    public string? Reference { get; init; }
    public ValidationState Validation { get; init; } = ValidationState.Proposed;
    public IReadOnlyList<string> Tags { get; init; } = [];
}

/// <summary>Lote producido por una fuente de inteligencia en una adquisición.</summary>
public sealed record IntelBatch
{
    public required string Source { get; init; }
    public required IReadOnlyList<Indicator> Indicators { get; init; }
    public IReadOnlyList<YaraRuleSource> YaraRules { get; init; } = [];
    public int Rejected { get; init; }
    public IReadOnlyList<string> Warnings { get; init; } = [];
}

/// <summary>
/// Regla YARA con su procedencia y licencia. En los clientes, las reglas de terceros llegan solo como
/// metadatos (<see cref="Text"/> vacío y <see cref="Sha256"/> del texto original) más un conjunto
/// compilado: así nunca se escriben en disco textos con fragmentos de malware.
/// </summary>
public sealed record YaraRuleSource(string Name, string Source, string License, string Text, string? Reference = null, string? Sha256 = null);

public sealed record YaraRuleInfo
{
    public long Id { get; init; }
    public required string Name { get; init; }
    public required string Source { get; init; }
    public required string License { get; init; }
    public required string Sha256 { get; init; }
    public ValidationState State { get; init; }
    public int Version { get; init; }
    public int BenignHits { get; init; }
    public int LabHits { get; init; }
    public string? LastError { get; init; }
    public DateTimeOffset AddedAt { get; init; }
    public DateTimeOffset UpdatedAt { get; init; }
    public string? ApprovedBy { get; init; }
}

public sealed record SourceStatus
{
    public required string Source { get; init; }
    public bool Enabled { get; init; }
    public DateTimeOffset? LastSuccess { get; init; }
    public DateTimeOffset? LastAttempt { get; init; }
    public string? LastError { get; init; }
    public int LastCount { get; init; }
}

public sealed record IntelDashboard
{
    public long HashSignatures { get; init; }
    public long ClamAvSignatures { get; init; }
    public long ClamAvUnofficialSignatures { get; init; }
    /// <summary>Hashes en conjuntos masivos (VirusShare…).</summary>
    public long BulkHashes { get; init; }
    /// <summary>Total de firmas utilizables localmente.</summary>
    public long TotalSignatures => HashSignatures + ClamAvSignatures + BulkHashes + ActiveYaraRules;
    public string? ClamAvVersion { get; init; }
    public long KnownThreatFamilies { get; init; }
    public long Indicators { get; init; }
    public long ActiveYaraRules { get; init; }
    public long ProposedYaraRules { get; init; }
    public long BehaviorRules { get; init; }
    public long SignaturePackageVersion { get; init; }
    public DateTimeOffset? LastUpdate { get; init; }
    public IReadOnlyList<SourceStatus> Sources { get; init; } = [];
    public IReadOnlyList<Indicator> LatestThreats { get; init; } = [];
    public IReadOnlyList<string> RecentErrors { get; init; } = [];
    public IReadOnlyList<EndpointStatus> Endpoints { get; init; } = [];
}

public sealed record EndpointStatus(string Machine, long Version, DateTimeOffset ReportedAt, string? LastError);

public sealed record QuarantineEntry
{
    public long Id { get; init; }
    public required string OriginalPath { get; init; }
    public required string Sha256 { get; init; }
    public long Size { get; init; }
    public required string BlobName { get; init; }
    public required string Reason { get; init; }
    public string? ThreatName { get; init; }
    public DateTimeOffset QuarantinedAt { get; init; }
    public string State { get; init; } = "Quarantined";
    public DateTimeOffset? RestoredAt { get; init; }
}
