using Santalla.Core.Models;

namespace Santalla.Core.Abstractions;

/// <summary>Motor de detección local (firmas, YARA, ClamAV, heurística…).</summary>
public interface IDetectionEngine
{
    string Name { get; }
    /// <summary>false si el motor no puede usarse (binario ausente, servicio caído…).</summary>
    bool IsAvailable { get; }
    /// <summary>Versión de las firmas/reglas; forma parte de la clave de caché.</summary>
    string ContentVersion { get; }
    /// <summary>Analiza un lote. Los motores por archivo pueden derivar de <c>PerFileEngine</c>.</summary>
    Task<IReadOnlyDictionary<ScanTarget, IReadOnlyList<Finding>>> AnalyzeAsync(
        IReadOnlyList<ScanTarget> batch, CancellationToken ct);
}

/// <summary>Proveedor de reputación por hash (VirusTotal, MalwareBazaar, …).</summary>
public interface IReputationProvider
{
    string Name { get; }
    bool IsConfigured { get; }
    /// <summary>Devuelve null si no hay cuota/red (la consulta queda pendiente).</summary>
    Task<ReputationReport?> LookupHashAsync(string sha256, CancellationToken ct);
    /// <summary>Convierte el informe en hallazgos ponderados; cada fuente conoce la semántica de sus datos.</summary>
    IReadOnlyList<Finding> Interpret(ReputationReport report, Config.ScoringPolicy policy);
}

/// <summary>Fuente de adquisición masiva usada por el Threat Intelligence Manager.</summary>
public interface IIntelSource
{
    string Name { get; }
    bool IsConfigured { get; }
    Task<IntelBatch> FetchAsync(CancellationToken ct);
}

public interface IRiskScorer
{
    Assessment Score(ScanTarget target, IReadOnlyList<Finding> findings, ReputationReport? reputation);
}

public interface IQuarantine
{
    QuarantineEntry Isolate(string path, string sha256, string reason, string? threatName);
    string Restore(long id, string? alternatePath = null, bool overwrite = false);
    void DeletePermanently(long id);
    IReadOnlyList<QuarantineEntry> List(bool includeRestored = false);
}

public interface ISantallaLog
{
    void Info(string message);
    void Warn(string message);
    void Error(string message, Exception? ex = null);
    /// <summary>Operación crítica auditada (cuarentena, restauración, actualización, borrado).</summary>
    void Audit(string action, string detail);
}
