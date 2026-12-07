using Santalla.Core.Abstractions;
using Santalla.Core.Models;

namespace Santalla.Engine;

/// <summary>Base para motores que analizan cada archivo de forma independiente.</summary>
public abstract class PerFileEngine : IDetectionEngine
{
    public abstract string Name { get; }
    public virtual bool IsAvailable => true;
    public virtual string ContentVersion => "1";

    /// <summary>Máximo de archivos analizados en paralelo por este motor.</summary>
    protected virtual int Parallelism => Math.Max(1, Environment.ProcessorCount / 2);

    protected abstract IReadOnlyList<Finding> Analyze(ScanTarget target, CancellationToken ct);

    public async Task<IReadOnlyDictionary<ScanTarget, IReadOnlyList<Finding>>> AnalyzeAsync(
        IReadOnlyList<ScanTarget> batch, CancellationToken ct)
    {
        var results = new System.Collections.Concurrent.ConcurrentDictionary<ScanTarget, IReadOnlyList<Finding>>();
        await Parallel.ForEachAsync(batch, new ParallelOptions { MaxDegreeOfParallelism = Parallelism, CancellationToken = ct },
            (t, token) =>
            {
                try
                {
                    var f = Analyze(t, token);
                    if (f.Count > 0) results[t] = f;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    results[t] = [Incomplete(Name, ex.Message)];
                }
                return ValueTask.CompletedTask;
            });
        return results;
    }

    /// <summary>Hallazgo informativo: el análisis no se completó (fuerza veredicto Desconocido si no hay otro).</summary>
    public static Finding Incomplete(string engine, string reason) => new()
    {
        Engine = engine,
        Category = FindingCategory.Info,
        RuleId = "analysis.incomplete",
        Weight = 0,
        Description = "Análisis incompleto",
        Evidence = reason,
    };
}
