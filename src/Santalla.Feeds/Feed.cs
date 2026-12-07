using Santalla.Core.Abstractions;
using Santalla.Data;

namespace Santalla.Feeds;

public sealed record FeedResult(bool Ok, string Message, long Items = 0);

/// <summary>Fuente de firmas o tarea de mantenimiento que el equipo ejecuta periódicamente.</summary>
public interface IFeed
{
    string Name { get; }
    bool Enabled { get; }
    TimeSpan Interval { get; }
    Task<FeedResult> RunAsync(CancellationToken ct);
}

public sealed record FeedStatus(string Name, bool Enabled, TimeSpan Interval, DateTimeOffset? LastRun, bool? LastOk, string? LastMessage, DateTimeOffset? NextRun);

/// <summary>
/// Planificador de fuentes: ejecuta las vencidas, registra el resultado en UpdateHistory y recuerda la
/// última ejecución en la base operacional (sobrevive a reinicios). Un fallo de una fuente no afecta a las demás.
/// </summary>
public sealed class FeedScheduler(IReadOnlyList<IFeed> feeds, OperationalStore store, ISantallaLog log)
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    public IReadOnlyList<IFeed> Feeds => feeds;

    public event Action<string, FeedResult>? Completed;

    public IReadOnlyList<FeedStatus> Status() => feeds.Select(f =>
    {
        var last = Last(f);
        var (ok, msg) = LastResult(f);
        return new FeedStatus(f.Name, f.Enabled, f.Interval, last, ok, msg, last is null ? DateTimeOffset.UtcNow : last + f.Interval);
    }).ToList();

    /// <summary>Ejecuta las fuentes vencidas (o todas con <paramref name="force"/>; o solo las indicadas).</summary>
    public async Task<IReadOnlyList<(string Feed, FeedResult Result)>> RunDueAsync(bool force, IReadOnlyCollection<string>? only, CancellationToken ct)
    {
        var results = new List<(string, FeedResult)>();
        await _gate.WaitAsync(ct);
        try
        {
            foreach (var f in feeds)
            {
                if (only is not null && !only.Contains(f.Name, StringComparer.OrdinalIgnoreCase)) continue;
                if (!f.Enabled) continue;
                if (!force && Last(f) is { } last && DateTimeOffset.UtcNow - last < f.Interval) continue;

                FeedResult r;
                var sw = System.Diagnostics.Stopwatch.StartNew();
                try
                {
                    r = await f.RunAsync(ct);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    r = new FeedResult(false, ex.GetType().Name + ": " + ex.Message);
                }
                store.SetMeta($"feed:{f.Name}:last", DateTimeOffset.UtcNow.ToString("O"));
                store.SetMeta($"feed:{f.Name}:result", (r.Ok ? "ok|" : "error|") + Core.Validation.Clip(r.Message, 900));
                store.AddUpdateHistory(f.Name, null, r.Items, "feed", r.Ok ? "Success" : "Failed", Core.Validation.Clip($"{r.Message} ({sw.Elapsed.TotalSeconds:F0} s)", 900));
                (r.Ok ? (Action<string>)log.Info : log.Warn)($"Fuente {f.Name}: {r.Message}");
                Completed?.Invoke(f.Name, r);
                results.Add((f.Name, r));
            }
        }
        finally
        {
            _gate.Release();
        }
        return results;
    }

    private DateTimeOffset? Last(IFeed f) => SqliteDb.ParseDate(store.GetMeta($"feed:{f.Name}:last"));

    private (bool?, string?) LastResult(IFeed f)
    {
        var v = store.GetMeta($"feed:{f.Name}:result");
        if (v is null) return (null, null);
        var i = v.IndexOf('|');
        return (v[..i] == "ok", v[(i + 1)..]);
    }
}
