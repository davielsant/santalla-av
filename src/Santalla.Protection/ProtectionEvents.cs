using System.Collections.Concurrent;

namespace Santalla.Protection;

public enum EventSeverity { Info, Warning, Threat, Critical }

public enum EventKind
{
    FileThreat,
    ProcessThreat,
    SuspiciousProcess,
    Persistence,
    Tamper,
    Ransomware,
    Network,
    Enrichment,
    Update,
    Health,
}

/// <summary>Evento de protección en tiempo real (se muestra en la GUI y se guarda en incidentes/registro).</summary>
public sealed record ProtectionEvent
{
    public long Id { get; init; }
    public DateTimeOffset At { get; init; } = DateTimeOffset.UtcNow;
    public required EventKind Kind { get; init; }
    public required EventSeverity Severity { get; init; }
    public required string Title { get; init; }
    public string? Detail { get; init; }
    public string? Path { get; init; }
    public int? ProcessId { get; init; }
    public string? Action { get; init; }
}

/// <summary>Bus de eventos con historial acotado en memoria (los últimos 2 000).</summary>
public sealed class EventBus
{
    private readonly ConcurrentQueue<ProtectionEvent> _recent = new();
    private long _nextId;

    public event Action<ProtectionEvent>? Published;

    public ProtectionEvent Publish(ProtectionEvent e)
    {
        e = e with { Id = Interlocked.Increment(ref _nextId) };
        _recent.Enqueue(e);
        while (_recent.Count > 2000 && _recent.TryDequeue(out _)) { }
        Published?.Invoke(e);
        return e;
    }

    public IReadOnlyList<ProtectionEvent> Since(long id) => _recent.Where(e => e.Id > id).ToList();
}

public sealed record ProtectionStatus
{
    public bool Running { get; init; }
    /// <summary>El servicio responde pero aún no protege (arranque en curso).</summary>
    public bool Starting { get; init; }
    public string Host { get; init; } = "";
    public DateTimeOffset? StartedAt { get; init; }
    public bool FileMonitor { get; init; }
    public int WatchedRoots { get; init; }
    public bool ProcessMonitor { get; init; }
    public string ProcessMonitorMode { get; init; } = "";
    public bool PersistenceMonitor { get; init; }
    public bool TamperMonitor { get; init; }
    public bool RansomwareGuard { get; init; }
    public int Canaries { get; init; }
    public bool NetworkMonitor { get; init; }
    public long FilesScanned { get; init; }
    public long Threats { get; init; }
    public int QueueLength { get; init; }
    public long EventsLastId { get; init; }
    public IReadOnlyList<string> Warnings { get; init; } = [];
}
