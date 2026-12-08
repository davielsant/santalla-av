using System.Collections.Concurrent;
using Santalla.Core.Models;
using Santalla.Engine;
using Santalla.Core;
using Santalla.Host;

namespace Santalla.Protection;

/// <summary>
/// Monitor de archivos en espacio de usuario (FileSystemWatcher). Detecta archivos nuevos o modificados,
/// espera a que dejen de cambiar y los analiza por lotes. LIMITACIÓN: actúa después de que el archivo se
/// escribe; no impide su apertura como haría un minifiltro de kernel (Fase 4).
/// </summary>
public sealed class RealTimeFileMonitor : IDisposable
{
    /// <summary>Tipos que se analizan en cualquier ubicación.</summary>
    public static readonly HashSet<string> RiskyExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".sys", ".ocx", ".msi", ".msp", ".ps1", ".psm1", ".psd1", ".bat", ".cmd",
        ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".jar", ".sct", ".zip", ".rar", ".7z", ".iso", ".img", ".vhd",
        ".doc", ".docm", ".docx", ".xls", ".xlsm", ".xlsx", ".xlsb", ".ppt", ".pptm", ".pptx", ".rtf", ".pdf", ".one", ".chm", ".reg",
        ".php", ".asp", ".aspx", ".jsp", ".py", ".url", ".appx", ".msix", ".xll", ".wll", ".application",
    };

    private readonly SantallaRuntime _rt;
    private readonly EventBus _bus;
    private readonly long _sessionId;
    private readonly List<FileSystemWatcher> _watchers = [];
    private readonly ConcurrentDictionary<string, DateTime> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _anyTypeRoots = [];
    private readonly IReadOnlyList<string> _selfRoots;
    private readonly CancellationTokenSource _cts = new();
    private readonly List<Task> _workers = [];
    private long _scanned;
    private long _threats;

    /// <summary>Notifica cada cambio (lo usa el detector de ransomware).</summary>
    public event Action<string, WatcherChangeTypes>? Changed;

    public RealTimeFileMonitor(SantallaRuntime rt, EventBus bus, long sessionId)
    {
        _rt = rt;
        _bus = bus;
        _sessionId = sessionId;
        _selfRoots = rt.Paths.SelfRoots();
        if (!rt.Settings.RealTime.WatchDefaultUserFolders) return;
        // Como servicio (SYSTEM) se cubren los perfiles de todos los usuarios, no el perfil de SYSTEM.
        _users = UserFolders.All();
        _anyTypeRoots.AddRange(_users
            .SelectMany(u => new[] { u.Downloads, u.Desktop, u.Temp, u.Startup })
            .Append(Path.GetTempPath().TrimEnd('\\'))
            .Append(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup))
            .Where(p => !string.IsNullOrEmpty(p)));
    }

    private readonly IReadOnlyList<UserProfileFolders> _users = [];

    /// <summary>Raíz de perfiles: C:\Users como servicio (incluye perfiles creados después), el propio perfil si no.</summary>
    private IEnumerable<string> ProfileRoots() =>
        UserFolders.IsLocalSystem() && UserFolders.ProfilesDirectory() is { } dir ? [dir] : _users.Select(u => u.Profile);

    public int WatchedRoots => _watchers.Count;
    public int QueueLength => _pending.Count;
    public long Scanned => Interlocked.Read(ref _scanned);
    public long Threats => Interlocked.Read(ref _threats);

    public void Start()
    {
        var s = _rt.Settings.RealTime;
        var roots = s.WatchAllFixedDrives
            ? DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed).Select(d => d.RootDirectory.FullName)
            : s.WatchDefaultUserFolders
                ? _anyTypeRoots.Concat(ProfileRoots())
                    .Append(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData))
                : [];
        foreach (var root in roots.Concat(s.ExtraPaths).Distinct(StringComparer.OrdinalIgnoreCase).Where(Directory.Exists))
        {
            try
            {
                var w = new FileSystemWatcher(root)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                    InternalBufferSize = 64 * 1024,
                };
                w.Created += (_, e) => OnChange(e.FullPath, e.ChangeType);
                w.Changed += (_, e) => OnChange(e.FullPath, e.ChangeType);
                w.Renamed += (_, e) => OnChange(e.FullPath, e.ChangeType);
                w.Error += (_, e) => _rt.Log.Warn($"Tiempo real: desbordamiento o error en {root}: {e.GetException().Message}");
                w.EnableRaisingEvents = true;
                _watchers.Add(w);
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
            {
                _rt.Log.Warn($"Tiempo real: no se puede vigilar {root}: {ex.Message}");
            }
        }
        for (var i = 0; i < Math.Max(1, s.Workers); i++) _workers.Add(Task.Run(() => WorkerAsync(_cts.Token)));
        _rt.Log.Info($"Tiempo real: {_watchers.Count} raíces vigiladas");
    }

    private bool Excluded(string path)
    {
        foreach (var self in _selfRoots)
            if (path.StartsWith(self, StringComparison.OrdinalIgnoreCase)) return true;
        foreach (var e in _rt.Settings.Exclusions)
            if (path.StartsWith(e.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) return true;
        // Carpetas del sistema muy ruidosas sin contenido ejecutable relevante.
        return path.Contains(@"\$Recycle.Bin\", StringComparison.OrdinalIgnoreCase)
               || path.Contains(@"\System Volume Information\", StringComparison.OrdinalIgnoreCase)
               || path.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase) && !_anyTypeRoots.Any(r => path.StartsWith(r, StringComparison.OrdinalIgnoreCase))
               || path.Contains(@"\Windows\Prefetch\", StringComparison.OrdinalIgnoreCase)
               || path.Contains(@"\Windows\SoftwareDistribution\DataStore\", StringComparison.OrdinalIgnoreCase);
    }

    private void OnChange(string path, WatcherChangeTypes type)
    {
        Changed?.Invoke(path, type);
        if (Excluded(path)) return;
        var relevant = RiskyExtensions.Contains(Path.GetExtension(path)) || _anyTypeRoots.Any(r => path.StartsWith(r, StringComparison.OrdinalIgnoreCase));
        if (!relevant) return;
        if (_pending.Count >= _rt.Settings.RealTime.MaxQueue) return;
        _pending[path] = DateTime.UtcNow;
    }

    /// <summary>Encola un archivo para análisis inmediato (procesos, persistencia, enriquecimiento).</summary>
    public void Enqueue(string path) => _pending[path] = DateTime.MinValue;

    private async Task WorkerAsync(CancellationToken ct)
    {
        var settle = TimeSpan.FromMilliseconds(_rt.Settings.RealTime.SettleMilliseconds);
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(300, ct);
                var now = DateTime.UtcNow;
                var ready = new List<string>();
                foreach (var (path, at) in _pending)
                {
                    if (now - at < settle) continue;
                    if (!_pending.TryRemove(path, out _)) continue;
                    if (!File.Exists(path)) continue;
                    if (IsLockedForWrite(path)) { _pending[path] = now; continue; }
                    ready.Add(path);
                    if (ready.Count >= 64) break;
                }
                if (ready.Count > 0) await ScanAsync(ready, ct);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                _rt.Log.Error("Tiempo real: error en el análisis", ex);
            }
        }
    }

    private async Task ScanAsync(List<string> files, CancellationToken ct)
    {
        var s = _rt.Settings.RealTime;
        await _rt.Scanner.ScanAsync(new ScanRequest
        {
            Kind = ScanKind.RealTime,
            Paths = files,
            ExistingScanId = _sessionId,
            UseReputation = s.AutoEnrichUnknown,
            DeferReputation = true,
            OnMaliciousOverride = s.OnMalicious,
            OnResult = r =>
            {
                if (r.Target.ContainerPath is null) Interlocked.Increment(ref _scanned);
                if (r.Assessment.Verdict < Verdict.Suspicious || r.FromCache && r.QuarantineId is null && r.Assessment.Verdict != Verdict.Malicious) return;
                if (r.Target.ContainerPath is not null) return;
                Interlocked.Increment(ref _threats);
                _bus.Publish(new ProtectionEvent
                {
                    Kind = EventKind.FileThreat,
                    Severity = r.Assessment.Verdict == Verdict.Malicious ? EventSeverity.Threat : EventSeverity.Warning,
                    Title = $"{(r.Assessment.Verdict == Verdict.Malicious ? "Amenaza" : "Archivo sospechoso")}: {r.Assessment.ThreatName ?? "sin nombre"}",
                    Detail = string.Join(" · ", r.Assessment.Explanation.Take(3)),
                    Path = r.Target.LogicalPath,
                    Action = r.QuarantineId is not null ? "Cuarentena" : "Registrado",
                });
            },
        }, null, ct);
    }

    private static bool IsLockedForWrite(string path)
    {
        try
        {
            using var _ = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            return false;
        }
        catch (IOException)
        {
            // Otro proceso lo sigue escribiendo: se reintenta más tarde.
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        foreach (var w in _watchers) w.Dispose();
        try { Task.WaitAll(_workers.ToArray(), TimeSpan.FromSeconds(5)); } catch (AggregateException) { }
        _cts.Dispose();
    }
}
