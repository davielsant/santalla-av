using Santalla.Core;
using Santalla.Core.Models;
using Santalla.Host;

namespace Santalla.Protection;

/// <summary>
/// Protección en tiempo real (Fase 2), alojable en el servicio Windows o, si no está instalado, en la GUI.
/// Coordina los monitores, el planificador de fuentes y el autoenriquecimiento.
/// </summary>
public sealed class ProtectionHost : IAsyncDisposable
{
    private readonly SantallaRuntime _rt;
    private readonly string _hostName;
    private readonly CancellationTokenSource _cts = new();
    private readonly List<Task> _loops = [];
    private readonly List<string> _warnings = [];
    private RealTimeFileMonitor? _files;
    private ProcessMonitor? _processes;
    private PersistenceMonitor? _persistence;
    private TamperMonitor? _tamper;
    private RansomwareGuard? _ransomware;
    private NetworkMonitor? _network;
    private EnrichmentService? _enrichment;
    private DateTimeOffset? _started;

    public EventBus Events { get; } = new();

    public ProtectionHost(SantallaRuntime rt, string hostName)
    {
        _rt = rt;
        _hostName = hostName;
        Events.Published += Record;
    }

    private volatile bool _ready;

    /// <summary>True solo cuando todos los monitores ya están en marcha (nunca durante el arranque).</summary>
    public bool Running => _ready;
    /// <summary>Arrancando: cargando firmas de clamd, compilando reglas o iniciando monitores.</summary>
    public bool Starting => _started is not null && !_ready;

    public async Task StartAsync(CancellationToken ct = default)
    {
        if (_started is not null) return;
        var s = _rt.Settings.RealTime;
        _started = DateTimeOffset.UtcNow;
        var session = _rt.Db.Operational.BeginScan(ScanKind.RealTime, $"Protección en tiempo real ({_hostName})");

        if (_rt.Settings.ClamAv.Enabled && _rt.ClamAvManager.IsInstalled)
        {
            if (!await _rt.ClamAvManager.EnsureDaemonAsync(_rt.ClamAv.Client, ct)) _warnings.Add("clamd no disponible: ClamAV no participa en el tiempo real");
            _rt.ClamAv.Probe(force: true);
        }
        await _rt.Yara.EnsureCompiledAsync(ct);

        _files = new RealTimeFileMonitor(_rt, Events, session);
        if (s.Enabled) _files.Start();
        if (s.RansomwareCanaries)
        {
            _ransomware = new RansomwareGuard(_rt, Events);
            _ransomware.Start();
            _files.Changed += _ransomware.OnChange;
        }
        if (s.ProcessMonitor)
        {
            _processes = new ProcessMonitor(_rt, Events, _files.Enqueue);
            try { _processes.Start(); }
            catch (Exception ex)
            {
                // WMI puede faltar o estar dañado (p. ej. Windows 10 1607 sin actualizar): el resto de la protección sigue.
                _rt.Log.Error("Monitor de procesos no disponible", ex);
                _warnings.Add("Monitor de procesos no disponible: " + FileLog.Describe(ex));
                _processes = null;
            }
        }
        if (s.PersistenceMonitor) _persistence = new PersistenceMonitor(_rt, Events, _files.Enqueue);
        if (s.TamperMonitor) _tamper = new TamperMonitor(_rt, Events);
        if (s.NetworkMonitor) _network = new NetworkMonitor(_rt, Events, _files.Enqueue);
        _enrichment = new EnrichmentService(_rt, Events, _files.Enqueue);

        var token = _cts.Token;
        if (_persistence is not null) _loops.Add(Loop("persistencia", TimeSpan.FromSeconds(Math.Max(10, s.PersistenceIntervalSeconds)), () => _persistence.Check(), token));
        if (_tamper is not null) _loops.Add(Loop("manipulación", TimeSpan.FromSeconds(30), () => _tamper.Check(), token));
        if (_network is not null) _loops.Add(Loop("red", TimeSpan.FromSeconds(Math.Max(10, s.NetworkIntervalSeconds)), () => _network.Check(), token));
        _loops.Add(LoopAsync("fuentes", TimeSpan.FromMinutes(5), async () =>
        {
            var results = await _rt.Feeds.RunDueAsync(force: false, only: null, token);
            foreach (var (feed, r) in results.Where(r => !r.Result.Ok))
                Events.Publish(new ProtectionEvent { Kind = EventKind.Update, Severity = EventSeverity.Warning, Title = $"Error al actualizar {feed}", Detail = r.Message });
            _enrichment.Process();
        }, token));
        // Supervisión de motores: si clamd muere (falta de memoria, actualización fallida) se vuelve a arrancar.
        if (_rt.Settings.ClamAv.Enabled && _rt.ClamAvManager.IsInstalled)
            _loops.Add(LoopAsync("motores", TimeSpan.FromMinutes(2), async () =>
            {
                _rt.ClamAv.Probe(force: true);
                if (_rt.ClamAv.IsAvailable) return;
                var ok = await _rt.ClamAvManager.EnsureDaemonAsync(_rt.ClamAv.Client, token);
                _rt.ClamAv.Probe(force: true);
                Events.Publish(new ProtectionEvent
                {
                    Kind = EventKind.Health, Severity = EventSeverity.Warning,
                    Title = ok ? "clamd no respondía y se ha reiniciado" : "clamd no responde: ClamAV no participa en el análisis",
                });
            }, token));
        // Integridad (una vez por arranque, en segundo plano): programa frente al manifiesto y bases SQLite.
        _loops.Add(Task.Run(() =>
        {
            var problems = Host.Integrity.Check(_rt);
            if (problems.Count == 0) { _rt.Log.Info("Integridad: programa y bases verificados"); return; }
            _rt.Log.Audit("INTEGRITY_FAILED", string.Join(" | ", problems.Take(20)));
            Events.Publish(new ProtectionEvent
            {
                Kind = EventKind.Health, Severity = EventSeverity.Critical, Title = "Comprobación de integridad fallida",
                Detail = Core.Validation.Clip(string.Join(" · ", problems), 600),
            });
        }, token));
        _rt.Log.Audit("PROTECTION_START", $"host={_hostName} raíces={_files.WatchedRoots} procesos={_processes?.Mode ?? "no"}");
        _ready = true;
        Events.Publish(new ProtectionEvent { Kind = EventKind.Health, Severity = EventSeverity.Info, Title = "Protección en tiempo real activada", Detail = string.Join(" · ", _warnings) });
    }

    private Task Loop(string name, TimeSpan every, Action action, CancellationToken ct) =>
        LoopAsync(name, every, () => { action(); return Task.CompletedTask; }, ct);

    private Task LoopAsync(string name, TimeSpan every, Func<Task> action, CancellationToken ct) => Task.Run(async () =>
    {
        while (!ct.IsCancellationRequested)
        {
            try { await action(); }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { _rt.Log.Error($"Protección: fallo en el ciclo de {name}", ex); }
            try { await Task.Delay(every, ct); } catch (OperationCanceledException) { break; }
        }
    }, ct);

    /// <summary>Los eventos que no son de archivo (ya registrados por el orquestador) se guardan como incidentes.</summary>
    private void Record(ProtectionEvent e)
    {
        _rt.Log.Info($"[{e.Severity}] {e.Title} {e.Path} {e.Detail}");
        if (e.Kind is EventKind.FileThreat or EventKind.Health or EventKind.Update) return;
        var verdict = e.Severity >= EventSeverity.Threat ? Verdict.Malicious : Verdict.Suspicious;
        var sha = e.Path is not null && File.Exists(e.Path) ? TryHash(e.Path) : "";
        _rt.Db.Operational.AddIncident(null, new ScanResult
        {
            Target = new ScanTarget { PhysicalPath = e.Path ?? "", LogicalPath = e.Path ?? $"[{e.Kind}]", Hashes = new FileHashes(sha, "", "", 0) },
            Assessment = new Assessment
            {
                Verdict = verdict,
                Score = e.Severity >= EventSeverity.Threat ? 80 : 45,
                ThreatName = e.Title,
                Findings = [],
                Explanation = [e.Detail ?? ""],
            },
        }, e.Action ?? "Alerta", e.Severity == EventSeverity.Critical ? "Open" : "Logged");
    }

    private static string TryHash(string path)
    {
        try { return Engine.Hashing.FileHasher.Compute(path).Sha256; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return ""; }
    }

    public ProtectionStatus Status() => new()
    {
        Running = Running,
        Starting = Starting,
        Host = _hostName,
        StartedAt = _started,
        FileMonitor = _files?.WatchedRoots > 0,
        WatchedRoots = _files?.WatchedRoots ?? 0,
        ProcessMonitor = _processes is not null,
        ProcessMonitorMode = _processes?.Mode ?? "desactivado",
        PersistenceMonitor = _persistence is not null,
        TamperMonitor = _tamper is not null,
        RansomwareGuard = _ransomware is not null,
        Canaries = _ransomware?.Canaries ?? 0,
        NetworkMonitor = _network is not null,
        FilesScanned = _files?.Scanned ?? 0,
        Threats = _files?.Threats ?? 0,
        QueueLength = _files?.QueueLength ?? 0,
        EventsLastId = Events.Since(0).LastOrDefault()?.Id ?? 0,
        Warnings = _warnings,
    };

    /// <summary>Análisis bajo demanda de un archivo por la misma ruta que el tiempo real.</summary>
    public void Enqueue(string path) => _files?.Enqueue(path);

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        try { await Task.WhenAll(_loops).WaitAsync(TimeSpan.FromSeconds(10)); }
        catch (Exception ex) when (ex is OperationCanceledException or TimeoutException) { }
        _files?.Dispose();
        _processes?.Dispose();
        // Los señuelos solo se mantienen con el servicio permanente; una sesión temporal los retira.
        if (_hostName != "servicio") _ransomware?.RemoveCanaries();
        if (_started is not null) _rt.Log.Audit("PROTECTION_STOP", _hostName);
        _ready = false;
        _started = null;
        _cts.Dispose();
    }
}
