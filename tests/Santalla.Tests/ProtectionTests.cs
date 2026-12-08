using System.Text.RegularExpressions;
using Santalla.Core.Models;
using Santalla.Protection;

namespace Santalla.Tests;

/// <summary>Fase 2: tiempo real, procesos, persistencia, ransomware, red e IPC (sin tocar el sistema real).</summary>
public class ProtectionTests : IDisposable
{
    private readonly TestEnv _env;

    public ProtectionTests()
    {
        var watched = TestEnv.NewDir("rt-");
        _env = new TestEnv(s => s.RealTime.ExtraPaths = [watched]);
        Watched = watched;
    }

    private string Watched { get; }

    private static async Task<ProtectionEvent?> WaitFor(EventBus bus, Func<ProtectionEvent, bool> match, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            var e = bus.Since(0).FirstOrDefault(match);
            if (e is not null) return e;
            await Task.Delay(200);
        }
        return null;
    }

    [Fact]
    public async Task Real_time_monitor_quarantines_a_new_malicious_file()
    {
        using var rt = _env.Runtime();
        await using var host = new ProtectionHost(rt, "prueba");
        await host.StartAsync();
        Assert.True(host.Status().WatchedRoots >= 1);

        var dropped = Path.Combine(Watched, "dropper.exe");
        await File.WriteAllTextAsync(dropped, "MZ " + TestEnv.LabMarker);
        var e = await WaitFor(host.Events, x => x.Kind == EventKind.FileThreat, TimeSpan.FromSeconds(20));
        Assert.NotNull(e);
        Assert.Equal("Cuarentena", e!.Action);
        Assert.False(File.Exists(dropped));
        Assert.Single(rt.Quarantine.List());

        // Un archivo benigno no genera eventos.
        await File.WriteAllTextAsync(Path.Combine(Watched, "nota.txt"), "hola");
        await Task.Delay(3000);
        Assert.Single(host.Events.Since(0), x => x.Kind == EventKind.FileThreat);
    }

    [Fact]
    public void Command_line_and_parent_child_heuristics()
    {
        using var rt = _env.Runtime();
        var rules = rt.Db.Behavior.ActiveRules("script").Select(r => (r, new Regex(r.Pattern, RegexOptions.IgnoreCase))).ToList();
        var encoded = "powershell.exe -nop -w hidden -enc " + new string('A', 60);
        var macro = ProcessMonitor.Evaluate(new ProcessInfo(10, 9, "powershell.exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", encoded, "WINWORD.EXE"), rules);
        Assert.Contains(macro, f => f.RuleId == "proc.office_child_shell");
        Assert.Contains(macro, f => f.RuleId == "cmd.ps.encoded_command");
        Assert.True(macro.Sum(f => f.Weight) >= rt.Settings.Scoring.SuspiciousThreshold);

        // Administración legítima: puntuación por debajo del umbral.
        var admin = ProcessMonitor.Evaluate(new ProcessInfo(11, 1, "powershell.exe", null, "powershell.exe -File C:\\scripts\\backup.ps1", "explorer.exe"), rules);
        Assert.True(admin.Sum(f => f.Weight) < rt.Settings.Scoring.SuspiciousThreshold);
    }

    [Fact]
    public void Persistence_monitor_reports_only_new_entries_after_baseline()
    {
        using var rt = _env.Runtime();
        var bus = new EventBus();
        var queued = new List<string>();
        var state = new Dictionary<string, string> { [@"HKCU\Run\OneDrive"] = @"C:\Program Files\OneDrive\OneDrive.exe" };
        var monitor = new PersistenceMonitor(rt, bus, queued.Add, () => new Dictionary<string, string>(state));
        Assert.Empty(monitor.Check()); // línea base

        var payload = _env.File("updater.exe", "MZ");
        state[@"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater"] = $"\"{payload}\" /silent";
        var changes = monitor.Check();
        Assert.Single(changes);
        Assert.Contains(payload, queued);
        Assert.Single(bus.Since(0), e => e.Kind == EventKind.Persistence);
        Assert.Empty(monitor.Check());
    }

    [Fact]
    public async Task Canary_modification_raises_critical_ransomware_alert()
    {
        using var rt = _env.Runtime();
        var bus = new EventBus();
        var guard = new RansomwareGuard(rt, bus);
        guard.Start([Watched]);
        Assert.Equal(3, guard.Canaries);
        var canary = Directory.GetFiles(Watched, "!0000_santalla_*").First();
        File.SetAttributes(canary, FileAttributes.Normal);
        await File.WriteAllBytesAsync(canary, System.Security.Cryptography.RandomNumberGenerator.GetBytes(512));
        guard.OnChange(canary, WatcherChangeTypes.Changed);
        var e = Assert.Single(bus.Since(0));
        Assert.Equal(EventSeverity.Critical, e.Severity);
        Assert.Equal(EventKind.Ransomware, e.Kind);

        // Un cambio en un archivo normal no dispara la alerta de señuelo.
        guard.OnChange(Path.Combine(Watched, "foto.jpg"), WatcherChangeTypes.Changed);
        Assert.Single(bus.Since(0));

        // Señuelos ajenos (otra sesión de protección) en carpetas protegidas: crearlos o retirarlos no alerta; modificarlos sí.
        var foreign = Path.Combine(Watched, "otra-sesion", "!0000_santalla_no_borrar.pdf");
        guard.OnChange(foreign, WatcherChangeTypes.Created);
        guard.OnChange(foreign, WatcherChangeTypes.Deleted);
        Assert.Single(bus.Since(0));
        guard.OnChange(foreign, WatcherChangeTypes.Changed);
        Assert.Equal(2, bus.Since(0).Count);

        // Fuera de las carpetas protegidas, un archivo con nombre de señuelo no es de nadie: no abre incidentes.
        guard.OnChange(Path.Combine(Path.GetTempPath(), "otra-carpeta", "!0000_santalla_no_borrar.pdf"), WatcherChangeTypes.Changed);
        Assert.Equal(2, bus.Since(0).Count);
    }

    [Fact]
    public void Network_table_is_readable()
    {
        var connections = NetworkMonitor.Connections();
        Assert.All(connections, c => Assert.InRange(c.RemotePort, 1, 65535));
    }

    [Fact]
    public async Task Ipc_returns_status_from_running_host()
    {
        using var rt = _env.Runtime();
        await using var host = new ProtectionHost(rt, "prueba-ipc");
        await host.StartAsync();
        using var cts = new CancellationTokenSource();
        // Nombre propio: en un equipo con el servicio instalado la tubería por defecto es la del servicio real.
        var pipe = "SantallaAV.Test." + Guid.NewGuid().ToString("N");
        var server = ProtectionIpc.ServeAsync(host, rt, cts.Token, pipe);
        var r = await ProtectionIpc.SendAsync(new ProtectionIpc.Request("status"), TimeSpan.FromSeconds(5), pipeName: pipe);
        Assert.NotNull(r);
        Assert.True(r!.Status!.Running);
        Assert.Equal("prueba-ipc", r.Status.Host);
        var bad = await ProtectionIpc.SendAsync(new ProtectionIpc.Request("disable"), TimeSpan.FromSeconds(5), pipeName: pipe);
        Assert.False(bad!.Ok);
        cts.Cancel();
        await server;
    }

    [Fact]
    public void Enrichment_requires_verified_reputation()
    {
        ReputationReport Vt(int mal) => new() { Source = "VirusTotal", Sha256 = new string('a', 64), Found = true, Malicious = mal, Undetected = 70 - mal };
        var mb = new ReputationReport { Source = "MalwareBazaar", Sha256 = new string('a', 64), Found = true };
        Assert.False(EnrichmentService.IsVerified(Vt(1), mb, 5));
        Assert.False(EnrichmentService.IsVerified(Vt(7), null, 5));
        Assert.True(EnrichmentService.IsVerified(Vt(7), mb, 5));
        Assert.True(EnrichmentService.IsVerified(Vt(20), null, 5));
    }

    public void Dispose()
    {
        _env.Dispose();
        try { Directory.Delete(Watched, true); } catch (IOException) { }
    }
}
