using Microsoft.Data.Sqlite;
using Santalla.Core;
using Santalla.Core.Config;
using Santalla.Core.Models;
using Santalla.Host;
using Santalla.Protection;

namespace Santalla.Tests;

/// <summary>Fase A: el servicio es el único escritor y atiende cada petición con la identidad real del cliente.</summary>
public class ServiceChannelTests : IDisposable
{
    private readonly TestEnv _env = new(s => s.Actions.OnMalicious = ThreatAction.Log);
    private readonly string _pipe = "SantallaAV.Test." + Guid.NewGuid().ToString("N");

    private async Task<(SantallaRuntime Rt, ProtectionHost Host, CancellationTokenSource Cts, Task Server)> StartServiceAsync()
    {
        var rt = _env.Runtime();
        var host = new ProtectionHost(rt, "prueba-canal");
        await host.StartAsync();
        var cts = new CancellationTokenSource();
        return (rt, host, cts, ProtectionIpc.ServeAsync(host, rt, cts.Token, _pipe));
    }

    private static async Task Stop((SantallaRuntime Rt, ProtectionHost Host, CancellationTokenSource Cts, Task Server) s)
    {
        s.Cts.Cancel();
        await s.Server;
        await s.Host.DisposeAsync();
        s.Rt.Dispose();
    }

    [Fact]
    public void Service_process_id_comes_from_the_service_manager_without_wmi()
    {
        // Si el servicio está instalado y en marcha en este equipo, el PID coincide con su proceso; si no, no hay PID.
        var running = System.Diagnostics.Process.GetProcessesByName("SantallaService").Select(p => p.Id).ToHashSet();
        var pid = ServiceBackend.ServiceProcessId();
        if (pid is null) Assert.Empty(running);
        else Assert.Contains(pid.Value, running);
    }

    [Fact]
    public void Wal_files_survive_the_writer_so_read_only_clients_can_open_the_database()
    {
        // Laboratorio 1607: con el servicio detenido, la GUI (sin permiso de escritura) fallaba con SQLite Error 14
        // porque SQLite borraba -wal/-shm al cerrar y un lector de solo lectura no puede crearlos.
        var dir = TestEnv.NewDir("wal-");
        var path = Path.Combine(dir, "t.db");
        var writer = new Santalla.Data.SqliteDb(path, "CREATE TABLE IF NOT EXISTS t (x INTEGER);");
        using (var c = writer.Open()) Santalla.Data.SqliteDb.Exec(c, "INSERT INTO t VALUES (1);");
        SqliteConnection.ClearAllPools();
        Assert.True(File.Exists(path + "-wal"), "-wal borrado al cerrar");
        Assert.True(File.Exists(path + "-shm"), "-shm borrado al cerrar");
        var reader = new Santalla.Data.SqliteDb(path, "", readOnly: true);
        using var r = reader.Open();
        Assert.Equal(1, Santalla.Data.SqliteDb.Scalar(r, "SELECT COUNT(*) FROM t"));
    }

    [Fact]
    public void Error_logs_include_the_inner_cause()
    {
        var ex = new TypeInitializationException("System.Management.ManagementPath", new DllNotFoundException("wminet_utils.dll"));
        var text = FileLog.Describe(ex);
        Assert.Contains("TypeInitializationException", text);
        Assert.Contains("DllNotFoundException: wminet_utils.dll", text);
    }

    [Fact]
    public async Task Protection_weakening_commands_require_an_elevated_administrator()
    {
        var svc = await StartServiceAsync();
        try
        {
            var backend = new ServiceBackend(_pipe, verifyServer: false);
            var r = await backend.ExclusionAsync(@"C:\Malware", add: true);
            if (PathSecurity.IsPrivilegedProcess())
                Assert.True(r.Ok, r.Message);
            else
            {
                Assert.False(r.Ok);
                Assert.True(r.NeedsElevation);
                Assert.DoesNotContain(@"C:\Malware", SantallaSettings.Load(_env.Paths.SettingsFile).Exclusions);
                Assert.True((await backend.WhitelistAsync(new string('a', 64), "x", add: true)).NeedsElevation);
                Assert.True((await backend.SetSecretAsync("virustotal", new string('k', 64))).NeedsElevation);
                Assert.True((await backend.UpdateSettingsAsync(new SettingsPatch { MaliciousThreshold = 99 })).NeedsElevation);
            }
        }
        finally { await Stop(svc); }
    }

    [Fact]
    public async Task Scans_run_in_the_service_and_isolation_is_confirmed_by_rescan()
    {
        var svc = await StartServiceAsync();
        try
        {
            var bad = _env.File("muestra.bin", "datos " + TestEnv.LabMarker);
            var benign = _env.File("nota.txt", "hola");
            var backend = new ServiceBackend(_pipe, verifyServer: false);
            var job = await backend.StartScanAsync(ScanKind.Custom, [_env.Work], useReputation: false);
            ScanJobStatus? s;
            var results = new List<ScanResult>();
            var index = 0;
            do
            {
                s = await backend.PollScanAsync(job, index);
                Assert.NotNull(s);
                results.AddRange(s!.Results);
                index = s.NextIndex;
                if (!s.Done) await Task.Delay(200);
            } while (!s.Done);
            Assert.Null(s.Error);
            Assert.Equal(2, s.Summary!.Files);
            var hit = Assert.Single(results, r => r.Assessment.Verdict == Verdict.Malicious);
            Assert.Equal("Santalla.Test.Marker", hit.Assessment.ThreatName);

            // Un archivo que el servicio no confirma como amenaza no se aísla a petición de un usuario normal.
            if (!PathSecurity.IsPrivilegedProcess())
            {
                var refused = await backend.QuarantineAsync(benign, "x", "prueba", null);
                Assert.False(refused.Ok);
                Assert.True(File.Exists(benign));
            }
            var ok = await backend.QuarantineAsync(bad, hit.Target.Hashes.Sha256, "prueba", hit.Assessment.ThreatName);
            Assert.True(ok.Ok, ok.Message);
            Assert.False(File.Exists(bad));
            Assert.Single(await backend.QuarantineListAsync());

            // Rutas inexistentes o relativas se rechazan.
            await Assert.ThrowsAsync<InvalidOperationException>(() => backend.StartScanAsync(ScanKind.Custom, ["relativa"], false));
        }
        finally { await Stop(svc); }
    }

    [Fact]
    public void Client_runtime_reads_but_cannot_write_protected_data()
    {
        using (var writer = _env.Runtime()) writer.Db.Operational.AddWhitelist(new string('b', 64), "escrito por el servicio");
        using var client = new SantallaRuntime(_env.Paths, RuntimeMode.Client);
        Assert.True(client.ReadOnly);
        Assert.Contains(client.Db.Operational.Whitelist(), w => w.Sha256 == new string('b', 64));
        var ex = Assert.Throws<SqliteException>(() => client.Db.Operational.AddWhitelist(new string('c', 64), "intento"));
        Assert.Equal(8, ex.SqliteErrorCode); // SQLITE_READONLY
    }

    [Fact]
    public void Settings_patch_is_validated_before_applying()
    {
        var s = new SantallaSettings();
        Assert.NotNull(new SettingsPatch { MaliciousThreshold = 30, SuspiciousThreshold = 40 }.ApplyTo(s));
        Assert.NotNull(new SettingsPatch { UserOptIn = ["fuente-inventada"] }.ApplyTo(s));
        Assert.NotNull(new SettingsPatch { UpdatePublicKeyPem = "no es una clave" }.ApplyTo(s));
        Assert.Equal(70, s.Scoring.MaliciousThreshold);
        Assert.Null(new SettingsPatch { Profile = UsageProfile.Commercial, UserOptIn = [FeedLicensing.SaneSecurity] }.ApplyTo(s));
        Assert.False(s.Feeds.SaneSecurityBlocked);
        Assert.True(s.Feeds.VirusShareBlocked);
    }

    public void Dispose() => _env.Dispose();
}
