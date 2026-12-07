using System.IO.Compression;
using System.Text;
using Santalla.Core.Models;
using Santalla.Engine;

namespace Santalla.Tests;

/// <summary>Análisis completo de extremo a extremo sin Internet (YARA real, heurística, firmas, cuarentena).</summary>
public class ScanIntegrationTests : IDisposable
{
    private readonly TestEnv _env = new();

    private async Task<(ScanSummary Summary, List<ScanResult> All)> Scan(Host.SantallaRuntime rt, ThreatAction? action = null, params string[] paths)
    {
        var all = new List<ScanResult>();
        var summary = await rt.Scanner.ScanAsync(new ScanRequest
        {
            Kind = ScanKind.Custom,
            Paths = paths.Length == 0 ? [_env.Work] : paths,
            UseReputation = false,
            OnMaliciousOverride = action ?? ThreatAction.Log,
            OnResult = all.Add,
        }, null, CancellationToken.None);
        return (summary, all);
    }

    [Fact]
    public async Task Offline_scan_classifies_lab_corpus()
    {
        var marker = _env.File("sample.bin", "datos " + TestEnv.LabMarker + " fin");
        var text = _env.File("readme.txt", "texto normal");
        using (var z = ZipFile.Open(Path.Combine(_env.Work, "pack.zip"), ZipArchiveMode.Create))
        using (var s = z.CreateEntry("inner/payload.dat").Open())
            s.Write(Encoding.ASCII.GetBytes(TestEnv.LabMarker));
        var unknownExe = _env.File("tool.exe", File.ReadAllBytes(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "notepad.exe"))[..4096]);

        using var rt = _env.Runtime();
        Assert.True(rt.Yara.IsAvailable, "YARA debe estar disponible (tools\\yara)");
        var (summary, all) = await Scan(rt);

        ScanResult R(string p) => all.Single(r => r.Target.LogicalPath == p);
        Assert.Equal(Verdict.Malicious, R(marker).Assessment.Verdict);
        Assert.Equal("Santalla.Lab.Simulated", R(marker).Assessment.ThreatName);
        Assert.Equal(Verdict.Safe, R(text).Assessment.Verdict);
        Assert.Equal(Verdict.Malicious, R(Path.Combine(_env.Work, "pack.zip")).Assessment.Verdict);
        Assert.Contains(all, r => r.Target.LogicalPath.EndsWith(">inner/payload.dat") && r.Assessment.Verdict == Verdict.Malicious);
        Assert.NotEqual(Verdict.Safe, R(unknownExe).Assessment.Verdict);
        Assert.Equal(4, summary.FilesScanned);
        Assert.Equal(0, summary.Errors);
    }

    [Fact]
    public async Task Blacklist_whitelist_and_cache()
    {
        var f = _env.File("x.dat", "contenido arbitrario");
        using var rt = _env.Runtime();
        var sha = Engine.Hashing.FileHasher.Compute(f).Sha256;

        rt.Db.Operational.AddBlacklist(sha, "Test.Blacklisted", "prueba");
        var (_, r1) = await Scan(rt, null, f);
        Assert.Equal(Verdict.Malicious, r1[0].Assessment.Verdict);

        // Segundo análisis: se reutiliza el veredicto en caché (mismas versiones de contenido).
        var (_, r2) = await Scan(rt, null, f);
        Assert.True(r2[0].FromCache);

        rt.Db.Operational.AddWhitelist(sha, "falso positivo confirmado");
        var (_, r3) = await Scan(rt, null, f);
        Assert.Equal(Verdict.Safe, r3[0].Assessment.Verdict);
    }

    [Fact]
    public async Task Cached_verdict_is_invalidated_when_rules_change()
    {
        var note = _env.File("LEEME.txt", "Ejemplo de prueba sin indicadores");
        using var rt = _env.Runtime();
        var (_, r1) = await Scan(rt, null, note);
        Assert.Equal(Verdict.Safe, r1[0].Assessment.Verdict);
        Assert.True((await Scan(rt, null, note)).All[0].FromCache);

        // Una regla nueva que afecta al archivo debe forzar un nuevo análisis.
        rt.Db.Behavior.Upsert([new Data.BehaviorRule("test.rule", "script", "sin indicadores", 40, "regla de prueba", ".txt", true, "test", 1, ValidationState.Active)]);
        await Task.Delay(10);
        var (_, r3) = await Scan(rt, null, note);
        Assert.False(r3[0].FromCache);
        Assert.Equal(Verdict.Suspicious, r3[0].Assessment.Verdict);
    }

    [Fact]
    public async Task Malicious_file_goes_to_quarantine_and_can_be_restored()
    {
        var f = _env.File("drop.bin", TestEnv.LabMarker);
        using var rt = _env.Runtime();
        var (summary, _) = await Scan(rt, ThreatAction.Quarantine);
        var det = Assert.Single(summary.Detections);
        Assert.NotNull(det.QuarantineId);
        Assert.False(File.Exists(f));

        var incidents = rt.Db.Operational.Incidents();
        Assert.Contains(incidents, i => i.Status == "Quarantined" && i.Sha256 == det.Target.Hashes.Sha256);

        var restored = rt.Quarantine.Restore(det.QuarantineId!.Value);
        Assert.Equal(TestEnv.LabMarker, File.ReadAllText(restored));
    }

    [Fact]
    public async Task Exclusions_and_data_directory_are_skipped()
    {
        _env.File("excluded/hit.bin", TestEnv.LabMarker);
        using var rt = _env.Runtime();
        rt.Settings.Exclusions.Add(Path.Combine(_env.Work, "excluded"));
        var (summary, _) = await Scan(rt, null, _env.Work, rt.Paths.Root);
        Assert.Empty(summary.Detections);
    }

    public void Dispose() => _env.Dispose();
}
