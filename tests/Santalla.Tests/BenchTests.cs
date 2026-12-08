using System.Diagnostics;
using System.Text;
using Santalla.Core.Models;
using Santalla.Engine;

namespace Santalla.Tests;

/// <summary>
/// Banco de falsos positivos sobre software legítimo instalado (System32, Program Files). No se ejecuta en la suite
/// normal: solo con SANTALLA_BENCH=1. Escribe el informe en .lab\bench\. Usa el motor completo salvo ClamAV y la
/// reputación en línea (el objetivo es medir el motor propio: heurística, YARA, firmas locales y Authenticode).
/// </summary>
public class BenchTests
{
    private static bool Enabled => Environment.GetEnvironmentVariable("SANTALLA_BENCH") == "1";

    [Fact]
    public async Task Benign_corpus_false_positives()
    {
        if (!Enabled) return;
        var max = int.TryParse(Environment.GetEnvironmentVariable("SANTALLA_BENCH_MAX"), out var m) ? m : 4000;
        // SANTALLA_BENCH_ROOTS (separadas por ';') sustituye las raíces por defecto, p. ej. un node_modules para scripts.
        var roots = Environment.GetEnvironmentVariable("SANTALLA_BENCH_ROOTS") is { Length: > 0 } custom
            ? custom.Split(';', StringSplitOptions.RemoveEmptyEntries)
            : new[]
            {
                Environment.SystemDirectory,
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            };
        var exts = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".exe", ".dll", ".sys", ".ps1", ".psm1", ".js", ".vbs", ".bat", ".cmd", ".py", ".hta", ".docx", ".docm", ".xlsx", ".xlsm", ".pdf", ".rtf", ".lnk", ".one" };
        var files = new List<string>();
        var opts = new EnumerationOptions { IgnoreInaccessible = true, RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (var root in roots.Where(Directory.Exists))
            files.AddRange(Directory.EnumerateFiles(root, "*", opts).Where(f => exts.Contains(Path.GetExtension(f))).Take(max / roots.Length));

        // SANTALLA_BENCH_CLAMAV=1 usa el clamd ya en marcha (el del servicio) para medir el coste real de ClamAV.
        var clam = Environment.GetEnvironmentVariable("SANTALLA_BENCH_CLAMAV") == "1";
        // SANTALLA_BENCH_PROFILE=LowImpact|Balanced|Intensive para comparar perfiles de rendimiento.
        var profile = Enum.TryParse<Core.Config.PerformanceProfile>(Environment.GetEnvironmentVariable("SANTALLA_BENCH_PROFILE"), out var p)
            ? p : Core.Config.PerformanceProfile.Balanced;
        using var env = new TestEnv(s => { s.ClamAv.Enabled = clam; s.Limits.Profile = profile; });
        using var rt = env.Runtime();
        var results = new List<ScanResult>();
        var sw = Stopwatch.StartNew();
        var summary = await rt.Scanner.ScanAsync(new ScanRequest
        {
            Kind = ScanKind.Custom, Paths = files, UseReputation = false, OnResult = r => { lock (results) results.Add(r); },
        }, null, CancellationToken.None);
        sw.Stop();

        var top = results.Where(r => r.Target.ContainerPath is null).ToList();
        var ruleHits = top.SelectMany(r => r.Assessment.Findings.Where(f => f.Weight > 0).Select(f => f.RuleId)).GroupBy(x => x)
            .OrderByDescending(g => g.Count()).Select(g => $"  {g.Key,-34} {g.Count(),6}");
        var sb = new StringBuilder();
        sb.AppendLine($"Raíces: {string.Join("; ", roots)} · ClamAV: {(clam ? "sí" : "no")} · perfil {profile}");
        sb.AppendLine($"Banco de falsos positivos {DateTime.Now:yyyy-MM-dd HH:mm} · lógica {ScanOrchestrator.LogicVersion}");
        sb.AppendLine($"Archivos: {top.Count} en {sw.Elapsed.TotalSeconds:F0} s ({top.Count / Math.Max(1, sw.Elapsed.TotalSeconds):F0}/s) · errores {summary.Errors}");
        foreach (var g in top.GroupBy(r => r.Assessment.Verdict).OrderBy(g => g.Key))
            sb.AppendLine($"  {g.Key,-11} {g.Count(),6}  ({100.0 * g.Count() / Math.Max(1, top.Count):F2} %)");
        sb.AppendLine("Reglas con hallazgos positivos (archivos):");
        foreach (var l in ruleHits) sb.AppendLine(l);
        sb.AppendLine("Falsos positivos (Sospechoso o Malicioso):");
        foreach (var r in top.Where(r => r.Assessment.Verdict >= Verdict.Suspicious).OrderByDescending(r => r.Assessment.Score))
            sb.AppendLine($"  [{r.Assessment.Verdict} {r.Assessment.Score}] {r.Target.LogicalPath}  ← {string.Join(" | ", r.Assessment.Findings.Where(f => f.Weight > 0).Select(f => f.RuleId))}");

        var dir = Path.Combine(Path.GetDirectoryName(TestEnv.BaseDir)!, "bench");
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, $"fp-{DateTime.Now:yyyyMMdd-HHmmss}.txt"), sb.ToString());
        Assert.True(top.Count > 100);
    }
}
