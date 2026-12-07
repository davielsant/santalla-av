using Santalla.Core.Models;
using Santalla.IntelManager.Pipeline;

namespace Santalla.Tests;

/// <summary>Toda regla nueva: sintaxis → corpus benigno → laboratorio → aprobación humana → activación.</summary>
public class YaraPipelineTests : IDisposable
{
    private readonly TestEnv _env = new();

    [Fact]
    public async Task Rules_are_validated_and_require_human_approval()
    {
        using var rt = _env.Runtime();
        Assert.NotNull(rt.YaraCli);
        var benign = _env.File("benign/notepad.exe", File.ReadAllBytes(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "notepad.exe")));
        var lab = _env.File("lab/sample.bin", TestEnv.LabMarker);

        var hexMarker = string.Join(' ', System.Text.Encoding.ASCII.GetBytes("LAB-SIMULATED").Select(b => b.ToString("X2")));
        var (good, _) = rt.Db.Yara.Add(new YaraRuleSource("good", "test", "CC0", $"rule Good_Rule {{ strings: $a = {{ {hexMarker} }} condition: $a }}"));
        var (fp, _) = rt.Db.Yara.Add(new YaraRuleSource("fp", "test", "CC0", "rule Too_Broad { condition: uint16(0) == 0x5A4D }"));
        var (broken, _) = rt.Db.Yara.Add(new YaraRuleSource("broken", "test", "CC0", "rule Broken { strings: $a = \"x\" condition: $b }"));
        var (slow, _) = rt.Db.Yara.Add(new YaraRuleSource("slow", "test", "CC0", "rule Slow { strings: $a = { 00 ?? } condition: $a }"));

        // Una regla propuesta no puede aprobarse sin validar ni cargarse en el motor.
        Assert.False(rt.Db.Yara.Approve(good, "analista"));
        var activeBefore = rt.Db.Yara.Count(ValidationState.Approved, ValidationState.Active);

        var v = await new YaraValidator(rt.YaraCli!, rt.Db.Yara, rt.Paths.Temp, Core.NullLog.Instance)
            .ValidateProposedAsync([benign], [lab], CancellationToken.None);
        var rules = rt.Db.Yara.List().ToDictionary(r => r.Id);
        Assert.Equal(4, v.Checked);
        Assert.True(v.Validated == 1, string.Join("\n", rules.Values.Select(r => $"{r.Name} {r.State} b={r.BenignHits} l={r.LabHits} {r.LastError}")));
        Assert.Equal(ValidationState.Validated, rules[good].State);
        Assert.Equal(1, rules[good].LabHits);
        Assert.Equal(ValidationState.Rejected, rules[fp].State);
        Assert.Equal(1, rules[fp].BenignHits);
        Assert.Equal(ValidationState.Rejected, rules[broken].State);
        Assert.Equal(ValidationState.Rejected, rules[slow].State);
        Assert.Equal(activeBefore, rt.Db.Yara.Count(ValidationState.Approved, ValidationState.Active));

        Assert.True(rt.Db.Yara.Approve(good, "analista"));
        Assert.Equal(activeBefore + 1, rt.Db.Yara.Count(ValidationState.Approved, ValidationState.Active));
        Assert.NotNull(await rt.Yara.EnsureCompiledAsync(CancellationToken.None));
        Assert.Equal(activeBefore + 1, rt.Yara.LoadedRuleUnits);
    }

    [Fact]
    public async Task Active_set_survives_a_broken_rule()
    {
        using var rt = _env.Runtime();
        var before = rt.Db.Yara.Count(ValidationState.Active);
        // Inserción directa como activa (simula una base corrupta): el motor la aísla y sigue protegiendo.
        rt.Db.Yara.Add(new YaraRuleSource("corrupt", "test", "CC0", "rule Corrupt { condition: nope }"), ValidationState.Active);
        var compiled = await rt.Yara.EnsureCompiledAsync(CancellationToken.None);
        Assert.True(compiled is not null, string.Join("\n", rt.Yara.RejectedUnits) + "\n" +
            string.Join("\n", Directory.GetFiles(rt.Paths.Logs, "santalla-*.log").Select(File.ReadAllText)));
        Assert.Equal(before, rt.Yara.LoadedRuleUnits);
        Assert.Single(rt.Yara.RejectedUnits);
    }

    [Fact]
    public void Hash_promotion_discards_benign_corpus_matches()
    {
        using var rt = _env.Runtime();
        var benignSha = new string('1', 64);
        var badSha = new string('2', 64);
        rt.Db.Intel.UpsertIndicators(
        [
            new Indicator { Type = IndicatorType.Sha256, Value = benignSha, Source = "feed", Confidence = 0.9, Validation = ValidationState.Validated },
            new Indicator { Type = IndicatorType.Sha256, Value = badSha, Source = "feed", Confidence = 0.9, Validation = ValidationState.Validated, Family = "X" },
            new Indicator { Type = IndicatorType.Sha256, Value = new string('3', 64), Source = "feed", Confidence = 0.3, Validation = ValidationState.Validated },
        ]);
        var (promoted, fps) = new IntelPipeline(rt.Db, new IntelManager.ManagerSettings(), Core.NullLog.Instance)
            .PromoteHashes(new HashSet<string> { benignSha });
        Assert.Equal(1, promoted);
        Assert.Equal(1, fps);
        Assert.NotNull(rt.Db.Signatures.FindBySha256(badSha));
        Assert.Null(rt.Db.Signatures.FindBySha256(benignSha));
        Assert.Equal(ValidationState.FalsePositive, rt.Db.Intel.Find(IndicatorType.Sha256, benignSha)!.Validation);
    }

    public void Dispose() => _env.Dispose();
}
