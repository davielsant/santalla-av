using System.Security.Cryptography;
using Santalla.Core.Config;
using Santalla.Core.Models;
using Santalla.Data;
using Santalla.Engine.Signatures;
using Santalla.Feeds;
using Santalla.Intel.Rules;

namespace Santalla.Tests;

/// <summary>Ampliación de la base de firmas: conjuntos masivos de hashes, LOLDrivers, YARA-Forge, planificador.</summary>
public class FeedTests : IDisposable
{
    private readonly TestEnv _env = new();

    private static string Hex(byte[] b) => Convert.ToHexStringLower(b);

    [Fact]
    public async Task Hash_set_chunks_merge_and_lookup()
    {
        var a = Enumerable.Range(0, 5000).Select(_ => Hex(RandomNumberGenerator.GetBytes(16))).ToList();
        var b = Enumerable.Range(0, 5000).Select(_ => Hex(RandomNumberGenerator.GetBytes(16))).Concat(a.Take(100)).ToList();
        var dir = Path.Combine(_env.Work, "sets");
        Directory.CreateDirectory(dir);
        HashSetFile.WriteSortedChunk(new StringReader("# comentario\n" + string.Join('\n', a)), 16, Path.Combine(dir, "a.chunk"));
        HashSetFile.WriteSortedChunk(new StringReader(string.Join('\n', b)), 16, Path.Combine(dir, "b.chunk"));
        var target = Path.Combine(dir, "test.set");
        var n = HashSetFile.Merge([target, Path.Combine(dir, "a.chunk"), Path.Combine(dir, "b.chunk")], 16, target);
        Assert.Equal(10000, n); // 100 duplicados eliminados

        using var set = HashSetFile.Open(target)!;
        Assert.All(a.Concat(b).Take(2000), h => Assert.True(set.Contains(h)));
        Assert.False(set.Contains(Hex(RandomNumberGenerator.GetBytes(16))));

        // Integrado como motor: un archivo cuyo MD5 está en el conjunto se detecta.
        var sample = _env.File("x.bin", "contenido de prueba del conjunto");
        var md5 = Engine.Hashing.FileHasher.Compute(sample).Md5;
        var registry = new HashSetRegistry(Path.Combine(_env.Work, "registry"));
        var chunk = Path.Combine(_env.Work, "md5.chunk");
        HashSetFile.WriteSortedChunk(new StringReader(md5), 16, chunk);
        HashSetFile.Merge([chunk], 16, registry.PathOf("virusshare"));
        var t = TestEnv.Target(sample);
        var r = await new HashSetEngine(registry).AnalyzeAsync([t], CancellationToken.None);
        var weak = Assert.Single(r[t], f => f.RuleId == "hashset:virusshare");
        Assert.Equal(30, weak.Weight); // .bin no ejecutable: solo informativo

        // Mismo contenido con extensión ejecutable: señal fuerte.
        var exe = _env.File("x.exe", "contenido de prueba del conjunto");
        var te = TestEnv.Target(exe);
        var r2 = await new HashSetEngine(registry).AnalyzeAsync([te], CancellationToken.None);
        Assert.Equal(90, Assert.Single(r2[te]).Weight);

        // Una firma digital válida rebaja una coincidencia solo de lista masiva (FP comprobado en archivos de Windows).
        var scorer = new Engine.Scoring.RiskScorer(new ScoringPolicy());
        var signed = new Finding { Engine = "Authenticode", Category = FindingCategory.DigitalSignature, RuleId = "sig.valid:catalog", Weight = -30 };
        Assert.Equal(Verdict.Suspicious, scorer.Score(te, [.. r2[te], signed], null).Verdict);
        Assert.Equal(Verdict.Malicious, scorer.Score(te, r2[te], null).Verdict);
        registry.Dispose();
    }

    [Fact]
    public void LolDrivers_parser_separates_malicious_and_vulnerable()
    {
        var json = $$"""
            [{"Category":"vulnerable driver","Tags":["RTCore64.sys"],"KnownVulnerableSamples":[{"SHA256":"{{new string('a', 64)}}"},{"SHA256":"bad"}]},
             {"Category":"malicious","Tags":["evil.sys"],"KnownVulnerableSamples":[{"SHA256":"{{new string('b', 64)}}"}]},
             {"Category":"malicious","Tags":[]}]
            """;
        var (mal, vul) = LolDriversFeed.Parse(json);
        Assert.Equal("Malware.Driver.evil", Assert.Single(mal).Family);
        Assert.Equal("VulnerableDriver.RTCore64", Assert.Single(vul).Family);

        using var rt = _env.Runtime();
        rt.Db.Signatures.Upsert(mal, severity: 95);
        rt.Db.Signatures.Upsert(vul, severity: 55);
        Assert.Equal(95, rt.Db.Signatures.FindBySha256(new string('b', 64))!.Severity);
        Assert.Equal(55, rt.Db.Signatures.FindBySha256(new string('a', 64))!.Severity);
    }

    [Fact]
    public async Task Vulnerable_driver_is_suspicious_malicious_driver_is_malicious()
    {
        var vulnFile = _env.File("vuln.sys", "driver vulnerable simulado");
        var malFile = _env.File("mal.sys", "driver malicioso simulado");
        using var rt = _env.Runtime();
        Indicator I(string path, string fam) => new() { Type = IndicatorType.Sha256, Value = Engine.Hashing.FileHasher.Compute(path).Sha256, Source = "LOLDrivers", Family = fam, Confidence = 0.9 };
        rt.Db.Signatures.Upsert([I(vulnFile, "VulnerableDriver.X")], severity: 55);
        rt.Db.Signatures.Upsert([I(malFile, "Malware.Driver.Y")], severity: 95);
        var results = new List<ScanResult>();
        await rt.Scanner.ScanAsync(new Engine.ScanRequest { Kind = ScanKind.Custom, Paths = [vulnFile, malFile], UseReputation = false, OnResult = results.Add }, null, CancellationToken.None);
        Assert.Equal(Verdict.Suspicious, results.Single(r => r.Target.LogicalPath == vulnFile).Assessment.Verdict);
        Assert.Equal(Verdict.Malicious, results.Single(r => r.Target.LogicalPath == malFile).Assessment.Verdict);
    }

    [Fact]
    public void YaraForge_split_keeps_imports_private_dependencies_and_filters_licenses()
    {
        var text = """
            import "pe"
            import "math"

            private rule Is_PE { condition: uint16(0) == 0x5A4D }

            rule Good_One : tag {
              meta:
                license = "MIT"
                source_url = "https://example.test/r"
              strings: $a = "abc"
              condition: Is_PE and $a
            }

            rule Nc_Rule {
              meta:
                license = "CC BY-NC 4.0"
              condition: true
            }
            """;
        var b = YaraForgeSource.Split(text, new AbuseChSettings().AcceptedRuleLicenses, acceptNonCommercial: false);
        var r = Assert.Single(b.YaraRules);
        Assert.Equal("Good_One", r.Name);
        Assert.Contains("import \"pe\"", r.Text);
        Assert.Contains("private rule Is_PE", r.Text);
        Assert.Equal("https://example.test/r", r.Reference);
        Assert.Equal(1, b.Rejected);
        Assert.Equal(2, YaraForgeSource.Split(text, new AbuseChSettings().AcceptedRuleLicenses, acceptNonCommercial: true).YaraRules.Count);
    }

    private sealed class FakeFeed(string name, bool ok) : IFeed
    {
        public int Runs;
        public string Name => name;
        public bool Enabled => true;
        public TimeSpan Interval => TimeSpan.FromHours(1);
        public Task<FeedResult> RunAsync(CancellationToken ct) { Runs++; return ok ? Task.FromResult(new FeedResult(true, "ok", 1)) : throw new IOException("sin red"); }
    }

    [Fact]
    public async Task Scheduler_respects_intervals_and_isolates_failures()
    {
        using var rt = _env.Runtime();
        var good = new FakeFeed("bueno", true);
        var bad = new FakeFeed("malo", false);
        var s = new FeedScheduler([bad, good], rt.Db.Operational, Core.NullLog.Instance);
        var r1 = await s.RunDueAsync(false, null, CancellationToken.None);
        Assert.Equal(2, r1.Count);
        Assert.False(r1[0].Result.Ok);
        Assert.True(r1[1].Result.Ok);
        Assert.Empty(await s.RunDueAsync(false, null, CancellationToken.None));
        Assert.Single(await s.RunDueAsync(true, ["bueno"], CancellationToken.None));
        Assert.Equal(2, good.Runs);
        Assert.Contains(s.Status(), x => x.Name == "malo" && x.LastOk == false);
    }

    [Fact]
    public void Secrets_are_readable_with_machine_scope_and_legacy_user_scope()
    {
        var store = new Intel.Secrets.SecretStore(Path.Combine(_env.Work, "secrets"));
        store.Set("virustotal", "clave-de-prueba-123");
        Assert.Equal("clave-de-prueba-123", store.Get("virustotal"));
        // Formato anterior (DPAPI de usuario sin etiqueta) sigue funcionando.
        var legacy = System.Security.Cryptography.ProtectedData.Protect("antigua"u8.ToArray(), System.Text.Encoding.UTF8.GetBytes("Santalla.Secrets.v1"), DataProtectionScope.CurrentUser);
        File.WriteAllBytes(Path.Combine(_env.Work, "secrets", "abusech.bin"), legacy);
        Assert.Equal("antigua", store.Get("abusech"));
    }

    public void Dispose() => _env.Dispose();
}
