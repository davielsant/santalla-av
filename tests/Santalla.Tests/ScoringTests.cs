using Santalla.Core.Config;
using Santalla.Core.Models;
using Santalla.Engine.Scoring;
using Santalla.Intel.Secrets;
using Santalla.Intel.VirusTotal;

namespace Santalla.Tests;

public class ScoringTests : IDisposable
{
    private readonly TestEnv _env = new();
    private readonly ScoringPolicy _policy = new();
    private RiskScorer Scorer => new(_policy);

    private ScanTarget Exe() => TestEnv.Target(_env.File("app.exe", "MZ fake"));
    private ScanTarget Txt() => TestEnv.Target(_env.File("notes.txt", "hola"));

    private static Finding F(FindingCategory cat, int weight, string engine = "test", string? threat = "T", double conf = 1) =>
        new() { Engine = engine, Category = cat, RuleId = $"{engine}.{cat}.{weight}", Weight = weight, ThreatName = threat, Confidence = conf };

    private VirusTotalProvider Vt()
    {
        using var rt = _env.Runtime();
        return new VirusTotalProvider(new VirusTotalSettings(), rt.Db.Intel, new SecretStore(_env.Paths.Secrets), Core.NullLog.Instance);
    }

    [Fact]
    public void Executable_without_any_evidence_is_unknown_not_safe()
    {
        var a = Scorer.Score(Exe(), [], null);
        Assert.Equal(Verdict.Unknown, a.Verdict);
    }

    [Fact]
    public void Non_executable_without_findings_is_safe()
    {
        Assert.Equal(Verdict.Safe, Scorer.Score(Txt(), [], null).Verdict);
    }

    [Fact]
    public void VirusTotal_zero_detections_alone_does_not_make_exe_safe()
    {
        // Recién enviado a VT, 0 detecciones: no es evidencia de legitimidad.
        var report = new ReputationReport
        {
            Source = "VirusTotal", Sha256 = new string('a', 64), Found = true, Undetected = 70,
            FirstSubmissionDate = DateTimeOffset.UtcNow.AddDays(-1),
        };
        var findings = Vt().Interpret(report, _policy);
        Assert.Empty(findings);
        Assert.Equal(Verdict.Unknown, Scorer.Score(Exe(), findings, report).Verdict);
    }

    [Fact]
    public void VirusTotal_single_engine_detection_is_not_malicious()
    {
        var report = new ReputationReport
        {
            Source = "VirusTotal", Sha256 = new string('a', 64), Found = true, Malicious = 1, Undetected = 69,
            EngineDetections = new Dictionary<string, string> { ["EngineX"] = "Gen:Heur.1" },
        };
        var a = Scorer.Score(Exe(), Vt().Interpret(report, _policy), report);
        Assert.True(a.Verdict < Verdict.Malicious, $"veredicto {a.Verdict} score {a.Score}");
    }

    [Fact]
    public void VirusTotal_many_engines_is_malicious()
    {
        var report = new ReputationReport { Source = "VirusTotal", Sha256 = new string('a', 64), Found = true, Malicious = 40, Undetected = 30, ThreatLabel = "trojan.agent" };
        var a = Scorer.Score(Exe(), Vt().Interpret(report, _policy), report);
        Assert.Equal(Verdict.Malicious, a.Verdict);
        Assert.Equal("trojan.agent", a.ThreatName);
    }

    [Fact]
    public void Heuristics_alone_are_capped_below_malicious()
    {
        var findings = new[] { F(FindingCategory.Heuristic, 45), F(FindingCategory.Heuristic, 40), F(FindingCategory.Heuristic, 35) };
        var a = Scorer.Score(Exe(), findings, null);
        Assert.Equal(Verdict.Suspicious, a.Verdict);
        Assert.Equal(_policy.HeuristicCap, a.Score);
    }

    [Fact]
    public void Valid_signature_with_single_strong_source_is_suspicious_not_malicious()
    {
        // Caso real: ClamAV "Win.Virus.Expiro" sobre wpscloudsvr.exe con firma válida de WPS → falso positivo.
        var findings = new[] { F(FindingCategory.ClamAv, 90, "ClamAV", "Win.Virus.Expiro"), F(FindingCategory.DigitalSignature, -30, threat: null) };
        var a = Scorer.Score(Exe(), findings, null);
        Assert.Equal(Verdict.Suspicious, a.Verdict);
        Assert.Equal("Win.Virus.Expiro", a.ThreatName);
    }

    [Fact]
    public void Valid_signature_does_not_cancel_corroborated_detection()
    {
        var findings = new[]
        {
            F(FindingCategory.ClamAv, 90, "ClamAV", "Win.Trojan.X"), F(FindingCategory.Yara, 85, "YARA", "Trojan_X"),
            F(FindingCategory.DigitalSignature, -30, threat: null),
        };
        Assert.Equal(Verdict.Malicious, Scorer.Score(Exe(), findings, null).Verdict);
    }

    [Fact]
    public void Blacklist_wins_over_signature_corroboration_rule()
    {
        var findings = new[] { F(FindingCategory.Blacklist, 100, "Blacklist", "Usuario"), F(FindingCategory.DigitalSignature, -30, threat: null) };
        Assert.Equal(Verdict.Malicious, Scorer.Score(Exe(), findings, null).Verdict);
    }

    [Fact]
    public void Unsigned_single_strong_source_is_still_malicious()
    {
        Assert.Equal(Verdict.Malicious, Scorer.Score(Exe(), [F(FindingCategory.ClamAv, 90, "ClamAV", "Win.Trojan.X")], null).Verdict);
    }

    [Fact]
    public void Assessment_reports_severity_action_and_independent_evidence_families()
    {
        var a = Scorer.Score(Exe(), [F(FindingCategory.Yara, 80, "YARA", "Ransom.Generic.RecoveryInhibit"), F(FindingCategory.Heuristic, 30, "Heuristic.PE")], null);
        Assert.Equal(Verdict.Malicious, a.Verdict);
        Assert.Equal(Severity.Critical, a.Severity);
        Assert.Equal(["heurística", "regla YARA"], a.EvidenceFamilies);
        Assert.StartsWith("Poner en cuarentena", a.RecommendedAction);
        Assert.Contains(a.Explanation, e => e.StartsWith("Evidencias independientes: 2"));

        var s = Scorer.Score(Exe(), [F(FindingCategory.Heuristic, 40, "Heuristic.PE", "Heur.PE.packing_symptoms")], null);
        Assert.Equal((Verdict.Suspicious, Severity.Medium), (s.Verdict, s.Severity));
        var u = Scorer.Score(Exe(), [], null);
        Assert.Equal((Verdict.Unknown, Severity.None), (u.Verdict, u.Severity));
        Assert.Contains("confía en su origen", u.RecommendedAction);
    }

    [Fact]
    public void Source_statistics_count_detections_and_user_marked_false_positives()
    {
        using var rt = _env.Runtime();
        ScanResult R(string sha, Verdict v, params string[] engines) => new()
        {
            Target = new ScanTarget { PhysicalPath = "x", LogicalPath = "x", Hashes = new FileHashes(sha, "", "", 1) },
            Assessment = new Assessment
            {
                Verdict = v, Score = 80, Explanation = [],
                Findings = engines.Select(e => new Finding { Engine = e, Category = FindingCategory.Yara, RuleId = e, Weight = 50 }).ToList(),
            },
        };
        rt.Db.Operational.AddIncident(null, R(new string('1', 64), Verdict.Malicious, "ClamAV", "YARA"), "Log", "Open");
        rt.Db.Operational.AddIncident(null, R(new string('2', 64), Verdict.Suspicious, "ClamAV"), "Log", "Open");
        rt.Db.Operational.AddWhitelist(new string('2', 64), "falso positivo");
        var stats = rt.Db.Operational.SourceStats(30).ToDictionary(s => s.Engine);
        Assert.Equal((2, 1, 1, 1), (stats["ClamAV"].Detections, stats["ClamAV"].Malicious, stats["ClamAV"].Suspicious, stats["ClamAV"].FalsePositives));
        Assert.Equal(1, stats["YARA"].Detections);
        Assert.Equal(0, stats["YARA"].FalsePositives);
    }

    [Fact]
    public void Unofficial_clamav_signature_alone_is_suspicious_and_needs_corroboration()
    {
        static Finding Unofficial() => new()
        {
            Engine = "ClamAV", Category = FindingCategory.ClamAv, RuleId = "clamav:Porcupine.Phishing.52077.UNOFFICIAL",
            Weight = 90, Confidence = 0.95, ThreatName = "Porcupine.Phishing.52077.UNOFFICIAL",
        };
        Assert.Equal(Verdict.Suspicious, Scorer.Score(Exe(), [Unofficial()], null).Verdict);
        Assert.Equal(Verdict.Malicious, Scorer.Score(Exe(), [Unofficial(), F(FindingCategory.Yara, 70, "YARA", "Familia.X", 0.9)], null).Verdict);
    }

    [Fact]
    public void Valid_signature_reduces_weak_heuristics_and_counts_as_trust()
    {
        var findings = new[] { F(FindingCategory.Heuristic, 20), F(FindingCategory.DigitalSignature, -30, threat: null) };
        var a = Scorer.Score(Exe(), findings, null);
        Assert.Equal(Verdict.Safe, a.Verdict);
        Assert.Equal(0, a.Score);
    }

    [Fact]
    public void ClamAv_pua_weight_comes_from_policy()
    {
        var pua = new Finding { Engine = "ClamAV", Category = FindingCategory.ClamAv, RuleId = "clamav:PUA.Win.Tool.X", Weight = 90, ThreatName = "PUA" };
        var a = Scorer.Score(Exe(), [pua], null);
        Assert.Equal(Verdict.Suspicious, a.Verdict);
    }

    [Fact]
    public void Whitelist_wins()
    {
        var findings = new[] { F(FindingCategory.Whitelist, 0), F(FindingCategory.ClamAv, 90) };
        Assert.Equal(Verdict.Safe, Scorer.Score(Exe(), findings, null).Verdict);
    }

    [Fact]
    public void Independent_medium_signals_reinforce()
    {
        var a = Scorer.Score(Exe(), [F(FindingCategory.Yara, 50), F(FindingCategory.Reputation, 50)], null);
        Assert.Equal(75, a.Score);
        Assert.Equal(Verdict.Malicious, a.Verdict);
    }

    [Fact]
    public void Incomplete_analysis_yields_unknown()
    {
        var a = Scorer.Score(Txt(), [Engine.PerFileEngine.Incomplete("ClamAV", "timeout")], null);
        Assert.Equal(Verdict.Unknown, a.Verdict);
    }

    public void Dispose() => _env.Dispose();
}
