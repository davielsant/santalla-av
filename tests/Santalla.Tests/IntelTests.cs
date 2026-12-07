using System.IO.Compression;
using System.Text;
using Santalla.Core.Config;
using Santalla.Core.Models;
using Santalla.Intel.AbuseCh;
using Santalla.Intel.VirusTotal;

namespace Santalla.Tests;

/// <summary>Parsers de fuentes externas con datos de ejemplo (sin red) y deduplicación.</summary>
public class IntelTests : IDisposable
{
    private readonly TestEnv _env = new();
    private static readonly string ShaA = new('a', 64);
    private static readonly string ShaB = new('b', 64);

    [Fact]
    public void VirusTotal_report_parsing()
    {
        var json = $$$"""
            {"data":{"id":"{{{ShaA}}}","type":"file","attributes":{
              "sha256":"{{{ShaA.ToUpperInvariant()}}}","md5":"{{{new string('c', 32)}}}","sha1":"{{{new string('d', 40)}}}",
              "meaningful_name":"evil.exe","type_description":"Win32 EXE","size":1234,
              "last_analysis_date":1700000000,"first_submission_date":1600000000,"reputation":-15,
              "last_analysis_stats":{"malicious":3,"suspicious":1,"undetected":60,"harmless":0,"timeout":0},
              "last_analysis_results":{"EngA":{"category":"malicious","result":"Trojan.X"},"EngB":{"category":"undetected","result":null}},
              "popular_threat_classification":{"suggested_threat_label":"trojan.x/agent","popular_threat_category":[{"value":"trojan","count":3}],"popular_threat_name":[{"value":"agent","count":2}]},
              "tags":["peexe"] } } }
            """;
        var r = VirusTotalClient.ParseFileReport(json);
        Assert.Equal(ShaA, r.Sha256);
        Assert.Equal(3, r.Malicious);
        Assert.Equal(64, r.EnginesTotal);
        Assert.Equal("trojan.x/agent", r.ThreatLabel);
        Assert.Equal("agent", r.Family);
        Assert.Single(r.EngineDetections);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1600000000), r.FirstSubmissionDate);
        Assert.Throws<Intel.Http.ApiException>(() => VirusTotalClient.ParseFileReport("""{"data":{"attributes":{"sha256":"xyz"}}}"""));
    }

    [Fact]
    public void Feodo_parser_validates_ip_and_port()
    {
        var b = FeodoSource.Parse("""
            [{"ip_address":"162.243.103.246","port":8080,"status":"offline","first_seen":"2022-06-04 21:24:53","last_online":"2026-03-07","malware":"Emotet"},
             {"ip_address":"999.1.1.1","port":443,"status":"online"},
             {"ip_address":"10.0.0.1","port":0,"status":"online"}]
            """);
        var i = Assert.Single(b.Indicators);
        Assert.Equal("162.243.103.246:8080", i.Value);
        Assert.Equal("Emotet", i.Family);
        Assert.Equal(2, b.Rejected);
    }

    [Fact]
    public void MalwareBazaar_csv_parser()
    {
        var csv = $"""
            ################################################################
            # MalwareBazaar recent malware samples (last 48 hours)         #
            "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess","mime_type","signature","clamav","vtpercent","imphash","ssdeep","tlsh"
            "2026-12-07 10:00:00","{ShaA}","{new string('c', 32)}","{new string('d', 40)}","r","a.exe","exe","application/x-dosexec","AgentTesla","Win.X","45.2","x","y","z"
            "2026-12-07 10:01:00","nothex","x","y","r","b.exe","exe","x","n/a","n/a","n/a","n/a","n/a","n/a"
            """;
        var b = MalwareBazaarSource.Parse(csv);
        var i = Assert.Single(b.Indicators);
        Assert.Equal(ShaA, i.Value);
        Assert.Equal("AgentTesla", i.Family);
        Assert.Equal(1, b.Rejected);
    }

    [Fact]
    public void ThreatFox_and_Urlhaus_parsers()
    {
        var tf = ThreatFoxSource.Parse($$"""
            {"query_status":"ok","data":[
              {"id":"1","ioc":"1.2.3.4:443","ioc_type":"ip:port","threat_type":"botnet_cc","malware_printable":"Cobalt Strike","confidence_level":75,"first_seen":"2026-12-06 10:00:00 UTC"},
              {"id":"2","ioc":"{{ShaB}}","ioc_type":"sha256_hash","threat_type":"payload","malware_printable":"Lumma","confidence_level":100},
              {"id":"3","ioc":"not a domain","ioc_type":"domain","confidence_level":50}]}
            """);
        Assert.Equal(2, tf.Indicators.Count);
        Assert.Equal(0.75, tf.Indicators[0].Confidence);
        Assert.Equal(1, tf.Rejected);

        var uh = UrlhausSource.Parse("""
            # URLhaus
            id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
            "1","2026-12-07 01:00:00","http://bad.test/x.exe","online","2026-12-07 02:00:00","malware_download","exe,Mozi","https://urlhaus.abuse.ch/url/1/","r"
            "2","2026-12-07 01:00:00","javascript:alert(1)","offline","","malware_download","","https://urlhaus.abuse.ch/url/2/","r"
            """);
        Assert.Single(uh.Indicators);
        Assert.Equal(new[] { "exe", "Mozi" }, uh.Indicators[0].Tags);
    }

    [Fact]
    public void Yaraify_import_filters_by_license_and_tlp()
    {
        static string Rule(string name, string license, string tlp) => $$"""
            rule {{name}} {
              meta:
                yarahub_license = "{{license}}"
                yarahub_rule_sharing_tlp = "{{tlp}}"
              strings: $a = "x"
              condition: $a
            }
            """;
        using var ms = new MemoryStream();
        using (var z = new ZipArchive(ms, ZipArchiveMode.Create, true))
        {
            foreach (var (n, l, t) in new[] { ("ok_rule", "CC0 1.0", "TLP:WHITE"), ("nc_rule", "CC BY-NC-SA 4.0", "TLP:WHITE"), ("amber_rule", "MIT", "TLP:AMBER") })
                using (var s = z.CreateEntry(n + ".yar").Open()) s.Write(Encoding.UTF8.GetBytes(Rule(n, l, t)));
        }
        var b = YaraifySource.ParseZip(ms.ToArray(), new AbuseChSettings().AcceptedRuleLicenses);
        var r = Assert.Single(b.YaraRules);
        Assert.Equal("ok_rule", r.Name);
        Assert.Equal(2, b.Rejected);
    }

    [Fact]
    public void Indicator_deduplication_merges_sources_and_confidence()
    {
        using var rt = _env.Runtime();
        Indicator I(string src, double c) => new() { Type = IndicatorType.Sha256, Value = ShaA, Source = src, Confidence = c, Validation = ValidationState.Validated };
        rt.Db.Intel.UpsertIndicators([I("MalwareBazaar", 0.8)]);
        var s = rt.Db.Intel.UpsertIndicators([I("ThreatFox", 0.5)]);
        Assert.Equal(1, s.Updated);
        var merged = rt.Db.Intel.Find(IndicatorType.Sha256, ShaA)!;
        Assert.Equal(0.9, merged.Confidence, 3);
        Assert.Contains("ThreatFox", merged.Source);
        Assert.Equal(1, rt.Db.Intel.CountIndicators());

        // Un falso positivo confirmado no se reactiva al volver a llegar del feed.
        rt.Db.Intel.SetValidation(IndicatorType.Sha256, ShaA, ValidationState.FalsePositive);
        rt.Db.Intel.UpsertIndicators([I("MalwareBazaar", 0.95)]);
        Assert.Equal(ValidationState.FalsePositive, rt.Db.Intel.Find(IndicatorType.Sha256, ShaA)!.Validation);
    }

    [Fact]
    public async Task VirusTotal_cache_and_quota_without_network()
    {
        using var rt = _env.Runtime();
        var report = new ReputationReport { Source = "VirusTotal", Sha256 = ShaA, Found = true, Malicious = 10, Undetected = 50 };
        rt.Db.Intel.SaveReport(report, TimeSpan.FromDays(1));
        // Sin clave configurada, la caché sigue respondiendo y no se hace ninguna llamada.
        var cached = await rt.VirusTotal.LookupHashAsync(ShaA, CancellationToken.None);
        Assert.Equal(10, cached!.Malicious);
        Assert.Null(await rt.VirusTotal.LookupHashAsync(ShaB, CancellationToken.None));
        Assert.Equal(0, rt.VirusTotal.Status().UsedToday);
    }

    [Fact]
    public async Task Rate_limiter_enforces_daily_quota()
    {
        using var rt = _env.Runtime();
        var limiter = new Intel.Http.RateLimiter(rt.Db.Intel, "test", perMinute: 100, perDay: 3);
        for (var i = 0; i < 3; i++) Assert.True(await limiter.TryAcquireAsync(TimeSpan.Zero, CancellationToken.None));
        Assert.False(await limiter.TryAcquireAsync(TimeSpan.Zero, CancellationToken.None));
        var perMinute = new Intel.Http.RateLimiter(rt.Db.Intel, "test2", perMinute: 1, perDay: 100);
        Assert.True(await perMinute.TryAcquireAsync(TimeSpan.Zero, CancellationToken.None));
        Assert.False(await perMinute.TryAcquireAsync(TimeSpan.FromMilliseconds(100), CancellationToken.None));
    }

    [Fact]
    public void Submission_guard_blocks_documents_and_requires_confirmation()
    {
        var policy = new SubmissionPolicy { Allowed = true };
        var exe = _env.File("tool.exe", "MZ....");
        Assert.NotNull(SubmissionGuard.Check(exe, policy, userConfirmed: false));
        Assert.Null(SubmissionGuard.Check(exe, policy, userConfirmed: true));
        Assert.NotNull(SubmissionGuard.Check(_env.File("contrato.docx", "PK"), policy, true));
        Assert.NotNull(SubmissionGuard.Check(_env.File("hidden.exe", "%PDF-1.7"), policy, true));
        Assert.NotNull(SubmissionGuard.Check(exe, new SubmissionPolicy { Allowed = false }, true));
    }

    public void Dispose() => _env.Dispose();
}
