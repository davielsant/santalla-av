using System.IO.Compression;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Santalla.Core;
using Santalla.Core.Abstractions;
using Santalla.Core.Config;
using Santalla.Core.Models;
using Santalla.Intel.Http;
using Santalla.Intel.Secrets;

namespace Santalla.Intel.AbuseCh;

/// <summary>Utilidades comunes de las fuentes abuse.ch.</summary>
public abstract class AbuseChSource(HttpClient http, SecretStore secrets, AbuseChSettings settings) : IIntelSource
{
    protected HttpClient Http => http;
    protected AbuseChSettings Settings => settings;
    protected string? AuthKey => secrets.Get(SecretStore.AbuseChKey);
    public abstract string Name { get; }

    /// <summary>Modelo por equipo: cada instalación usa su propia Auth-Key gratuita.</summary>
    protected bool HasKey => AuthKey is not null;
    public abstract bool IsConfigured { get; }
    public abstract Task<IntelBatch> FetchAsync(CancellationToken ct);

    protected async Task<string> GetStringAsync(string url, CancellationToken ct)
    {
        using var resp = await HttpHelper.SendWithRetryAsync(http, () => new HttpRequestMessage(HttpMethod.Get, url), ct);
        if (!resp.IsSuccessStatusCode) throw new ApiException($"{Name}: HTTP {(int)resp.StatusCode}", resp.StatusCode, (int)resp.StatusCode >= 500);
        return await HttpHelper.ReadLimitedStringAsync(resp, ct);
    }

    /// <summary>Parser CSV mínimo (comillas dobles, comas, líneas de comentario '#').</summary>
    public static IEnumerable<string[]> ParseCsv(string text)
    {
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            if (line.Length == 0 || line.StartsWith('#')) continue;
            var fields = new List<string>();
            var sb = new StringBuilder();
            var quoted = false;
            for (var i = 0; i < line.Length; i++)
            {
                var c = line[i];
                if (quoted)
                {
                    if (c == '"' && i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; }
                    else if (c == '"') quoted = false;
                    else sb.Append(c);
                }
                else if (c == '"') quoted = true;
                else if (c == ',') { fields.Add(sb.ToString().Trim()); sb.Clear(); }
                else sb.Append(c);
            }
            fields.Add(sb.ToString().Trim());
            yield return fields.ToArray();
        }
    }

    protected static DateTimeOffset ParseDate(string? s) =>
        DateTimeOffset.TryParse(s, System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal, out var d) ? d : DateTimeOffset.UtcNow;

    protected static string? NullIfNa(string? s) => string.IsNullOrWhiteSpace(s) || s is "n/a" or "None" or "null" ? null : s;
}

/// <summary>Feodo Tracker: servidores C2 de botnets (CC0, sin clave).</summary>
public sealed class FeodoSource(HttpClient http, SecretStore secrets, AbuseChSettings settings) : AbuseChSource(http, secrets, settings)
{
    public const string Url = "https://feodotracker.abuse.ch/downloads/ipblocklist.json";
    public override string Name => "FeodoTracker";
    public override bool IsConfigured => Settings.FeodoEnabled && !Settings.FeodoBlocked;

    public override async Task<IntelBatch> FetchAsync(CancellationToken ct) => Parse(await GetStringAsync(Url, ct));

    public static IntelBatch Parse(string json)
    {
        var list = new List<Indicator>();
        var rejected = 0;
        using var doc = JsonDocument.Parse(json);
        foreach (var e in doc.RootElement.EnumerateArray())
        {
            var ip = Validation.NormalizeIp(e.TryGetProperty("ip_address", out var ipv) ? ipv.GetString() : null);
            var port = e.TryGetProperty("port", out var pv) && pv.TryGetInt32(out var p) && p is > 0 and < 65536 ? p : 0;
            if (ip is null || port == 0) { rejected++; continue; }
            var online = e.TryGetProperty("status", out var st) && st.GetString() == "online";
            list.Add(new Indicator
            {
                Type = IndicatorType.IpPort,
                Value = $"{ip}:{port}",
                Source = "FeodoTracker",
                Family = Validation.Clip(e.TryGetProperty("malware", out var m) ? m.GetString() : null, 64),
                Classification = "botnet_cc",
                Confidence = online ? 0.9 : 0.6,
                FirstSeen = ParseDate(e.TryGetProperty("first_seen", out var fs) ? fs.GetString() : null),
                LastSeen = ParseDate(e.TryGetProperty("last_online", out var lo) ? lo.GetString() : null),
                Evidence = online ? "online" : "offline",
                Reference = "https://feodotracker.abuse.ch/browse/host/" + ip,
                Validation = ValidationState.Validated,
            });
        }
        return new IntelBatch { Source = "FeodoTracker", Indicators = list, Rejected = rejected };
    }
}

/// <summary>
/// YARAify / YARAhub: reglas comunitarias. Cada regla declara su licencia (<c>yarahub_license</c>) y su
/// TLP de compartición; solo se aceptan TLP:WHITE/CLEAR con licencia compatible con distribución.
/// Las reglas entran como Proposed y pasan por el pipeline de validación.
/// </summary>
public sealed partial class YaraifySource(HttpClient http, SecretStore secrets, AbuseChSettings settings) : AbuseChSource(http, secrets, settings)
{
    public const string Url = "https://yaraify.abuse.ch/yarahub/yaraify-rules.zip";
    public override string Name => "YARAify";
    public override bool IsConfigured => Settings.YaraifyEnabled && !Settings.YaraifyBlocked;

    public override async Task<IntelBatch> FetchAsync(CancellationToken ct)
    {
        using var resp = await HttpHelper.SendWithRetryAsync(Http, () => new HttpRequestMessage(HttpMethod.Get, Url), ct);
        if (!resp.IsSuccessStatusCode) throw new ApiException($"YARAify: HTTP {(int)resp.StatusCode}", resp.StatusCode);
        var bytes = await HttpHelper.ReadLimitedBytesAsync(resp, ct, 64 * 1024 * 1024);
        return ParseZip(bytes, Settings.EffectiveRuleLicenses, Settings.EffectiveAcceptNonCommercial);
    }

    public static IntelBatch ParseZip(byte[] zipBytes, IReadOnlyCollection<string> acceptedLicenses, bool acceptNonCommercial = false)
    {
        var rules = new List<YaraRuleSource>();
        var warnings = new Dictionary<string, int>();
        var rejected = 0;
        using var zip = new ZipArchive(new MemoryStream(zipBytes), ZipArchiveMode.Read);
        foreach (var e in zip.Entries)
        {
            if (!e.FullName.EndsWith(".yar", StringComparison.OrdinalIgnoreCase) || e.Length is 0 or > 512 * 1024) continue;
            using var reader = new StreamReader(e.Open());
            var text = reader.ReadToEnd();
            var license = Meta(text, "yarahub_license") ?? "unknown";
            var tlp = Meta(text, "yarahub_rule_sharing_tlp") ?? "unknown";
            if (!(tlp.Contains("WHITE", StringComparison.OrdinalIgnoreCase) || tlp.Contains("CLEAR", StringComparison.OrdinalIgnoreCase)))
            {
                rejected++;
                Count(warnings, $"TLP no compartible: {tlp}");
                continue;
            }
            if (!LicensePolicy.IsAccepted(license, acceptedLicenses, acceptNonCommercial))
            {
                rejected++;
                Count(warnings, $"licencia no aceptada: {license}");
                continue;
            }
            rules.Add(new YaraRuleSource(Path.GetFileNameWithoutExtension(e.Name), "YARAify", license, text,
                Meta(text, "yarahub_reference_link")));
        }
        return new IntelBatch
        {
            Source = "YARAify",
            Indicators = [],
            YaraRules = rules,
            Rejected = rejected,
            Warnings = warnings.OrderByDescending(kv => kv.Value).Select(kv => $"{kv.Value}× {kv.Key}").ToList(),
        };
    }

    private static void Count(Dictionary<string, int> d, string k) => d[k] = d.GetValueOrDefault(k) + 1;

    internal static string? Meta(string text, string key)
    {
        var m = MetaRegex().Match(text);
        while (m.Success)
        {
            if (m.Groups["k"].Value.Equals(key, StringComparison.OrdinalIgnoreCase)) return m.Groups["v"].Value.Trim();
            m = m.NextMatch();
        }
        return null;
    }

    [GeneratedRegex("""(?m)^\s*(?<k>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*"(?<v>[^"]*)"\s*$""")]
    private static partial Regex MetaRegex();
}

/// <summary>MalwareBazaar: hashes de malware de las últimas 48 h (Auth-Key gratuita del propio equipo).</summary>
public sealed class MalwareBazaarSource(HttpClient http, SecretStore secrets, AbuseChSettings settings) : AbuseChSource(http, secrets, settings)
{
    public override string Name => "MalwareBazaar";
    public override bool IsConfigured => HasKey && Settings.MalwareBazaarEnabled && !Settings.CommercialFeedsBlocked;

    public override async Task<IntelBatch> FetchAsync(CancellationToken ct)
    {
        var key = AuthKey ?? throw new ApiException("Auth-Key de abuse.ch no configurada");
        var csv = await GetStringAsync($"https://mb-api.abuse.ch/v2/files/exports/{Uri.EscapeDataString(key)}/recent.csv", ct);
        return Parse(csv);
    }

    /// <summary>
    /// Columnas: first_seen_utc, sha256_hash, md5_hash, sha1_hash, reporter, file_name, file_type_guess,
    /// mime_type, signature, clamav, vtpercent, imphash, ssdeep, tlsh.
    /// </summary>
    public static IntelBatch Parse(string csv)
    {
        var list = new List<Indicator>();
        var rejected = 0;
        foreach (var f in ParseCsv(csv))
        {
            if (f.Length < 9 || f[1] == "sha256_hash") continue;
            var sha = Validation.NormalizeSha256(f[1]);
            if (sha is null) { rejected++; continue; }
            var family = NullIfNa(f[8]);
            list.Add(new Indicator
            {
                Type = IndicatorType.Sha256,
                Value = sha,
                Source = "MalwareBazaar",
                Family = Validation.Clip(family, 64),
                Classification = "malware",
                // MalwareBazaar es un repositorio de muestras maliciosas curado; confianza alta pero no absoluta.
                Confidence = family is null ? 0.8 : 0.9,
                FirstSeen = ParseDate(f[0]),
                LastSeen = ParseDate(f[0]),
                Evidence = Validation.Clip($"type={f[6]} clamav={(f.Length > 9 ? f[9] : "")} reporter={f[4]}", 300),
                Reference = "https://bazaar.abuse.ch/sample/" + sha,
                Validation = ValidationState.Validated,
            });
        }
        return new IntelBatch { Source = "MalwareBazaar", Indicators = list, Rejected = rejected };
    }
}

/// <summary>ThreatFox: IOC (hashes, URL, dominios, IP:puerto) de los últimos días vía API.</summary>
public sealed class ThreatFoxSource(HttpClient http, SecretStore secrets, AbuseChSettings settings) : AbuseChSource(http, secrets, settings)
{
    public override string Name => "ThreatFox";
    public override bool IsConfigured => HasKey && Settings.ThreatFoxEnabled && !Settings.CommercialFeedsBlocked;

    public override async Task<IntelBatch> FetchAsync(CancellationToken ct)
    {
        var key = AuthKey ?? throw new ApiException("Auth-Key de abuse.ch no configurada");
        using var resp = await HttpHelper.SendWithRetryAsync(Http, () =>
        {
            var req = new HttpRequestMessage(HttpMethod.Post, "https://threatfox-api.abuse.ch/api/v1/")
            {
                Content = JsonContent.Create(new { query = "get_iocs", days = 1 }),
            };
            req.Headers.Add("Auth-Key", key);
            return req;
        }, ct);
        if (!resp.IsSuccessStatusCode) throw new ApiException($"ThreatFox: HTTP {(int)resp.StatusCode}", resp.StatusCode);
        return Parse(await HttpHelper.ReadLimitedStringAsync(resp, ct));
    }

    public static IntelBatch Parse(string json)
    {
        var list = new List<Indicator>();
        var rejected = 0;
        using var doc = JsonDocument.Parse(json);
        var status = doc.RootElement.TryGetProperty("query_status", out var qs) ? qs.GetString() : null;
        if (status != "ok") return new IntelBatch { Source = "ThreatFox", Indicators = [], Warnings = [$"query_status={status}"] };
        foreach (var e in doc.RootElement.GetProperty("data").EnumerateArray())
        {
            string? S(string n) => e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            var ioc = S("ioc")?.Trim();
            var (type, value) = S("ioc_type") switch
            {
                "sha256_hash" => (IndicatorType.Sha256, Validation.NormalizeSha256(ioc)),
                "md5_hash" => (IndicatorType.Md5, Validation.IsMd5(ioc) ? ioc!.ToLowerInvariant() : null),
                "url" => (IndicatorType.Url, Validation.IsHttpUrl(ioc) ? ioc : null),
                "domain" => (IndicatorType.Domain, Validation.IsDomain(ioc) ? ioc!.ToLowerInvariant() : null),
                "ip:port" => (IndicatorType.IpPort, NormalizeIpPort(ioc)),
                _ => (IndicatorType.Url, null),
            };
            if (value is null) { rejected++; continue; }
            var conf = e.TryGetProperty("confidence_level", out var cl) && cl.TryGetInt32(out var c) ? Math.Clamp(c, 0, 100) / 100.0 : 0.5;
            list.Add(new Indicator
            {
                Type = type,
                Value = value,
                Source = "ThreatFox",
                Family = Validation.Clip(S("malware_printable"), 64),
                Classification = Validation.Clip(S("threat_type"), 64),
                Confidence = conf,
                FirstSeen = ParseDate(S("first_seen")),
                LastSeen = ParseDate(S("last_seen") ?? S("first_seen")),
                Reference = "https://threatfox.abuse.ch/ioc/" + (e.TryGetProperty("id", out var id) ? id.ToString() : ""),
                Validation = ValidationState.Validated,
            });
        }
        return new IntelBatch { Source = "ThreatFox", Indicators = list, Rejected = rejected };
    }

    private static string? NormalizeIpPort(string? s)
    {
        if (s is null) return null;
        var idx = s.LastIndexOf(':');
        if (idx <= 0) return null;
        var ip = Validation.NormalizeIp(s[..idx]);
        return ip is not null && int.TryParse(s[(idx + 1)..], out var p) && p is > 0 and < 65536 ? $"{ip}:{p}" : null;
    }
}

/// <summary>URLhaus: URL de distribución de malware (Auth-Key gratuita del propio equipo).</summary>
public sealed class UrlhausSource(HttpClient http, SecretStore secrets, AbuseChSettings settings) : AbuseChSource(http, secrets, settings)
{
    public override string Name => "URLhaus";
    public override bool IsConfigured => HasKey && Settings.UrlhausEnabled && !Settings.CommercialFeedsBlocked;

    public override async Task<IntelBatch> FetchAsync(CancellationToken ct)
    {
        var key = AuthKey ?? throw new ApiException("Auth-Key de abuse.ch no configurada");
        return Parse(await GetStringAsync($"https://urlhaus-api.abuse.ch/v2/files/exports/{Uri.EscapeDataString(key)}/recent.csv", ct));
    }

    /// <summary>Columnas: id, dateadded, url, url_status, last_online, threat, tags, urlhaus_link, reporter.</summary>
    public static IntelBatch Parse(string csv)
    {
        var list = new List<Indicator>();
        var rejected = 0;
        foreach (var f in ParseCsv(csv))
        {
            if (f.Length < 8 || f[0] == "id") continue;
            if (!Validation.IsHttpUrl(f[2])) { rejected++; continue; }
            var online = f[3] == "online";
            list.Add(new Indicator
            {
                Type = IndicatorType.Url,
                Value = f[2],
                Source = "URLhaus",
                Classification = Validation.Clip(NullIfNa(f[5]), 64),
                Confidence = online ? 0.9 : 0.7,
                FirstSeen = ParseDate(f[1]),
                LastSeen = ParseDate(NullIfNa(f[4]) ?? f[1]),
                Tags = f[6].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Take(10).ToList(),
                Reference = Validation.Clip(f[7], 200),
                Validation = ValidationState.Validated,
            });
        }
        return new IntelBatch { Source = "URLhaus", Indicators = list, Rejected = rejected };
    }
}
