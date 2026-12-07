using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using Santalla.Core;
using Santalla.Core.Abstractions;
using Santalla.Core.Config;
using Santalla.Core.Models;
using Santalla.Intel.Http;

namespace Santalla.Intel.Rules;

/// <summary>
/// YARA-Forge (github.com/YARAHQ/yara-forge): agrega y normaliza reglas de decenas de repositorios públicos,
/// con metadatos de licencia, puntuación y calidad por regla. Cada regla se convierte en una unidad
/// independiente (con sus imports y las reglas privadas de las que depende) para validarla por separado.
/// </summary>
public sealed partial class YaraForgeSource(HttpClient http, AbuseChSettings licenses, string package = "full") : IIntelSource
{
    public string Name => "YARA-Forge";
    public bool IsConfigured => true;
    public string Url => $"https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-{package}.zip";

    public async Task<IntelBatch> FetchAsync(CancellationToken ct)
    {
        using var resp = await HttpHelper.SendWithRetryAsync(http, () => new HttpRequestMessage(HttpMethod.Get, Url), ct);
        if (!resp.IsSuccessStatusCode) throw new ApiException($"YARA-Forge: HTTP {(int)resp.StatusCode}", resp.StatusCode);
        var zip = await HttpHelper.ReadLimitedBytesAsync(resp, ct, 128L * 1024 * 1024);
        using var archive = new ZipArchive(new MemoryStream(zip), ZipArchiveMode.Read);
        var entry = archive.Entries.FirstOrDefault(e => e.FullName.EndsWith(".yar", StringComparison.OrdinalIgnoreCase))
                    ?? throw new ApiException("YARA-Forge: el paquete no contiene un archivo .yar");
        using var reader = new StreamReader(entry.Open());
        return Split(await reader.ReadToEndAsync(ct), licenses.AcceptedRuleLicenses, licenses.AcceptNonCommercialRuleLicenses);
    }

    [GeneratedRegex(@"^\s*((?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)")]
    private static partial Regex RuleStart();

    [GeneratedRegex("""^\s*import\s+"[^"]+"\s*$""")]
    private static partial Regex ImportLine();

    [GeneratedRegex("""^\s*license\s*=\s*"(?<v>[^"]*)"\s*$""", RegexOptions.Multiline)]
    private static partial Regex LicenseMeta();

    [GeneratedRegex("""^\s*source_url\s*=\s*"(?<v>[^"]*)"\s*$""", RegexOptions.Multiline)]
    private static partial Regex SourceMeta();

    public static IntelBatch Split(string text, IReadOnlyCollection<string> accepted, bool acceptNonCommercial)
    {
        var imports = new StringBuilder();
        var rules = new List<(string Name, bool Private, StringBuilder Text)>();
        foreach (var line in text.Split('\n'))
        {
            if (ImportLine().IsMatch(line)) { imports.Append(line.TrimEnd('\r')).Append('\n'); continue; }
            var m = RuleStart().Match(line);
            if (m.Success)
                rules.Add((m.Groups[2].Value, m.Groups[1].Value.Contains("private"), new StringBuilder()));
            if (rules.Count > 0) rules[^1].Text.Append(line.TrimEnd('\r')).Append('\n');
        }

        var privates = rules.Where(r => r.Private).ToDictionary(r => r.Name, r => r.Text.ToString());
        var result = new List<YaraRuleSource>();
        var warnings = new Dictionary<string, int>();
        var rejected = 0;
        foreach (var r in rules.Where(r => !r.Private))
        {
            var body = r.Text.ToString();
            var license = LicenseMeta().Match(body) is { Success: true } lm ? lm.Groups["v"].Value : "unknown";
            if (!LicensePolicy.IsAccepted(license, accepted, acceptNonCommercial))
            {
                rejected++;
                warnings[$"licencia no aceptada: {license}"] = warnings.GetValueOrDefault($"licencia no aceptada: {license}") + 1;
                continue;
            }
            // Reglas privadas referenciadas (una sola vez, en orden de aparición).
            var deps = privates.Where(p => p.Key != r.Name && Regex.IsMatch(body, $@"\b{Regex.Escape(p.Key)}\b")).Select(p => p.Value);
            var unit = imports + string.Concat(deps) + body;
            result.Add(new YaraRuleSource(r.Name, "YARA-Forge", license, unit, SourceMeta().Match(body) is { Success: true } sm ? sm.Groups["v"].Value : null));
        }
        return new IntelBatch
        {
            Source = "YARA-Forge",
            Indicators = [],
            YaraRules = result,
            Rejected = rejected,
            Warnings = warnings.OrderByDescending(kv => kv.Value).Select(kv => $"{kv.Value}× {kv.Key}").ToList(),
        };
    }
}
