using System.Text.Json;
using Santalla.Core;
using Santalla.Core.Abstractions;
using Santalla.Core.Config;
using Santalla.Core.Models;
using Santalla.Data;
using Santalla.Intel.Http;

namespace Santalla.Feeds;

/// <summary>
/// Listas públicas de MD5 de VirusShare (VirusShare_00000.md5 … ~00511.md5, 131 072 hashes cada una).
/// Descarga incremental y reanudable: cada lista se ordena en un fragmento y se fusiona en virusshare.set.
/// </summary>
public sealed class VirusShareFeed(FeedSettings settings, SantallaPaths paths, HashSetRegistry registry, HttpClient http, ISantallaLog log) : IFeed
{
    public const string BaseUrl = "https://virusshare.com/hashfiles/";
    public const string SetName = "virusshare";
    /// <summary>Listas que se descargan antes de fusionar (controla el disco temporal y permite reanudar).</summary>
    private const int MergeEvery = 64;

    public string Name => "VirusShare";
    public bool Enabled => settings.VirusShareEnabled && !settings.VirusShareBlocked;
    public TimeSpan Interval => TimeSpan.FromHours(Math.Max(1, settings.VirusShareIntervalHours));

    private string StateFile => Path.Combine(paths.Feeds, "virusshare.json");
    private string ChunkDir => Path.Combine(paths.Feeds, "virusshare-chunks");

    private sealed record State(int Latest, List<int> Merged);

    public async Task<FeedResult> RunAsync(CancellationToken ct)
    {
        var state = File.Exists(StateFile) ? JsonSerializer.Deserialize<State>(await File.ReadAllTextAsync(StateFile, ct))! : new State(-1, []);
        var latest = await FindLatestAsync(Math.Max(state.Latest, 500), ct);
        var first = settings.VirusShareMaxFiles > 0 ? Math.Max(0, latest - settings.VirusShareMaxFiles + 1) : 0;
        var merged = state.Merged.ToHashSet();
        // Las más recientes primero: si la descarga se interrumpe, lo nuevo ya protege.
        var pending = Enumerable.Range(first, latest - first + 1).Where(i => !merged.Contains(i)).OrderDescending().ToList();
        Directory.CreateDirectory(ChunkDir);

        var downloaded = new List<int>();
        foreach (var index in pending)
        {
            ct.ThrowIfCancellationRequested();
            var chunk = Path.Combine(ChunkDir, $"{index:D5}.set");
            if (!File.Exists(chunk))
            {
                using var resp = await HttpHelper.SendWithRetryAsync(http, () => new HttpRequestMessage(HttpMethod.Get, $"{BaseUrl}VirusShare_{index:D5}.md5"), ct);
                if (!resp.IsSuccessStatusCode) { log.Warn($"VirusShare {index:D5}: HTTP {(int)resp.StatusCode}"); continue; }
                await using var stream = await resp.Content.ReadAsStreamAsync(ct);
                using var reader = new StreamReader(stream);
                HashSetFile.WriteSortedChunk(reader, 16, chunk + ".tmp");
                File.Move(chunk + ".tmp", chunk, overwrite: true);
            }
            downloaded.Add(index);
            if (downloaded.Count >= MergeEvery) MergeInto(state, merged, downloaded, latest);
        }
        if (downloaded.Count > 0) MergeInto(state, merged, downloaded, latest);
        else SaveState(new State(latest, merged.Order().ToList()));

        using var set = HashSetFile.Open(registry.PathOf(SetName));
        var count = set?.Count ?? 0;
        return new FeedResult(true, $"{merged.Count} listas fusionadas (última {latest:D5}), {count:N0} hashes MD5", count);
    }

    private void MergeInto(State state, HashSet<int> merged, List<int> downloaded, int latest)
    {
        var target = registry.PathOf(SetName);
        var inputs = downloaded.Select(i => Path.Combine(ChunkDir, $"{i:D5}.set")).Prepend(target).ToList();
        registry.Release(SetName);
        var n = HashSetFile.Merge(inputs, 16, target);
        foreach (var i in downloaded)
        {
            merged.Add(i);
            File.Delete(Path.Combine(ChunkDir, $"{i:D5}.set"));
        }
        downloaded.Clear();
        SaveState(new State(latest, merged.Order().ToList()));
        log.Info($"VirusShare: conjunto fusionado con {n:N0} hashes ({merged.Count} listas)");
    }

    private void SaveState(State s) => File.WriteAllText(StateFile, JsonSerializer.Serialize(s));

    /// <summary>Busca la última lista publicada probando índices crecientes.</summary>
    private async Task<int> FindLatestAsync(int from, CancellationToken ct)
    {
        var latest = from;
        if (!await ExistsAsync(latest, ct))
        {
            while (latest > 0 && !await ExistsAsync(latest, ct)) latest--;
            return latest;
        }
        while (await ExistsAsync(latest + 1, ct)) latest++;
        return latest;
    }

    private async Task<bool> ExistsAsync(int index, CancellationToken ct)
    {
        using var resp = await HttpHelper.SendWithRetryAsync(http, () => new HttpRequestMessage(HttpMethod.Head, $"{BaseUrl}VirusShare_{index:D5}.md5"), ct);
        return resp.IsSuccessStatusCode;
    }
}

/// <summary>
/// LOLDrivers (Apache-2.0): drivers maliciosos y drivers legítimos vulnerables usados en ataques BYOVD.
/// Los maliciosos se tratan como malware; los vulnerables como sospechosos (pueden estar instalados legítimamente).
/// </summary>
public sealed class LolDriversFeed(FeedSettings settings, SignatureStore signatures, HttpClient http) : IFeed
{
    public const string Url = "https://www.loldrivers.io/api/drivers.json";
    public string Name => "LOLDrivers";
    public bool Enabled => settings.LolDriversEnabled && !settings.LolDriversBlocked;
    public TimeSpan Interval => TimeSpan.FromHours(Math.Max(1, settings.LolDriversIntervalHours));

    public async Task<FeedResult> RunAsync(CancellationToken ct)
    {
        using var resp = await HttpHelper.SendWithRetryAsync(http, () => new HttpRequestMessage(HttpMethod.Get, Url), ct);
        if (!resp.IsSuccessStatusCode) return new FeedResult(false, $"HTTP {(int)resp.StatusCode}");
        var (malicious, vulnerable) = Parse(await HttpHelper.ReadLimitedStringAsync(resp, ct, 128L * 1024 * 1024));
        var a = signatures.Upsert(malicious, severity: 95);
        var b = signatures.Upsert(vulnerable, severity: 55);
        return new FeedResult(true, $"{malicious.Count:N0} drivers maliciosos y {vulnerable.Count:N0} vulnerables ({a.Added + b.Added} nuevos)", malicious.Count + vulnerable.Count);
    }

    public static (List<Indicator> Malicious, List<Indicator> Vulnerable) Parse(string json)
    {
        var mal = new List<Indicator>();
        var vul = new List<Indicator>();
        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 64 });
        foreach (var d in doc.RootElement.EnumerateArray())
        {
            var category = d.TryGetProperty("Category", out var c) ? c.GetString() ?? "" : "";
            var isMalicious = category.Contains("malicious", StringComparison.OrdinalIgnoreCase);
            var tag = d.TryGetProperty("Tags", out var tags) && tags.ValueKind == JsonValueKind.Array && tags.GetArrayLength() > 0
                ? tags[0].GetString() : null;
            var name = Validation.Clip((tag ?? "driver").Replace(".sys", "", StringComparison.OrdinalIgnoreCase).Replace(' ', '_'), 48);
            if (!d.TryGetProperty("KnownVulnerableSamples", out var samples) || samples.ValueKind != JsonValueKind.Array) continue;
            foreach (var s in samples.EnumerateArray())
            {
                var sha = Validation.NormalizeSha256(s.TryGetProperty("SHA256", out var h) ? h.GetString() : null);
                if (sha is null) continue;
                (isMalicious ? mal : vul).Add(new Indicator
                {
                    Type = IndicatorType.Sha256,
                    Value = sha,
                    Source = "LOLDrivers",
                    Family = isMalicious ? $"Malware.Driver.{name}" : $"VulnerableDriver.{name}",
                    Classification = isMalicious ? "malicious_driver" : "vulnerable_driver",
                    Confidence = isMalicious ? 0.95 : 0.9,
                    Evidence = Validation.Clip(category, 64),
                    Validation = ValidationState.Active,
                });
            }
        }
        return (mal, vul);
    }
}
