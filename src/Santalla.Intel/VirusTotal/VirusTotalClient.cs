using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Santalla.Core.Models;
using Santalla.Intel.Http;

namespace Santalla.Intel.VirusTotal;

/// <summary>
/// Cliente mínimo de VirusTotal API v3 (https://docs.virustotal.com/reference/overview).
/// La clave se obtiene en cada llamada desde el almacén DPAPI; nunca se registra.
/// </summary>
public sealed class VirusTotalClient(HttpClient http, Func<string?> apiKey, string baseUrl)
{
    public const string SourceName = "VirusTotal";
    private const long MaxDirectUpload = 32L * 1024 * 1024;

    private HttpRequestMessage Request(HttpMethod method, string relative)
    {
        var key = apiKey() ?? throw new ApiException("API key de VirusTotal no configurada", HttpStatusCode.Unauthorized);
        var req = new HttpRequestMessage(method, new Uri(new Uri(baseUrl), relative));
        req.Headers.Add("x-apikey", key);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        return req;
    }

    /// <summary>GET /files/{hash}. 404 → informe con Found = false.</summary>
    public async Task<ReputationReport> GetFileReportAsync(string sha256, CancellationToken ct)
    {
        using var resp = await HttpHelper.SendWithRetryAsync(http, () => Request(HttpMethod.Get, $"files/{sha256}"), ct);
        var body = await HttpHelper.ReadLimitedStringAsync(resp, ct, 16 * 1024 * 1024);
        ThrowOnError(resp.StatusCode, body, allowNotFound: true);
        if (resp.StatusCode == HttpStatusCode.NotFound)
            return new ReputationReport { Source = SourceName, Sha256 = sha256, Found = false };
        return ParseFileReport(body);
    }

    /// <summary>GET /files/{hash}/behaviour_summary. Devuelve null si la licencia no lo permite o no existe.</summary>
    public async Task<string?> GetBehaviourSummaryAsync(string sha256, CancellationToken ct)
    {
        using var resp = await HttpHelper.SendWithRetryAsync(http, () => Request(HttpMethod.Get, $"files/{sha256}/behaviour_summary"), ct);
        if (resp.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Forbidden) return null;
        var body = await HttpHelper.ReadLimitedStringAsync(resp, ct, 16 * 1024 * 1024);
        ThrowOnError(resp.StatusCode, body, false);
        return body;
    }

    /// <summary>POST /files (≤ 32 MB) o upload_url para archivos mayores. Devuelve el id de análisis.</summary>
    public async Task<string> UploadAsync(string path, CancellationToken ct)
    {
        var size = new FileInfo(path).Length;
        var target = "files";
        if (size > MaxDirectUpload)
        {
            using var urlResp = await HttpHelper.SendWithRetryAsync(http, () => Request(HttpMethod.Get, "files/upload_url"), ct);
            var urlBody = await HttpHelper.ReadLimitedStringAsync(urlResp, ct);
            ThrowOnError(urlResp.StatusCode, urlBody, false);
            target = JsonDocument.Parse(urlBody).RootElement.GetProperty("data").GetString()!;
        }

        using var resp = await HttpHelper.SendWithRetryAsync(http, () =>
        {
            var req = Request(HttpMethod.Post, target);
            var form = new MultipartFormDataContent();
            var file = new StreamContent(File.OpenRead(path));
            file.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            form.Add(file, "file", Path.GetFileName(path));
            req.Content = form;
            return req;
        }, ct, maxAttempts: 1);
        var body = await HttpHelper.ReadLimitedStringAsync(resp, ct);
        ThrowOnError(resp.StatusCode, body, false);
        return JsonDocument.Parse(body).RootElement.GetProperty("data").GetProperty("id").GetString()!;
    }

    /// <summary>GET /analyses/{id}. Devuelve el estado ("queued", "in-progress", "completed").</summary>
    public async Task<string> GetAnalysisStatusAsync(string analysisId, CancellationToken ct)
    {
        using var resp = await HttpHelper.SendWithRetryAsync(http, () => Request(HttpMethod.Get, $"analyses/{Uri.EscapeDataString(analysisId)}"), ct);
        var body = await HttpHelper.ReadLimitedStringAsync(resp, ct);
        ThrowOnError(resp.StatusCode, body, false);
        return JsonDocument.Parse(body).RootElement.GetProperty("data").GetProperty("attributes").GetProperty("status").GetString() ?? "unknown";
    }

    private static void ThrowOnError(HttpStatusCode status, string body, bool allowNotFound)
    {
        if ((int)status < 400 || (allowNotFound && status == HttpStatusCode.NotFound)) return;
        string code = status.ToString();
        try
        {
            if (JsonDocument.Parse(body).RootElement.TryGetProperty("error", out var err) && err.TryGetProperty("code", out var c))
                code = c.GetString() ?? code;
        }
        catch (JsonException) { }
        var transient = status is HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout || (int)status >= 500;
        throw new ApiException($"VirusTotal {(int)status} {code}", status, transient);
    }

    /// <summary>Normaliza <c>data.attributes</c> de un objeto file. Validación estricta del hash.</summary>
    public static ReputationReport ParseFileReport(string json)
    {
        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 64 });
        var a = doc.RootElement.GetProperty("data").GetProperty("attributes");
        var sha256 = Core.Validation.NormalizeSha256(Str(a, "sha256")) ?? throw new ApiException("Respuesta de VirusTotal sin SHA-256 válido");

        int malicious = 0, suspicious = 0, undetected = 0, harmless = 0;
        if (a.TryGetProperty("last_analysis_stats", out var stats))
        {
            malicious = Int(stats, "malicious");
            suspicious = Int(stats, "suspicious");
            undetected = Int(stats, "undetected");
            harmless = Int(stats, "harmless");
        }

        var detections = new Dictionary<string, string>();
        if (a.TryGetProperty("last_analysis_results", out var results) && results.ValueKind == JsonValueKind.Object)
            foreach (var engine in results.EnumerateObject())
            {
                var cat = Str(engine.Value, "category");
                if (cat is "malicious" or "suspicious")
                    detections[Core.Validation.Clip(engine.Name, 64)!] = Core.Validation.Clip(Str(engine.Value, "result") ?? cat, 200)!;
            }

        string? label = null, category = null, family = null;
        if (a.TryGetProperty("popular_threat_classification", out var ptc))
        {
            label = Str(ptc, "suggested_threat_label");
            if (ptc.TryGetProperty("popular_threat_category", out var cats) && cats.ValueKind == JsonValueKind.Array && cats.GetArrayLength() > 0)
                category = Str(cats[0], "value");
            if (ptc.TryGetProperty("popular_threat_name", out var names) && names.ValueKind == JsonValueKind.Array && names.GetArrayLength() > 0)
                family = Str(names[0], "value");
        }

        var tags = a.TryGetProperty("tags", out var t) && t.ValueKind == JsonValueKind.Array
            ? t.EnumerateArray().Select(x => x.GetString()).OfType<string>().Take(50).ToList()
            : [];

        return new ReputationReport
        {
            Source = SourceName,
            Sha256 = sha256,
            Found = true,
            Md5 = Str(a, "md5"),
            Sha1 = Str(a, "sha1"),
            FileName = Core.Validation.Clip(Str(a, "meaningful_name"), 260),
            FileType = Core.Validation.Clip(Str(a, "type_description"), 100),
            Size = a.TryGetProperty("size", out var sz) && sz.TryGetInt64(out var s) ? s : null,
            LastAnalysisDate = Epoch(a, "last_analysis_date"),
            FirstSubmissionDate = Epoch(a, "first_submission_date"),
            Malicious = malicious,
            Suspicious = suspicious,
            Undetected = undetected,
            Harmless = harmless,
            Reputation = a.TryGetProperty("reputation", out var rep) && rep.TryGetInt32(out var r) ? r : null,
            ThreatLabel = Core.Validation.Clip(label, 200),
            ThreatCategory = Core.Validation.Clip(category, 100),
            Family = Core.Validation.Clip(family, 100),
            EngineDetections = detections,
            Tags = tags,
            RawJson = Core.Validation.Clip(json, 64 * 1024),
        };
    }

    private static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static int Int(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.TryGetInt32(out var i) ? Math.Max(0, i) : 0;

    private static DateTimeOffset? Epoch(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.TryGetInt64(out var s) && s > 0 ? DateTimeOffset.FromUnixTimeSeconds(s) : null;
}
