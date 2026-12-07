using System.Net;
using System.Net.Http.Headers;

namespace Santalla.Intel.Http;

public sealed class ApiException(string message, HttpStatusCode? status = null, bool transient = false) : Exception(message)
{
    public HttpStatusCode? Status { get; } = status;
    /// <summary>true = reintentable más tarde (red, 5xx, cuota).</summary>
    public bool Transient { get; } = transient;
}

public static class HttpHelper
{
    /// <summary>Tamaño máximo aceptado de una respuesta (protege frente a respuestas hostiles).</summary>
    public const long MaxResponseBytes = 256L * 1024 * 1024;

    public static HttpClient CreateClient(TimeSpan? timeout = null)
    {
        var handler = new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            AllowAutoRedirect = true,
            MaxAutomaticRedirections = 3,
        };
        var c = new HttpClient(handler) { Timeout = timeout ?? TimeSpan.FromSeconds(60), MaxResponseContentBufferSize = int.MaxValue };
        c.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("SantallaAV", "0.1"));
        return c;
    }

    /// <summary>
    /// Ejecuta con reintentos controlados (backoff exponencial 2s, 4s, 8s) solo para errores
    /// transitorios de red o 5xx. 4xx y 429 se devuelven sin reintentar (los gestiona el llamante).
    /// </summary>
    public static async Task<HttpResponseMessage> SendWithRetryAsync(HttpClient client, Func<HttpRequestMessage> build, CancellationToken ct, int maxAttempts = 3)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                var resp = await client.SendAsync(build(), HttpCompletionOption.ResponseHeadersRead, ct);
                if ((int)resp.StatusCode < 500 || attempt >= maxAttempts) return resp;
                resp.Dispose();
            }
            catch (HttpRequestException) when (attempt < maxAttempts)
            {
            }
            catch (TaskCanceledException) when (!ct.IsCancellationRequested && attempt < maxAttempts)
            {
                // Timeout de HttpClient.
            }
            catch (HttpRequestException ex)
            {
                throw new ApiException("Error de red: " + ex.Message, transient: true);
            }
            catch (TaskCanceledException) when (!ct.IsCancellationRequested)
            {
                throw new ApiException("Tiempo de espera agotado", transient: true);
            }
            await Task.Delay(TimeSpan.FromSeconds(Math.Pow(2, attempt)), ct);
        }
    }

    public static async Task<string> ReadLimitedStringAsync(HttpResponseMessage resp, CancellationToken ct, long max = MaxResponseBytes)
    {
        if (resp.Content.Headers.ContentLength > max) throw new ApiException("Respuesta demasiado grande");
        var bytes = await ReadLimitedBytesAsync(resp, ct, max);
        return System.Text.Encoding.UTF8.GetString(bytes);
    }

    public static async Task<byte[]> ReadLimitedBytesAsync(HttpResponseMessage resp, CancellationToken ct, long max = MaxResponseBytes)
    {
        await using var s = await resp.Content.ReadAsStreamAsync(ct);
        using var ms = new MemoryStream();
        var buf = new byte[81920];
        int n;
        while ((n = await s.ReadAsync(buf, ct)) > 0)
        {
            ms.Write(buf, 0, n);
            if (ms.Length > max) throw new ApiException("Respuesta demasiado grande");
        }
        return ms.ToArray();
    }
}
