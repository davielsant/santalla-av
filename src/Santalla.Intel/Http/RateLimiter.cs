using Santalla.Data;

namespace Santalla.Intel.Http;

/// <summary>
/// Limitador de ventana deslizante por minuto y por día, persistido en intel.db para que las
/// cuotas se respeten entre ejecuciones (CLI, GUI y servicio comparten la misma cuenta de la API).
/// </summary>
public sealed class RateLimiter(IntelStore store, string provider, int perMinute, int perDay)
{
    private readonly SemaphoreSlim _gate = new(1, 1);

    public int UsedToday => (int)store.CountApiCalls(provider, TimeSpan.FromDays(1));
    public int UsedLastMinute => (int)store.CountApiCalls(provider, TimeSpan.FromMinutes(1));
    public int RemainingToday => Math.Max(0, perDay - UsedToday);

    /// <summary>
    /// Reserva un hueco. Si la cuota diaria está agotada devuelve false de inmediato. Si solo lo está
    /// la del minuto, espera hasta <paramref name="maxWait"/>; pasado ese tiempo devuelve false.
    /// </summary>
    public async Task<bool> TryAcquireAsync(TimeSpan maxWait, CancellationToken ct)
    {
        var deadline = DateTimeOffset.UtcNow + maxWait;
        await _gate.WaitAsync(ct);
        try
        {
            while (true)
            {
                if (UsedToday >= perDay) return false;
                if (UsedLastMinute < perMinute)
                {
                    store.RecordApiCall(provider);
                    return true;
                }
                var oldest = store.OldestApiCall(provider, TimeSpan.FromMinutes(1)) ?? DateTimeOffset.UtcNow;
                var wait = oldest.AddMinutes(1) - DateTimeOffset.UtcNow + TimeSpan.FromMilliseconds(250);
                if (DateTimeOffset.UtcNow + wait > deadline) return false;
                await Task.Delay(wait > TimeSpan.Zero ? wait : TimeSpan.FromMilliseconds(250), ct);
            }
        }
        finally
        {
            _gate.Release();
        }
    }
}
