using Santalla.Core.Abstractions;
using Santalla.Core.Config;
using Santalla.Data;
using Santalla.IntelManager;
using Santalla.IntelManager.Pipeline;
using Santalla.Intel.VirusTotal;
using Santalla.Updater;

namespace Santalla.Feeds;

/// <summary>
/// abuse.ch descargado directamente por este equipo con su propia Auth-Key (MalwareBazaar, ThreatFox,
/// URLhaus) más Feodo Tracker. Los hashes de muestras confirmadas pasan a firmas locales; los IOC de red
/// alimentan el monitor de conexiones.
/// </summary>
public sealed class AbuseChFeed(IReadOnlyList<IIntelSource> sources, SantallaDatabase db, FeedSettings settings, ISantallaLog log) : IFeed
{
    public string Name => "abuse.ch";
    public bool Enabled => sources.Any(s => s.IsConfigured);
    public TimeSpan Interval => TimeSpan.FromHours(Math.Max(1, settings.AbuseChIntervalHours));

    public async Task<FeedResult> RunAsync(CancellationToken ct)
    {
        var pipeline = new IntelPipeline(db, new ManagerSettings(), log);
        var results = await pipeline.RunAsync(sources.Where(s => s.IsConfigured && s.Name != "YARAify"), ct);
        // En el cliente no hay corpus benigno: la lista blanca local actúa como filtro de falsos positivos.
        var whitelist = db.Operational.Whitelist().Select(w => w.Sha256).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var (promoted, fps) = pipeline.PromoteHashes(whitelist);
        var ok = results.Any(r => r.Ok);
        var msg = string.Join("; ", results.Select(r => r.Ok ? $"{r.Source}: {r.Indicators} IOC ({r.Added} nuevos)" : $"{r.Source}: {r.Error}"))
                  + $"; {promoted} hashes a firmas, {fps} descartados por lista blanca";
        return new FeedResult(ok, msg, results.Sum(r => (long)r.Indicators));
    }
}

/// <summary>Paquetes de inteligencia firmados del canal del editor (reglas YARA validadas, firmas, heurística).</summary>
public sealed class PackageChannelFeed(UpdateClient updater, UpdateSettings settings) : IFeed
{
    public string Name => "Paquete Santalla";
    public bool Enabled => !string.IsNullOrWhiteSpace(settings.Channel) && !string.IsNullOrWhiteSpace(settings.PublicKeyPem);
    public TimeSpan Interval => TimeSpan.FromHours(Math.Max(1, settings.CheckIntervalHours));

    public async Task<FeedResult> RunAsync(CancellationToken ct)
    {
        var r = await updater.CheckAndApplyAsync(ct);
        return new FeedResult(r.Success, r.Message, r.ToVersion);
    }
}

/// <summary>Procesa la cola de consultas a VirusTotal pendientes, dentro de la cuota de este equipo.</summary>
public sealed class VirusTotalQueueFeed(VirusTotalProvider vt) : IFeed
{
    public string Name => "VirusTotal-cola";
    public bool Enabled => vt.IsConfigured;
    public TimeSpan Interval => TimeSpan.FromMinutes(15);

    public async Task<FeedResult> RunAsync(CancellationToken ct)
    {
        var n = await vt.ProcessPendingAsync(40, ct);
        var s = vt.Status();
        return new FeedResult(true, $"{n} consultas resueltas; pendientes {s.Pending}; uso hoy {s.UsedToday}/{s.DailyQuota}", n);
    }
}
