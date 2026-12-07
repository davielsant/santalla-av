using Santalla.Core.Models;
using Santalla.Data;
using Santalla.Host;
using Santalla.Intel.AbuseCh;
using Santalla.Intel.VirusTotal;

namespace Santalla.Protection;

/// <summary>
/// Autoenriquecimiento (Fase 3): los ejecutables desconocidos se consultan en VirusTotal/MalwareBazaar desde
/// la cola. Cuando la respuesta es concluyente y está verificada, el hash pasa a firma local (funciona sin
/// Internet desde entonces) y el archivo se vuelve a analizar. Solo hashes: ninguna regla se genera ni activa aquí.
/// </summary>
public sealed class EnrichmentService(SantallaRuntime rt, EventBus bus, Action<string> enqueueFile)
{
    /// <summary>Motores de VT a partir de los cuales el hash se considera verificado sin segunda fuente.</summary>
    public const int VerifiedEngines = 15;

    public int Process()
    {
        var since = SqliteDb.ParseDate(rt.Db.Operational.GetMeta("enrichment:last")) ?? DateTimeOffset.UtcNow.AddDays(-1);
        var now = DateTimeOffset.UtcNow;
        var promoted = 0;
        foreach (var vt in RecentReports(VirusTotalClient.SourceName, since))
        {
            var mb = rt.Db.Intel.GetReport(vt.Sha256, MalwareBazaarProvider.SourceName, includeExpired: true);
            if (!IsVerified(vt, mb, rt.Settings.Scoring.VirusTotalMaliciousEngines)) continue;
            var family = vt.Family ?? mb?.Family ?? vt.ThreatLabel?.Split('/', '.').LastOrDefault();
            rt.Db.Signatures.Upsert(
            [
                new Indicator
                {
                    Type = IndicatorType.Sha256,
                    Value = vt.Sha256,
                    Source = "Enriquecimiento",
                    Family = family,
                    Classification = vt.ThreatCategory ?? "malware",
                    Confidence = mb?.Found == true ? 0.95 : 0.9,
                    Evidence = $"VirusTotal {vt.Malicious}/{vt.EnginesTotal}{(mb?.Found == true ? " + MalwareBazaar" : "")}",
                    Validation = ValidationState.Active,
                },
            ], severity: 90);
            promoted++;
            var path = rt.Db.Operational.LastPathOf(vt.Sha256);
            if (path is not null && File.Exists(path)) enqueueFile(path);
            bus.Publish(new ProtectionEvent
            {
                Kind = EventKind.Enrichment,
                Severity = EventSeverity.Threat,
                Title = $"Inteligencia externa confirmó malware: {family ?? vt.ThreatLabel ?? vt.Sha256[..12]}",
                Detail = $"VirusTotal {vt.Malicious}/{vt.EnginesTotal} motores{(mb?.Found == true ? ", presente en MalwareBazaar" : "")}. Añadido a firmas locales.",
                Path = path,
                Action = path is null ? "Firma añadida" : "Firma añadida; archivo reanalizado",
            });
        }
        rt.Db.Operational.SetMeta("enrichment:last", now.ToString("O"));
        return promoted;
    }

    /// <summary>
    /// Verificado si muchos motores coinciden (≥15), o si se supera el umbral de VT y otra fuente
    /// independiente (MalwareBazaar) lo confirma. Una sola detección nunca basta.
    /// </summary>
    public static bool IsVerified(ReputationReport vt, ReputationReport? mb, int threshold) =>
        vt.Found && (vt.Malicious >= VerifiedEngines || vt.Malicious >= threshold && mb?.Found == true);

    private IEnumerable<ReputationReport> RecentReports(string source, DateTimeOffset since)
    {
        using var c = rt.Db.Intel.Db.Open();
        using var cmd = SqliteDb.Cmd(c, "SELECT Sha256 FROM VirusTotalReports WHERE Source=$s AND RetrievedAt >= $since AND Malicious > 0",
            ("$s", source), ("$since", since.ToString("O")));
        using var r = cmd.ExecuteReader();
        var hashes = new List<string>();
        while (r.Read()) hashes.Add(r.GetString(0));
        foreach (var h in hashes)
            if (rt.Db.Intel.GetReport(h, source, includeExpired: true) is { } rep) yield return rep;
    }
}
