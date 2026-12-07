using Santalla.Core.Models;
using Santalla.Data;

namespace Santalla.Host;

/// <summary>
/// Correlación de amenazas (Fase 3): agrupa incidentes por familia, cruza los hashes detectados con las
/// fuentes de firmas e IOC que los conocen y relaciona procesos sospechosos, persistencia y conexiones a C2
/// para ver una misma intrusión como un todo.
/// </summary>
public static class CorrelationReport
{
    public static IReadOnlyList<string> Build(SantallaRuntime rt, int days = 30)
    {
        var lines = new List<string>();
        var since = DateTimeOffset.UtcNow.AddDays(-days);
        var incidents = rt.Db.Operational.Incidents(5000).Where(i => i.At >= since).ToList();
        lines.Add($"Correlación de los últimos {days} días: {incidents.Count} incidentes, {incidents.Select(i => i.Sha256).Where(h => h.Length == 64).Distinct().Count()} archivos distintos");

        lines.Add("");
        lines.Add("Familias / amenazas:");
        foreach (var g in incidents.Where(i => i.Verdict >= Verdict.Suspicious).GroupBy(i => Family(i.ThreatName)).OrderByDescending(g => g.Count()).Take(15))
        {
            var files = g.Select(i => i.Path).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            lines.Add($"  {g.Key,-45} {g.Count(),4} incidentes · {files.Count} ubicaciones · última {g.Max(i => i.At).ToLocalTime():g}");
            foreach (var f in files.Take(3)) lines.Add($"      {f}");
        }

        lines.Add("");
        lines.Add("Fuentes que conocen los hashes detectados:");
        var bySource = new Dictionary<string, int>();
        foreach (var sha in incidents.Select(i => i.Sha256).Where(Core.Validation.IsSha256).Distinct())
        {
            if (rt.Db.Signatures.FindBySha256(sha) is { } sig) bySource[sig.Source] = bySource.GetValueOrDefault(sig.Source) + 1;
            if (rt.Db.Intel.Find(IndicatorType.Sha256, sha) is { } ind)
                foreach (var s in ind.Source.Split(',')) bySource[s] = bySource.GetValueOrDefault(s) + 1;
            foreach (var src in new[] { "VirusTotal", "MalwareBazaar" })
                if (rt.Db.Intel.GetReport(sha, src, includeExpired: true) is { Found: true }) bySource[src] = bySource.GetValueOrDefault(src) + 1;
        }
        if (bySource.Count == 0) lines.Add("  (ninguna fuente externa; detecciones por YARA, ClamAV o heurística)");
        foreach (var (s, n) in bySource.OrderByDescending(kv => kv.Value)) lines.Add($"  {s,-25} {n}");

        var processes = rt.Db.Operational.ProcessEvents(5000).Where(p => p.At >= since && p.Details is not null).ToList();
        lines.Add("");
        lines.Add($"Procesos con indicios ({processes.Count}):");
        foreach (var g in processes.GroupBy(p => p.Details!).OrderByDescending(g => g.Count()).Take(10))
            lines.Add($"  {g.Count(),4}× {g.Key}  ej.: {Path.GetFileName(g.First().Image)} {Core.Validation.Clip(g.First().CommandLine, 120)}");

        var persistence = incidents.Where(i => i.Path.StartsWith("[Persistence]") || (i.ThreatName ?? "").StartsWith("Nueva entrada de inicio")).ToList();
        var c2 = incidents.Where(i => (i.ThreatName ?? "").StartsWith("Conexión a servidor")).ToList();
        var ransom = incidents.Where(i => (i.ThreatName ?? "").Contains("RANSOMWARE", StringComparison.OrdinalIgnoreCase) || (i.ThreatName ?? "").Contains("Actividad masiva")).ToList();
        lines.Add("");
        lines.Add($"Persistencia nueva: {persistence.Count} · Conexiones a C2: {c2.Count} · Alertas de ransomware: {ransom.Count}");

        // Señales combinadas: un mismo ejecutable implicado en varias categorías indica intrusión activa.
        var paths = incidents.Where(i => i.Verdict >= Verdict.Suspicious).Select(i => i.Path).ToList();
        var multi = paths.Where(p => !p.StartsWith('[')).GroupBy(p => p, StringComparer.OrdinalIgnoreCase)
            .Where(g => incidents.Where(i => string.Equals(i.Path, g.Key, StringComparison.OrdinalIgnoreCase)).Select(i => Category(i.ThreatName)).Distinct().Count() > 1)
            .Select(g => g.Key).ToList();
        if (multi.Count > 0 || c2.Count > 0 && persistence.Count > 0)
        {
            lines.Add("");
            lines.Add("⚠ Indicios combinados de intrusión activa:");
            foreach (var p in multi.Take(10)) lines.Add($"  {p} aparece en varias categorías (archivo, proceso, persistencia o red)");
            if (c2.Count > 0 && persistence.Count > 0) lines.Add("  Hay conexiones a C2 y persistencia nueva en el mismo periodo: aísle el equipo y revise.");
        }
        return lines;
    }

    private static string Family(string? threat)
    {
        if (string.IsNullOrWhiteSpace(threat)) return "(sin nombre)";
        var t = threat.Split(':')[^1].Trim();
        return t.Length > 45 ? t[..45] : t;
    }

    private static string Category(string? threat) => threat switch
    {
        null => "archivo",
        _ when threat.StartsWith("Proceso") || threat.StartsWith("Ejecución") => "proceso",
        _ when threat.StartsWith("Nueva entrada") => "persistencia",
        _ when threat.StartsWith("Conexión") => "red",
        _ => "archivo",
    };
}
