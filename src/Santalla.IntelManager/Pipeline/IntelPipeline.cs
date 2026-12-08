using Santalla.Core.Abstractions;
using Santalla.Core.Models;
using Santalla.Data;
using Santalla.Engine.Hashing;

namespace Santalla.IntelManager.Pipeline;

public sealed record SourceRunResult(string Source, bool Ok, int Indicators, int Added, int Updated, int Rejected, int YaraAdded, string? Error, IReadOnlyList<string> Warnings);

/// <summary>
/// Adquisición → normalización (en cada fuente) → validación → deduplicación → confianza →
/// caducidad → historial. Nada llega a los clientes desde aquí: la promoción y el empaquetado
/// son pasos separados y explícitos.
/// </summary>
public sealed class IntelPipeline(SantallaDatabase db, ManagerSettings settings, ISantallaLog log)
{
    public async Task<IReadOnlyList<SourceRunResult>> RunAsync(IEnumerable<IIntelSource> sources, CancellationToken ct)
    {
        var results = new List<SourceRunResult>();
        foreach (var source in sources)
        {
            if (!source.IsConfigured)
            {
                results.Add(new SourceRunResult(source.Name, false, 0, 0, 0, 0, 0, "no configurada (falta Auth-Key o está desactivada)", []));
                continue;
            }
            try
            {
                var batch = await source.FetchAsync(ct);
                var stats = db.Intel.UpsertIndicators(batch.Indicators);
                var yaraAdded = 0;
                // Reglas con la misma lógica que otra ya existente (solo cambia nombre/metadatos) no aportan nada.
                var logic = new Dictionary<string, string>();
                foreach (var r in db.Yara.Texts(Enum.GetValues<ValidationState>()))
                    logic.TryAdd(YaraStore.LogicFingerprint(r.Text), YaraStore.Sha256Of(r.Text));
                var duplicates = 0;
                foreach (var rule in batch.YaraRules)
                {
                    var fp = YaraStore.LogicFingerprint(rule.Text);
                    var sha = YaraStore.Sha256Of(rule.Text);
                    if (!logic.TryAdd(fp, sha) && logic[fp] != sha) { duplicates++; continue; }
                    if (db.Yara.Add(rule).IsNew) yaraAdded++;
                }
                if (duplicates > 0) log.Info($"Fuente {source.Name}: {duplicates} reglas YARA descartadas por lógica idéntica a otra existente");
                db.Intel.RecordSourceResult(source.Name, true, batch.Indicators.Count + batch.YaraRules.Count, null);
                db.Intel.LogChange(source.Name, stats.Added + yaraAdded, stats.Updated, 0, batch.Rejected);
                log.Info($"Fuente {source.Name}: {batch.Indicators.Count} IOC ({stats.Added} nuevos), {yaraAdded} reglas YARA nuevas, {batch.Rejected} rechazados");
                results.Add(new SourceRunResult(source.Name, true, batch.Indicators.Count, stats.Added, stats.Updated, batch.Rejected, yaraAdded, null, batch.Warnings));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                db.Intel.RecordSourceResult(source.Name, false, 0, ex.Message);
                log.Error($"Fuente {source.Name} falló", ex);
                results.Add(new SourceRunResult(source.Name, false, 0, 0, 0, 0, 0, ex.Message, []));
            }
        }

        var expired = db.Intel.ExpireNetworkIndicators(IndicatorType.Url, TimeSpan.FromDays(settings.UrlMaxAgeDays))
                    + db.Intel.ExpireNetworkIndicators(IndicatorType.IpPort, TimeSpan.FromDays(settings.IpMaxAgeDays))
                    + db.Intel.ExpireNetworkIndicators(IndicatorType.Ip, TimeSpan.FromDays(settings.IpMaxAgeDays))
                    + db.Intel.ExpireNetworkIndicators(IndicatorType.Domain, TimeSpan.FromDays(settings.DomainMaxAgeDays));
        if (expired > 0)
        {
            db.Intel.LogChange("expiry", 0, 0, expired, 0);
            log.Info($"{expired} IOC de red caducados por antigüedad");
        }
        return results;
    }

    /// <summary>
    /// Promueve hashes validados a la base de firmas. Antes se descartan como falso positivo los que
    /// coinciden con el corpus benigno (software legítimo conocido).
    /// </summary>
    public (int Promoted, int FalsePositives) PromoteHashes(IReadOnlySet<string> benignHashes)
    {
        var candidates = db.Intel.Query(IndicatorType.Sha256, ValidationState.Validated, settings.MinHashConfidence)
            .Where(i => i.Validation == ValidationState.Validated).ToList();
        var fp = 0;
        var promote = new List<Indicator>();
        foreach (var i in candidates)
        {
            if (benignHashes.Contains(i.Value))
            {
                db.Intel.SetValidation(IndicatorType.Sha256, i.Value, ValidationState.FalsePositive);
                db.Signatures.MarkFalsePositive(i.Value);
                fp++;
                continue;
            }
            promote.Add(i);
        }
        var (added, updated) = db.Signatures.Upsert(promote);
        foreach (var i in promote) db.Intel.SetValidation(IndicatorType.Sha256, i.Value, ValidationState.Active);
        log.Info($"Promoción de hashes: {added} nuevos, {updated} actualizados, {fp} descartados como falso positivo");
        return (added + updated, fp);
    }

    /// <summary>Hashes SHA-256 del corpus benigno (limitado en número de archivos).</summary>
    public static IReadOnlySet<string> HashCorpus(IEnumerable<string> dirs, int maxFiles, CancellationToken ct)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in CorpusFiles(dirs, maxFiles))
        {
            ct.ThrowIfCancellationRequested();
            try { set.Add(FileHasher.Compute(f, ct).Sha256); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        return set;
    }

    public static IReadOnlyList<string> CorpusFiles(IEnumerable<string> dirs, int maxFiles)
    {
        var list = new List<string>();
        var opts = new EnumerationOptions { IgnoreInaccessible = true, RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (var d in dirs.Where(Directory.Exists))
            foreach (var f in Directory.EnumerateFiles(d, "*", opts))
            {
                if (list.Count >= maxFiles) return list;
                try { if (new FileInfo(f).Length is > 0 and < 64 * 1024 * 1024) list.Add(f); }
                catch (IOException) { }
            }
        return list;
    }
}
