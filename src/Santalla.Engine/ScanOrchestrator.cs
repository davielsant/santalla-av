using System.Collections.Concurrent;
using Santalla.Core.Abstractions;
using Santalla.Core.Config;
using Santalla.Core.Models;
using Santalla.Data;
using Santalla.Engine.Archives;
using Santalla.Engine.Hashing;
using Santalla.Engine.Yara;

namespace Santalla.Engine;

public sealed record ScanRequest
{
    public required ScanKind Kind { get; init; }
    public required IReadOnlyList<string> Paths { get; init; }
    /// <summary>Consultar proveedores de reputación (VirusTotal…) para resultados no concluyentes.</summary>
    public bool UseReputation { get; init; } = true;
    /// <summary>false = reanalizar todo aunque haya un veredicto en caché para el mismo contenido y versión de motores.</summary>
    public bool UseCache { get; init; } = true;
    /// <summary>Si se indica, sustituye la política de acción para maliciosos.</summary>
    public ThreatAction? OnMaliciousOverride { get; init; }
    /// <summary>Recibe cada resultado (incluidos los seguros) a medida que se produce.</summary>
    public Action<ScanResult>? OnResult { get; init; }
    /// <summary>Sesión existente (tiempo real): no se crea una entrada nueva en el historial por cada lote.</summary>
    public long? ExistingScanId { get; init; }
    /// <summary>Encolar en VirusTotal (sin esperar) los ejecutables desconocidos en lugar de consultarlos en línea.</summary>
    public bool DeferReputation { get; init; }
    /// <summary>
    /// Filtro por archivo. El servicio lo usa en los análisis que pide un usuario: solo se analizan los archivos que
    /// ese usuario puede leer, para no revelarle el contenido de perfiles ajenos.
    /// </summary>
    public Func<string, bool>? Include { get; init; }
}

/// <summary>
/// Flujo de análisis bajo demanda: enumerar → hash → lista blanca/caché → motores locales →
/// reputación (si no concluyente) → puntuación → persistencia → acción según política.
/// </summary>
public sealed class ScanOrchestrator
{
    private readonly SantallaSettings _settings;
    private readonly SantallaPaths _paths;
    private readonly SantallaDatabase _db;
    private readonly IReadOnlyList<IDetectionEngine> _engines;
    private readonly IReadOnlyList<IReputationProvider> _reputation;
    private readonly IRiskScorer _scorer;
    private readonly IQuarantine? _quarantine;
    private readonly ISantallaLog _log;
    /// <summary>Tiempo acumulado por motor en el análisis en curso (diagnóstico de rendimiento).</summary>
    private readonly ConcurrentDictionary<string, long> _engineMs = new();

    public ScanOrchestrator(SantallaSettings settings, SantallaPaths paths, SantallaDatabase db,
        IReadOnlyList<IDetectionEngine> engines, IReadOnlyList<IReputationProvider> reputation,
        IRiskScorer scorer, IQuarantine? quarantine, ISantallaLog log)
    {
        _settings = settings;
        _paths = paths;
        _db = db;
        _engines = engines;
        _reputation = reputation;
        _scorer = scorer;
        _quarantine = quarantine;
        _log = log;
    }

    public IReadOnlyList<IDetectionEngine> Engines => _engines;

    public async Task<ScanSummary> ScanAsync(ScanRequest req, IProgress<ScanProgress>? progress, CancellationToken ct)
    {
        var started = DateTimeOffset.UtcNow;
        var session = req.ExistingScanId is not null;
        var scanId = req.ExistingScanId ?? _db.Operational.BeginScan(req.Kind, string.Join(";", req.Paths.Take(20)));
        if (!session) _log.Info($"Análisis {req.Kind} #{scanId} iniciado: {string.Join(", ", req.Paths.Take(5))}{(req.Paths.Count > 5 ? "…" : "")}");

        foreach (var y in _engines.OfType<YaraEngine>()) await y.EnsureCompiledAsync(ct);
        if (!session) _engineMs.Clear();
        var contentVersion = ContentVersion();

        int scanned = 0, errors = 0, skipped = 0, unknown = 0;
        var detections = new List<ScanResult>();
        var cancelled = false;
        try
        {
            var files = EnumerateFiles(req.Paths);
            if (req.Include is { } include) files = files.Where(include);
            foreach (var chunk in files.Chunk(_settings.Limits.BatchSize))
            {
                ct.ThrowIfCancellationRequested();
                var targets = new ConcurrentBag<ScanTarget>();
                await Parallel.ForEachAsync(chunk, new ParallelOptions { MaxDegreeOfParallelism = _settings.Limits.HashParallelism, CancellationToken = ct },
                    (path, token) =>
                    {
                        try
                        {
                            var len = new FileInfo(path).Length;
                            if (len > _settings.Limits.MaxFileSizeBytes) { Interlocked.Increment(ref skipped); return ValueTask.CompletedTask; }
                            targets.Add(new ScanTarget { PhysicalPath = path, LogicalPath = path, Hashes = FileHasher.Compute(path, token) });
                        }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                        {
                            Interlocked.Increment(ref errors);
                        }
                        return ValueTask.CompletedTask;
                    });

                var results = await ProcessBatchAsync(targets.ToList(), scanId, req, contentVersion, ct);
                foreach (var r in results)
                {
                    if (r.Target.ContainerPath is null) scanned++;
                    if (r.Assessment.Verdict >= Verdict.Suspicious) detections.Add(r);
                    else if (r.Assessment.Verdict == Verdict.Unknown && r.Target.ContainerPath is null) unknown++;
                    req.OnResult?.Invoke(r);
                }
                progress?.Report(new ScanProgress(scanned, detections.Count, chunk[^1]));
            }
        }
        catch (OperationCanceledException)
        {
            cancelled = true;
        }

        if (!session)
        {
            _db.Operational.EndScan(scanId, scanned, detections.Count, errors, cancelled);
            _log.Info($"Análisis #{scanId} tiempo por motor: {string.Join(", ", _engineMs.OrderByDescending(kv => kv.Value).Select(kv => $"{kv.Key}={kv.Value / 1000.0:F1}s"))}");
            _log.Info($"Análisis #{scanId} {(cancelled ? "cancelado" : "terminado")}: {scanned} archivos, {detections.Count} detecciones, {unknown} desconocidos, {errors} errores");
        }
        else
        {
            _db.Operational.AddToSession(scanId, scanned, detections.Count, errors);
        }
        return new ScanSummary
        {
            ScanId = scanId,
            Kind = req.Kind,
            Started = started,
            Finished = DateTimeOffset.UtcNow,
            FilesScanned = scanned,
            Errors = errors,
            Skipped = skipped,
            Unknown = unknown,
            Detections = detections,
            Cancelled = cancelled,
        };
    }

    /// <summary>Versión de la lógica de análisis/puntuación. Incrementar al cambiar cómo se interpretan los hallazgos.</summary>
    public const string LogicVersion = "7";

    /// <summary>Clave de caché: si cambia cualquier firma, regla, motor o la lógica, los veredictos en caché se invalidan.</summary>
    public string ContentVersion() =>
        $"logic={LogicVersion}|" + string.Join("|", _engines.Where(e => e.IsAvailable).Select(e => $"{e.Name}={e.ContentVersion}"));

    private async Task<List<ScanResult>> ProcessBatchAsync(List<ScanTarget> batch, long scanId, ScanRequest req, string contentVersion, CancellationToken ct)
    {
        var results = new List<ScanResult>();
        var pending = new List<ScanTarget>();
        foreach (var t in batch)
        {
            if (_db.Operational.IsWhitelisted(t.Hashes.Sha256))
            {
                var f = new Finding { Engine = "Whitelist", Category = FindingCategory.Whitelist, RuleId = "whitelist", Weight = 0 };
                results.Add(new ScanResult { Target = t, Assessment = _scorer.Score(t, [f], null) });
                continue;
            }
            var cached = req.UseCache ? _db.Operational.GetCachedVerdict(t.Hashes.Sha256) : null;
            if (cached is not null && cached.ContentVersion == contentVersion && cached.Verdict is Verdict.Safe or Verdict.Malicious)
            {
                results.Add(new ScanResult
                {
                    Target = t,
                    FromCache = true,
                    Assessment = new Assessment
                    {
                        Verdict = cached.Verdict,
                        Score = cached.Score,
                        ThreatName = cached.ThreatName,
                        Findings = [],
                        Explanation = [$"Veredicto en caché ({cached.LastScanned.ToLocalTime():yyyy-MM-dd HH:mm})"],
                    },
                });
                continue;
            }
            pending.Add(t);
        }

        var tempDir = Path.Combine(_paths.Temp, $"batch-{Guid.NewGuid():N}");
        try
        {
            var containerFindings = new Dictionary<ScanTarget, List<Finding>>();
            var all = new List<ScanTarget>(pending);
            foreach (var t in pending) ExpandArchive(t, all, containerFindings, tempDir, ct);

            var findings = all.ToDictionary(t => t, _ => new List<Finding>());
            foreach (var (t, list) in containerFindings) findings[t].AddRange(list);
            // Los motores son independientes: se ejecutan a la vez sobre el lote. ClamAV (TCP) y YARA (subproceso) pasan
            // la mayor parte del tiempo esperando, así que el coste del lote se acerca al del motor más lento y no a la suma.
            async Task<(IDetectionEngine, IReadOnlyDictionary<ScanTarget, IReadOnlyList<Finding>>?, Exception?, long)> Run(IDetectionEngine engine)
            {
                var sw = System.Diagnostics.Stopwatch.StartNew();
                try
                {
                    var r = await engine.AnalyzeAsync(all, ct).ConfigureAwait(false);
                    return (engine, r, (Exception?)null, sw.ElapsedMilliseconds);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    return (engine, (IReadOnlyDictionary<ScanTarget, IReadOnlyList<Finding>>?)null, ex, sw.ElapsedMilliseconds);
                }
            }
            var available = _engines.Where(e => e.IsAvailable).ToList();
            (IDetectionEngine, IReadOnlyDictionary<ScanTarget, IReadOnlyList<Finding>>?, Exception?, long)[] runs;
            if (_settings.Limits.ParallelEngines) runs = await Task.WhenAll(available.Select(Run));
            else
            {
                runs = new (IDetectionEngine, IReadOnlyDictionary<ScanTarget, IReadOnlyList<Finding>>?, Exception?, long)[available.Count];
                for (var i = 0; i < available.Count; i++) runs[i] = await Run(available[i]);
            }
            foreach (var (engine, r, error, ms) in runs)
            {
                if (r is not null) foreach (var (t, list) in r) findings[t].AddRange(list);
                else
                {
                    _log.Error($"Motor {engine.Name} falló en un lote", error);
                    foreach (var t in all) findings[t].Add(PerFileEngine.Incomplete(engine.Name, error!.Message));
                }
                _engineMs.AddOrUpdate(engine.Name, ms, (_, v) => v + ms);
            }

            // Miembros más profundos primero: su veredicto se propaga al contenedor.
            var scored = new Dictionary<ScanTarget, ScanResult>();
            foreach (var t in all.OrderByDescending(t => t.Depth))
            {
                foreach (var member in scored.Values.Where(m => m.Target.ContainerPath == t.LogicalPath && m.Assessment.Verdict >= Verdict.Suspicious))
                    findings[t].Add(new Finding
                    {
                        Engine = "Archive",
                        Category = FindingCategory.ArchiveMember,
                        RuleId = "archive.member",
                        Weight = member.Assessment.Score,
                        ThreatName = member.Assessment.ThreatName,
                        Description = "Contiene un objeto detectado",
                        Evidence = member.Target.LogicalPath,
                    });
                var assessment = _scorer.Score(t, findings[t], null);
                ReputationReport? rep = null;
                if (req.UseReputation && NeedsReputation(t, assessment))
                {
                    (assessment, rep) = req.DeferReputation
                        ? Defer(t, findings[t], assessment)
                        : await EnrichAsync(t, findings[t], assessment, ct);
                }
                scored[t] = new ScanResult { Target = t, Assessment = assessment, Reputation = rep };
            }

            foreach (var r in scored.Values)
            {
                Persist(r, scanId, contentVersion);
                if (r.Target.ContainerPath is null) Act(r, scanId, req);
                results.Add(r);
            }
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); }
            catch (IOException ex) { _log.Warn($"No se pudo limpiar {tempDir}: {ex.Message}"); }
        }
        return results;
    }

    private void ExpandArchive(ScanTarget t, List<ScanTarget> all, Dictionary<ScanTarget, List<Finding>> containerFindings, string tempDir, CancellationToken ct)
    {
        if (t.Depth >= _settings.Limits.MaxArchiveDepth || !ArchiveExtractor.IsZip(t.PhysicalPath)) return;
        var dest = Path.Combine(tempDir, Guid.NewGuid().ToString("N")[..12]);
        var ex = ArchiveExtractor.ExtractZip(t.PhysicalPath, dest, _settings.Limits, ct);
        if (ex.Problems.Count > 0)
        {
            var list = containerFindings.TryGetValue(t, out var l) ? l : containerFindings[t] = [];
            list.Add(PerFileEngine.Incomplete("Archive", string.Join("; ", ex.Problems.Take(5))));
            if (ex.Problems.Any(p => p.Contains("bomba", StringComparison.OrdinalIgnoreCase)))
                list.Add(new Finding
                {
                    Engine = "Archive",
                    Category = FindingCategory.Heuristic,
                    RuleId = "archive.bomb",
                    Weight = 30,
                    ThreatName = "Heur.ZipBomb",
                    Description = "Posible bomba de descompresión",
                });
        }
        foreach (var e in ex.Entries)
        {
            try
            {
                var member = new ScanTarget
                {
                    PhysicalPath = e.PhysicalPath,
                    LogicalPath = $"{t.LogicalPath}>{e.EntryName}",
                    ContainerPath = t.LogicalPath,
                    Depth = t.Depth + 1,
                    Hashes = FileHasher.Compute(e.PhysicalPath, ct),
                };
                all.Add(member);
                ExpandArchive(member, all, containerFindings, tempDir, ct);
            }
            catch (IOException ioe)
            {
                _log.Warn($"No se pudo leer el miembro {e.EntryName}: {ioe.Message}");
            }
        }
    }

    private bool NeedsReputation(ScanTarget t, Assessment a)
    {
        if (_reputation.Count == 0 || a.Verdict == Verdict.Malicious) return false;
        if (!_settings.VirusTotal.OnlyInconclusive) return true;
        return a.Verdict is Verdict.Suspicious or Verdict.Unknown;
    }

    /// <summary>
    /// Autoenriquecimiento sin bloquear: los ejecutables desconocidos se encolan y la cola se procesa
    /// dentro de la cuota; si la respuesta cambia el veredicto, la protección vuelve a analizar el archivo.
    /// </summary>
    private (Assessment, ReputationReport?) Defer(ScanTarget t, List<Finding> findings, Assessment a)
    {
        ReputationReport? first = null;
        foreach (var p in _reputation)
        {
            // Los informes ya recibidos (aunque caducados) se aplican sin red; los que faltan se encolan.
            var cached = _db.Intel.GetReport(t.Hashes.Sha256, p.Name, includeExpired: true);
            if (cached is not null)
            {
                first ??= cached;
                findings.AddRange(p.Interpret(cached, _settings.Scoring));
            }
            else if (p.IsConfigured)
            {
                _db.Intel.EnqueueLookup(t.Hashes.Sha256, p.Name, null);
            }
        }
        return first is null ? (a, null) : (_scorer.Score(t, findings, first), first);
    }

    private async Task<(Assessment, ReputationReport?)> EnrichAsync(ScanTarget t, List<Finding> findings, Assessment current, CancellationToken ct)
    {
        ReputationReport? first = null;
        foreach (var provider in _reputation.Where(p => p.IsConfigured))
        {
            try
            {
                var rep = await provider.LookupHashAsync(t.Hashes.Sha256, ct);
                if (rep is null) continue;
                first ??= rep;
                findings.AddRange(provider.Interpret(rep, _settings.Scoring));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _log.Warn($"Reputación {provider.Name} no disponible para {t.Hashes.Sha256}: {ex.Message}");
            }
        }
        return first is null ? (current, null) : (_scorer.Score(t, findings, first), first);
    }

    private void Persist(ScanResult r, long scanId, string contentVersion)
    {
        _db.Operational.SaveFile(r.Target.Hashes, r.Target.LogicalPath, r.Assessment, contentVersion);
        if (r.Assessment.Verdict >= Verdict.Suspicious) _db.Operational.SaveDetections(scanId, r);
    }

    private void Act(ScanResult r, long scanId, ScanRequest req)
    {
        var action = r.Assessment.Verdict switch
        {
            Verdict.Malicious => req.OnMaliciousOverride ?? _settings.Actions.OnMalicious,
            Verdict.Suspicious => _settings.Actions.OnSuspicious,
            _ => (ThreatAction?)null,
        };
        if (action is null) return;

        var incident = _db.Operational.AddIncident(scanId, r, action.Value.ToString(), action == ThreatAction.Quarantine ? "Pending" : "Open");
        r.ActionTaken = action.Value;
        if (action != ThreatAction.Quarantine || _quarantine is null) return;
        try
        {
            var q = _quarantine.Isolate(r.Target.PhysicalPath, r.Target.Hashes.Sha256,
                $"Análisis #{scanId}: {r.Assessment.Verdict} ({r.Assessment.Score})", r.Assessment.ThreatName);
            r.QuarantineId = q.Id;
            _db.Operational.UpdateIncident(incident, "Quarantine", "Quarantined");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            _log.Error($"No se pudo poner en cuarentena {r.Target.PhysicalPath}", ex);
            _db.Operational.UpdateIncident(incident, "Quarantine", "Failed: " + ex.Message);
            r.ActionTaken = ThreatAction.Log;
        }
    }

    /// <summary>Recorrido sin seguir puntos de reanálisis, omitiendo exclusiones y el directorio de datos.</summary>
    public IEnumerable<string> EnumerateFiles(IEnumerable<string> roots)
    {
        var exclusions = _settings.Exclusions.Select(e => e.TrimEnd('\\')).Concat(_paths.SelfRoots()).ToList();
        bool Excluded(string p) => exclusions.Any(e => p.StartsWith(e, StringComparison.OrdinalIgnoreCase) &&
            (p.Length == e.Length || p[e.Length] == '\\'));
        var options = new EnumerationOptions
        {
            IgnoreInaccessible = true,
            RecurseSubdirectories = false,
            AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.Offline,
            ReturnSpecialDirectories = false,
        };

        foreach (var root in roots)
        {
            var full = Path.GetFullPath(Environment.ExpandEnvironmentVariables(root));
            if (File.Exists(full))
            {
                if (!Excluded(full)) yield return full;
                continue;
            }
            if (!Directory.Exists(full)) continue;
            var stack = new Stack<string>();
            stack.Push(full);
            while (stack.Count > 0)
            {
                var dir = stack.Pop();
                if (Excluded(dir)) continue;
                IEnumerable<string> files, dirs;
                try
                {
                    files = Directory.EnumerateFiles(dir, "*", options).ToList();
                    dirs = Directory.EnumerateDirectories(dir, "*", options).ToList();
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    continue;
                }
                foreach (var f in files) if (!Excluded(f)) yield return f;
                foreach (var d in dirs) stack.Push(d);
            }
        }
    }
}
