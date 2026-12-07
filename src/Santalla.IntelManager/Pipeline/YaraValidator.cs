using System.Text;
using Santalla.Core.Abstractions;
using Santalla.Core.Models;
using Santalla.Data;
using Santalla.Engine;
using Santalla.Engine.Yara;

namespace Santalla.IntelManager.Pipeline;

public sealed record YaraValidationSummary(int Checked, int Validated, int SyntaxRejected, int FalsePositiveRejected, int Deferred, IReadOnlyList<string> Details);

/// <summary>
/// Validación obligatoria de reglas YARA antes de su aprobación:
/// 1) sintaxis y rendimiento (yarac --fail-on-warnings), 2) cero coincidencias en el corpus benigno,
/// 3) coincidencias en el corpus de laboratorio (informativo). Resultado: Validated o Rejected.
/// La aprobación (Validated → Approved) es siempre una acción humana separada.
/// </summary>
public sealed class YaraValidator(YaraCli cli, YaraStore store, string tempDir, ISantallaLog log)
{
    public async Task<YaraValidationSummary> ValidateProposedAsync(IReadOnlyList<string> benignFiles, IReadOnlyList<string> labFiles, CancellationToken ct, int limit = int.MaxValue)
    {
        var units = store.Texts(ValidationState.Proposed).Take(limit).ToList();
        var details = new List<string>();
        int syntaxRejected = 0, fpRejected = 0, validated = 0, deferred = 0;

        // 1. Sintaxis y advertencias de rendimiento, unidad a unidad.
        var valid = new List<(long Id, string Name, string Text)>();
        var sem = new SemaphoreSlim(4);
        var checks = units.Select(async u =>
        {
            await sem.WaitAsync(ct);
            try { return (u, Error: await CheckStrictAsync(u.Text, ct)); }
            finally { sem.Release(); }
        }).ToList();
        foreach (var (u, error) in await Task.WhenAll(checks))
        {
            if (error is null) { valid.Add(u); continue; }
            if (YaraCli.IsEnvironmentError(error))
            {
                // Bloqueado por el antivirus del equipo de laboratorio: no es culpa de la regla, queda pendiente.
                store.UpdateValidation(u.Id, ValidationState.Proposed, 0, 0, "entorno: el archivo temporal fue bloqueado; reintentar");
                deferred++;
                continue;
            }
            store.UpdateValidation(u.Id, ValidationState.Rejected, 0, 0, Core.Validation.Clip("sintaxis/rendimiento: " + error, 1000));
            syntaxRejected++;
        }

        // 2-3. Corpus benigno y de laboratorio en una sola compilación por lote.
        var benignHits = await HitsByUnitAsync(valid, benignFiles, ct);
        var labHits = labFiles.Count == 0 ? new Dictionary<long, int>() : await HitsByUnitAsync(valid, labFiles, ct);
        if (benignHits is null || labHits is null)
        {
            // Sin poder medir falsos positivos no se valida nada: todo queda Proposed.
            log.Warn("Validación YARA: no se pudo compilar el lote para medir falsos positivos; las reglas siguen pendientes");
            return new YaraValidationSummary(units.Count, 0, syntaxRejected, 0, deferred + valid.Count, details);
        }
        foreach (var u in valid)
        {
            var b = benignHits.GetValueOrDefault(u.Id);
            var l = labHits.GetValueOrDefault(u.Id);
            if (b > 0)
            {
                store.UpdateValidation(u.Id, ValidationState.Rejected, b, l, $"{b} coincidencias en el corpus benigno (falso positivo)");
                details.Add($"#{u.Id} {u.Name}: rechazada, {b} FP");
                fpRejected++;
            }
            else
            {
                store.UpdateValidation(u.Id, ValidationState.Validated, 0, l, null);
                validated++;
            }
        }
        log.Info($"Validación YARA: {units.Count} revisadas, {validated} validadas, {syntaxRejected} rechazadas por sintaxis/rendimiento, {fpRejected} por falsos positivos, {deferred} aplazadas");
        return new YaraValidationSummary(units.Count, validated, syntaxRejected, fpRejected, deferred, details);
    }

    private async Task<string?> CheckStrictAsync(string text, CancellationToken ct)
    {
        Directory.CreateDirectory(tempDir);
        var src = Path.Combine(tempDir, $"val-{Guid.NewGuid():N}.yar");
        var outp = src + "c";
        await File.WriteAllTextAsync(src, text, YaraCli.RuleEncoding, ct);
        try
        {
            var r = await ToolLocator.RunAsync(cli.YaracExe, ["--fail-on-warnings", $"v:{src}", outp], TimeSpan.FromSeconds(60), ct);
            return r.ExitCode == 0 ? null : (r.StdErr + r.StdOut).Replace(src, "<rule>").Trim();
        }
        finally
        {
            File.Delete(src);
            File.Delete(outp);
        }
    }

    /// <summary>Compila las unidades en namespaces sin colisión y atribuye cada coincidencia a su unidad.</summary>
    private async Task<Dictionary<long, int>?> HitsByUnitAsync(List<(long Id, string Name, string Text)> units, IReadOnlyList<string> files, CancellationToken ct)
    {
        var hits = new Dictionary<long, int>();
        if (units.Count == 0 || files.Count == 0) return hits;
        var dir = Path.Combine(tempDir, $"val-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var buckets = new List<(HashSet<string> Names, StringBuilder Text, Dictionary<string, long> Owner)>();
            foreach (var u in units)
            {
                var names = YaraEngine.RuleNames(u.Text);
                var b = buckets.FirstOrDefault(x => !names.Any(x.Names.Contains));
                if (b.Names is null) buckets.Add(b = (new HashSet<string>(), new StringBuilder(), new Dictionary<string, long>()));
                foreach (var n in names) { b.Names.Add(n); b.Owner[n] = u.Id; }
                b.Text.Append(u.Text).Append("\n\n");
            }
            var sources = new List<(string, string)>();
            for (var i = 0; i < buckets.Count; i++)
            {
                var f = Path.Combine(dir, $"ns{i}.yar");
                await File.WriteAllTextAsync(f, buckets[i].Text.ToString(), YaraCli.RuleEncoding, ct);
                sources.Add(($"ns{i}", f));
            }
            var compiled = Path.Combine(dir, "all.yarc");
            var err = await cli.CompileAsync(sources, compiled, ct);
            if (err is not null)
            {
                log.Warn("Validación YARA: el lote no compila junto: " + Core.Validation.Clip(err, 300));
                return null;
            }
            foreach (var chunk in files.Chunk(500))
            {
                var (matches, _) = await cli.ScanAsync(compiled, chunk, dir, 4, 30, ct);
                foreach (var m in matches.Values.SelectMany(x => x))
                {
                    var idx = int.Parse(m.Namespace.AsSpan(2));
                    if (buckets[idx].Owner.TryGetValue(m.Rule, out var id)) hits[id] = hits.GetValueOrDefault(id) + 1;
                }
            }
            return hits;
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch (IOException) { }
        }
    }
}
