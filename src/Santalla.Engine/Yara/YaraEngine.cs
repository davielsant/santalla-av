using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Santalla.Core.Abstractions;
using Santalla.Core.Config;
using Santalla.Core.Models;
using Santalla.Data;

namespace Santalla.Engine.Yara;

/// <summary>
/// Motor YARA con dos conjuntos:
/// <list type="bullet">
/// <item>Local: reglas con texto en yara.db (propias del producto y, en el Manager, todas) compiladas aquí.</item>
/// <item>Paquete: conjunto precompilado (.yarc) recibido en una actualización firmada. Los clientes no guardan
/// el texto de reglas de terceros, que contiene fragmentos de malware que otros antivirus bloquean.</item>
/// </list>
/// Solo se cargan reglas Approved/Active; Proposed/Validated nunca llegan al motor.
/// </summary>
public sealed partial class YaraEngine : IDetectionEngine
{
    private readonly YaraCli? _cli;
    private readonly YaraStore _store;
    private readonly SantallaPaths _paths;
    private readonly YaraSettings _settings;
    private readonly ISantallaLog _log;
    private readonly SemaphoreSlim _compileLock = new(1, 1);
    private string? _compiledVersion;
    private string? _compiledFile;

    public YaraEngine(YaraCli? cli, YaraStore store, SantallaPaths paths, YaraSettings settings, ISantallaLog log)
    {
        _cli = cli;
        _store = store;
        _paths = paths;
        _settings = settings;
        _log = log;
    }

    public string Name => "YARA";
    public bool IsAvailable => _cli is not null;
    public string ContentVersion => $"{ComputeVersion(ActiveUnits())}+{Path.GetFileNameWithoutExtension(PackageRules) ?? "sin-paquete"}";
    /// <summary>Unidades compiladas localmente.</summary>
    public int LoadedRuleUnits { get; private set; }
    public IReadOnlyList<string> RejectedUnits { get; private set; } = [];

    /// <summary>Conjunto precompilado del paquete instalado, si existe en disco.</summary>
    public string? PackageRules => _store.PackageCompiledRules is { } p && File.Exists(p) ? p : null;

    private IReadOnlyList<(long Id, string Name, string Text)> ActiveUnits() =>
        _store.Texts(ValidationState.Approved, ValidationState.Active);

    private static string ComputeVersion(IReadOnlyList<(long Id, string Name, string Text)> units)
    {
        var sb = new StringBuilder();
        foreach (var u in units) sb.Append(u.Id).Append(':').Append(YaraStore.Sha256Of(u.Text)).Append(';');
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString())))[..16];
    }

    [GeneratedRegex(@"(?m)^\s*(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)")]
    private static partial Regex RuleNameRegex();

    public static IReadOnlyList<string> RuleNames(string text) =>
        RuleNameRegex().Matches(text).Select(m => m.Groups[1].Value).ToList();

    private bool IsCurrent(string version) =>
        version == _compiledVersion && (_compiledFile is null ? LoadedRuleUnits == 0 : File.Exists(_compiledFile));

    /// <summary>Compila el conjunto local si ha cambiado. Devuelve la ruta del .yarc o null si no hay reglas locales.</summary>
    public async Task<string?> EnsureCompiledAsync(CancellationToken ct)
    {
        if (_cli is null) return null;
        if (IsCurrent(ComputeVersion(ActiveUnits()))) return _compiledFile;

        await _compileLock.WaitAsync(ct);
        try
        {
            // Segundo intento solo si el primero excluyó unidades defectuosas.
            for (var attempt = 0; attempt < 2; attempt++)
            {
                var units = ActiveUnits();
                var version = ComputeVersion(units);
                if (IsCurrent(version)) return _compiledFile;
                if (units.Count == 0)
                {
                    (_compiledVersion, _compiledFile, LoadedRuleUnits) = (version, null, 0);
                    return null;
                }

                var output = Path.Combine(_paths.ActiveRules, $"active-{version}.yarc");
                var error = await _cli.CompileUnitsAsync(units, _paths.Temp, output, ct);
                if (error is null)
                {
                    foreach (var old in Directory.EnumerateFiles(_paths.ActiveRules, "active-*.yarc").Where(f => !f.Equals(output, StringComparison.OrdinalIgnoreCase)))
                        try { File.Delete(old); } catch (IOException) { }
                    (_compiledVersion, _compiledFile, LoadedRuleUnits) = (version, output, units.Count);
                    _log.Info($"YARA: {units.Count} unidades locales compiladas (versión {version})");
                    return output;
                }
                if (YaraCli.IsEnvironmentError(error))
                {
                    _log.Error("YARA: otro antivirus bloqueó los fuentes temporales de reglas; se mantiene el conjunto anterior: " + error);
                    return _compiledFile is not null && File.Exists(_compiledFile) ? _compiledFile : null;
                }

                // Una unidad defectuosa no debe dejar sin protección: se comprueba unidad a unidad y se excluye la que falla.
                _log.Warn($"YARA: el conjunto local no compila ({error}); se aíslan las unidades defectuosas");
                var rejected = new List<string>();
                foreach (var u in units)
                {
                    var e = await _cli.CheckSyntaxAsync(u.Text, _paths.Temp, ct);
                    if (e is null || YaraCli.IsEnvironmentError(e)) continue;
                    rejected.Add($"{u.Id}:{u.Name}: {e}");
                    _store.UpdateValidation(u.Id, ValidationState.Rejected, 0, 0, e);
                }
                RejectedUnits = rejected;
                if (rejected.Count == 0)
                {
                    _log.Error("YARA: conflicto entre unidades de reglas; conjunto local sin compilar hasta corregirlo: " + error);
                    break;
                }
            }
            return null;
        }
        finally
        {
            _compileLock.Release();
        }
    }

    /// <summary>Verificación posterior a una actualización: el conjunto local compila y el del paquete carga.</summary>
    public async Task<bool> VerifyAsync(CancellationToken ct)
    {
        if (_cli is null) return true;
        var local = await EnsureCompiledAsync(ct);
        if (local is null && ActiveUnits().Count > 0) return false;
        if (_store.PackageCompiledRules is { } pkg)
        {
            var error = await _cli.TestCompiledAsync(pkg, _paths.Temp, ct);
            if (error is not null)
            {
                _log.Error("YARA: el conjunto compilado del paquete no carga: " + error);
                return false;
            }
        }
        return true;
    }

    public async Task<IReadOnlyDictionary<ScanTarget, IReadOnlyList<Finding>>> AnalyzeAsync(IReadOnlyList<ScanTarget> batch, CancellationToken ct)
    {
        var result = new Dictionary<ScanTarget, IReadOnlyList<Finding>>();
        if (_cli is null || batch.Count == 0) return result;
        var sets = new[] { await EnsureCompiledAsync(ct), PackageRules }.OfType<string>().ToList();
        if (sets.Count == 0) return result;

        var byPath = batch.GroupBy(t => t.PhysicalPath, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);
        var merged = new Dictionary<string, Dictionary<string, Finding>>(StringComparer.OrdinalIgnoreCase);
        foreach (var compiled in sets)
        {
            var (matches, errors) = await _cli.ScanAsync(compiled, byPath.Keys, _paths.Temp, _settings.Threads, _settings.TimeoutSeconds, ct);
            if (!string.IsNullOrWhiteSpace(errors)) _log.Warn("YARA: " + Core.Validation.Clip(errors, 2000));
            foreach (var (path, list) in matches)
            {
                if (!merged.TryGetValue(path, out var byRule)) merged[path] = byRule = [];
                // Una misma regla presente en ambos conjuntos cuenta una sola vez.
                foreach (var f in list.Select(ToFinding)) byRule.TryAdd(f.RuleId, f);
            }
        }
        foreach (var (path, byRule) in merged)
            if (byPath.TryGetValue(path, out var targets))
                foreach (var t in targets) result[t] = byRule.Values.ToList();
        return result;
    }

    private Finding ToFinding(YaraMatch m)
    {
        int weight = 70;
        if (m.Meta.TryGetValue("severity", out var s) && int.TryParse(s, out var sv)) weight = sv;
        else if (m.Meta.TryGetValue("score", out var sc) && int.TryParse(sc, out var scv)) weight = scv;
        double confidence = 0.9;
        if (m.Meta.TryGetValue("confidence", out var c) && double.TryParse(c, System.Globalization.CultureInfo.InvariantCulture, out var cv))
            confidence = Math.Clamp(cv, 0, 1);
        m.Meta.TryGetValue("threat_name", out var threat);
        if (threat is null) m.Meta.TryGetValue("malware_family", out threat);
        m.Meta.TryGetValue("description", out var desc);
        return new Finding
        {
            Engine = Name,
            // Reglas de técnica genérica (meta category = "heuristic"): describen el mismo comportamiento que la heurística
            // y no son una evidencia independiente; se suman al bloque heurístico con su tope.
            Category = m.Meta.TryGetValue("category", out var cat) && cat.Equals("heuristic", StringComparison.OrdinalIgnoreCase)
                ? FindingCategory.Heuristic : FindingCategory.Yara,
            RuleId = $"yara:{m.Rule}",
            Weight = Math.Clamp(weight, 0, 100),
            Confidence = confidence,
            ThreatName = threat ?? m.Rule,
            Description = Core.Validation.Clip(desc, 300),
            Evidence = m.Meta.TryGetValue("author", out var a) ? $"autor: {a}" : null,
        };
    }
}
