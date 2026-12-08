using System.Text;
using System.Text.RegularExpressions;
using Santalla.Core.Models;
using Santalla.Data;
using Santalla.Engine.Hashing;

namespace Santalla.Engine.Heuristics;

/// <summary>
/// Heurística de scripts (PowerShell, batch, VBS/JS, HTA, LNK, notas de rescate).
/// Reglas regex cargadas de behavior.db (kind = "script"); se evalúan sobre el texto original y
/// sobre una versión normalizada sin acentos graves ni concatenaciones triviales.
/// </summary>
public sealed class ScriptHeuristicEngine(BehaviorStore store) : PerFileEngine
{
    private const int MaxBytes = 4 * 1024 * 1024;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(500);

    public override string Name => "Heuristic.Script";
    /// <summary>Al calcularse (inicio de cada análisis) fuerza la recarga si las reglas cambiaron.</summary>
    public override string ContentVersion => "script-" + (_expected = store.Fingerprint("script"));

    private List<(BehaviorRule Rule, Regex Regex, HashSet<string> Types)>? _rules;
    private string? _expected;
    private string? _loadedFingerprint;
    private readonly object _gate = new();

    private List<(BehaviorRule Rule, Regex Regex, HashSet<string> Types)> Rules()
    {
        lock (_gate)
        {
            if (_rules is null || _loadedFingerprint != _expected)
            {
                var list = new List<(BehaviorRule, Regex, HashSet<string>)>();
                foreach (var r in store.ActiveRules("script"))
                {
                    try
                    {
                        var rx = new Regex(r.Pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, RegexTimeout);
                        var types = (r.FileTypes ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                            .ToHashSet(StringComparer.OrdinalIgnoreCase);
                        list.Add((r, rx, types));
                    }
                    catch (ArgumentException)
                    {
                        // Una regla con regex inválida se ignora; la validación del IntelManager debería haberla rechazado.
                    }
                }
                _rules = list;
                _loadedFingerprint = _expected;
            }
            return _rules;
        }
    }

    public bool Handles(string extension) => Rules().Any(r => r.Types.Contains(extension));

    protected override IReadOnlyList<Finding> Analyze(ScanTarget t, CancellationToken ct)
    {
        var applicable = Rules().Where(r => r.Types.Contains(t.Extension)).ToList();
        if (applicable.Count == 0 || t.Hashes.Size == 0) return [];

        var text = ReadText(t.PhysicalPath);
        // Original + capas desofuscadas (Base64, códigos de carácter, -f, variables de batch…), sin ejecutar nada.
        var layers = new List<ScriptLayer> { new(text, "original", 0) };
        layers.AddRange(ScriptDeobfuscator.Layers(text));
        var findings = new List<Finding>();
        var hiddenOnly = new List<string>();
        foreach (var (rule, rx, _) in applicable)
        {
            ct.ThrowIfCancellationRequested();
            Match? m = null;
            ScriptLayer? where = null;
            try
            {
                foreach (var layer in layers)
                {
                    var candidate = rx.Match(layer.Text);
                    if (candidate.Success) { m = candidate; where = layer; break; }
                }
            }
            catch (RegexMatchTimeoutException)
            {
                findings.Add(Incomplete(Name, $"regla {rule.Id}: tiempo de evaluación agotado"));
                continue;
            }
            if (m is null || where is null) continue;
            var decoded = where.Depth > 0 && where.Origin != "normalizado";
            if (decoded) hiddenOnly.Add(rule.Id);
            findings.Add(new Finding
            {
                Engine = Name,
                Category = FindingCategory.Heuristic,
                RuleId = rule.Id,
                Weight = rule.Weight,
                Description = rule.Description,
                Evidence = (decoded ? $"[{where.Origin}, capa {where.Depth}] " : "") + Core.Validation.Clip(m.Value.Replace('\n', ' ').Replace('\r', ' '), 160),
                ThreatName = "Heur.Script." + rule.Id,
            });
        }
        // Que una técnica peligrosa solo aparezca tras decodificar es en sí un indicio (ocultación deliberada).
        if (hiddenOnly.Count > 0 && hiddenOnly.Any(id => !id.StartsWith("obf.", StringComparison.Ordinal)))
            findings.Add(new Finding
            {
                Engine = Name,
                Category = FindingCategory.Heuristic,
                RuleId = "obf.hidden_payload",
                Weight = 15,
                Description = "Técnicas peligrosas ocultas mediante codificación",
                Evidence = "solo visibles tras desofuscar: " + string.Join(", ", hiddenOnly),
                ThreatName = "Heur.Script.Obfuscated",
            });
        if (DenseObfuscation(text) is { } dense)
            findings.Add(new Finding
            {
                Engine = Name,
                Category = FindingCategory.Heuristic,
                RuleId = "obf.dense_line",
                Weight = 10,
                Description = "Línea muy larga, sin espacios y de entropía alta (código ofuscado)",
                Evidence = dense,
                ThreatName = "Heur.Script.Obfuscated",
            });
        return findings;
    }

    /// <summary>Línea de más de 1 000 caracteres con muy pocos espacios y entropía alta: típica de cargas ofuscadas.</summary>
    internal static string? DenseObfuscation(string text)
    {
        foreach (var line in text.Split('\n'))
        {
            if (line.Length < 1000) continue;
            var spaces = line.Count(char.IsWhiteSpace);
            if (spaces > line.Length / 50) continue;
            var e = PeFile.Entropy(Encoding.UTF8.GetBytes(line.Length > 65536 ? line[..65536] : line));
            if (e > 5.3) return $"línea de {line.Length} caracteres, entropía {e:F2}";
        }
        return null;
    }

    /// <summary>Lee hasta 4 MiB detectando UTF-16 (BOM o bytes nulos alternos, típico de .lnk y scripts PS).</summary>
    internal static string ReadText(string path)
    {
        using var fs = FileHasher.OpenShared(path);
        var len = (int)Math.Min(fs.Length, MaxBytes);
        var buf = new byte[len];
        fs.ReadExactly(buf);
        if (len >= 2 && buf[0] == 0xFF && buf[1] == 0xFE) return Encoding.Unicode.GetString(buf, 2, len - 2);
        if (len >= 3 && buf[0] == 0xEF && buf[1] == 0xBB && buf[2] == 0xBF) return Encoding.UTF8.GetString(buf, 3, len - 3);

        var zeros = 0;
        for (var i = 1; i < Math.Min(len, 4096); i += 2) if (buf[i] == 0) zeros++;
        var utf8 = Encoding.UTF8.GetString(buf);
        // Binarios con cadenas UTF-16 (p.ej. .lnk): se concatenan ambas vistas.
        return zeros > Math.Min(len, 4096) / 8 ? utf8 + "\n" + Encoding.Unicode.GetString(buf) : utf8;
    }

    /// <summary>Elimina ofuscaciones triviales (ver <see cref="ScriptDeobfuscator.Normalize"/>).</summary>
    public static string Normalize(string s) => ScriptDeobfuscator.Normalize(s);
}
