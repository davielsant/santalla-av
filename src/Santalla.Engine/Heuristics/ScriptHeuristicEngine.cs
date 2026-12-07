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
        var normalized = Normalize(text);
        var findings = new List<Finding>();
        foreach (var (rule, rx, _) in applicable)
        {
            Match m;
            try
            {
                m = rx.Match(text);
                if (!m.Success) m = rx.Match(normalized);
            }
            catch (RegexMatchTimeoutException)
            {
                findings.Add(Incomplete(Name, $"regla {rule.Id}: tiempo de evaluación agotado"));
                continue;
            }
            if (!m.Success) continue;
            findings.Add(new Finding
            {
                Engine = Name,
                Category = FindingCategory.Heuristic,
                RuleId = rule.Id,
                Weight = rule.Weight,
                Description = rule.Description,
                Evidence = Core.Validation.Clip(m.Value.Replace('\n', ' ').Replace('\r', ' '), 160),
                ThreatName = "Heur.Script." + rule.Id,
            });
        }
        return findings;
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

    /// <summary>Elimina ofuscaciones triviales: acentos graves de PowerShell, '+' entre literales, ^ de cmd.</summary>
    internal static string Normalize(string s) =>
        s.Replace("`", "").Replace("^", "")
         .Replace("'+'", "").Replace("\"+\"", "").Replace("' + '", "").Replace("\" + \"", "");
}
