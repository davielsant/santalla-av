using System.Text;
using Santalla.Core.Models;
using Santalla.Data;

namespace Santalla.IntelManager.Pipeline;

public sealed record GeneratedRule(string Name, string Text, IReadOnlyList<string> Strings, int Samples);

/// <summary>
/// Generación asistida de reglas YARA (Fase 3), solo en el laboratorio. A partir de un grupo de muestras de
/// una misma familia extrae cadenas comunes (ASCII y UTF-16) que no aparecen en el corpus benigno y propone
/// una regla. La regla nace en estado Proposed: debe pasar la validación (sintaxis, corpus benigno,
/// laboratorio) y la aprobación humana como cualquier otra; este generador nunca activa nada.
/// </summary>
public static class RuleGenerator
{
    private const int MinLength = 8;
    private const int MaxLength = 64;
    private const int MaxStrings = 12;

    public static GeneratedRule? Propose(string name, IReadOnlyList<string> samples, IReadOnlyList<string> benignFiles, double minShare = 0.75)
    {
        if (samples.Count == 0) return null;
        var perSample = samples.Select(s => Strings(File.ReadAllBytes(s))).ToList();
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var set in perSample)
            foreach (var str in set) counts[str] = counts.GetValueOrDefault(str) + 1;

        var needed = Math.Max(1, (int)Math.Ceiling(samples.Count * minShare));
        var candidates = counts.Where(kv => kv.Value >= needed).Select(kv => kv.Key).ToHashSet(StringComparer.Ordinal);
        if (candidates.Count == 0) return null;

        // Se descartan cadenas presentes en software legítimo (librerías, runtime, compiladores…).
        foreach (var benign in benignFiles)
        {
            if (candidates.Count == 0) break;
            byte[] data;
            try { data = File.ReadAllBytes(benign); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }
            candidates.ExceptWith(Strings(data));
        }
        var chosen = candidates
            .Where(s => s.Distinct().Count() >= 5) // evita rellenos y secuencias repetitivas
            .OrderByDescending(s => s.Length).ThenBy(s => s, StringComparer.Ordinal)
            .Take(MaxStrings).ToList();
        if (chosen.Count == 0) return null;

        var isPe = samples.All(s => { using var f = File.OpenRead(s); return f.ReadByte() == 'M' && f.ReadByte() == 'Z'; });
        var ruleName = "Santalla_Gen_" + new string(name.Where(char.IsLetterOrDigit).ToArray());
        var sb = new StringBuilder();
        sb.Append("rule ").Append(ruleName).Append('\n').Append("{\n    meta:\n");
        sb.Append("        description = \"Regla generada automáticamente a partir de ").Append(samples.Count).Append(" muestras (revisar antes de aprobar)\"\n");
        sb.Append("        author = \"Santalla AV RuleGenerator\"\n");
        sb.Append("        threat_name = \"").Append(new string(name.Where(c => char.IsLetterOrDigit(c) || c == '.').ToArray())).Append("\"\n");
        sb.Append("        severity = 75\n        confidence = \"0.8\"\n    strings:\n");
        for (var i = 0; i < chosen.Count; i++)
            sb.Append("        $s").Append(i).Append(" = ").Append(Escape(chosen[i])).Append(" ascii wide\n");
        var required = Math.Max(1, (int)Math.Ceiling(chosen.Count * 0.6));
        sb.Append("    condition:\n        ").Append(isPe ? "uint16(0) == 0x5A4D and " : "").Append(required).Append(" of them\n}\n");
        return new GeneratedRule(ruleName, sb.ToString(), chosen, samples.Count);
    }

    /// <summary>Cadenas imprimibles ASCII y UTF-16LE de longitud útil.</summary>
    public static HashSet<string> Strings(byte[] data)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        var sb = new StringBuilder();
        void Flush()
        {
            if (sb.Length >= MinLength) set.Add(sb.Length > MaxLength ? sb.ToString(0, MaxLength) : sb.ToString());
            sb.Clear();
        }
        foreach (var b in data)
        {
            if (b is >= 0x20 and < 0x7F) sb.Append((char)b);
            else Flush();
        }
        Flush();
        for (var i = 0; i + 1 < data.Length; i += 2)
        {
            if (data[i] is >= 0x20 and < 0x7F && data[i + 1] == 0) sb.Append((char)data[i]);
            else Flush();
        }
        Flush();
        return set;
    }

    /// <summary>Texto YARA con todos los caracteres escapados: la regla no contiene el literal en claro.</summary>
    public static string Escape(string s) => "\"" + string.Concat(s.Select(c => $"\\x{(int)c:x2}")) + "\"";

    public static long Save(YaraStore store, GeneratedRule rule) =>
        store.Add(new YaraRuleSource(rule.Name, "generated", "Santalla-Proprietary", rule.Text), ValidationState.Proposed).Id;
}
