using System.Text;
using System.Text.RegularExpressions;

namespace Santalla.Engine.Heuristics;

/// <summary>Una capa de texto obtenida al desofuscar un script (para aplicar las reglas también sobre ella).</summary>
public sealed record ScriptLayer(string Text, string Origin, int Depth);

/// <summary>
/// Desofuscación estática de scripts, sin ejecutar nada: decodifica Base64 (-EncodedCommand, FromBase64String,
/// b64decode), secuencias de caracteres ([char]72, Chr(72), String.fromCharCode), el operador de formato -f de
/// PowerShell, variables de batch y concatenaciones triviales. Con límites de profundidad, tamaño y tiempo.
/// </summary>
public static partial class ScriptDeobfuscator
{
    public const int MaxDepth = 3;
    public const int MaxLayerChars = 2 * 1024 * 1024;
    public const int MaxLayers = 32;
    private static readonly TimeSpan Timeout = TimeSpan.FromMilliseconds(400);

    /// <summary>Capas derivadas del texto original (sin incluirlo). Nunca lanza por regex lentas: corta la capa.</summary>
    public static IReadOnlyList<ScriptLayer> Layers(string original)
    {
        var result = new List<ScriptLayer>();
        var seen = new HashSet<int> { original.GetHashCode() };
        var queue = new Queue<ScriptLayer>();
        queue.Enqueue(new ScriptLayer(original, "original", 0));
        while (queue.Count > 0 && result.Count < MaxLayers)
        {
            var layer = queue.Dequeue();
            foreach (var (text, origin) in Derive(layer.Text))
            {
                if (text.Length < 8 || result.Count >= MaxLayers) continue;
                var clipped = text.Length > MaxLayerChars ? text[..MaxLayerChars] : text;
                if (!seen.Add(clipped.GetHashCode())) continue;
                var next = new ScriptLayer(clipped, origin, layer.Depth + 1);
                result.Add(next);
                if (next.Depth < MaxDepth) queue.Enqueue(next);
            }
        }
        return result;
    }

    private static IEnumerable<(string Text, string Origin)> Derive(string s)
    {
        var normalized = Normalize(s);
        if (normalized != s) yield return (normalized, "normalizado");

        foreach (var payload in Safe(() => EncodedCommand().Matches(normalized).Select(m => m.Groups[1].Value).ToList()))
            if (DecodeBase64(payload, preferUtf16: true) is { } t) yield return (t, "-EncodedCommand");
        foreach (var payload in Safe(() => Base64Literal().Matches(normalized).Select(m => m.Groups[1].Value).ToList()))
            if (DecodeBase64(payload, preferUtf16: false) is { } t) yield return (t, "Base64");

        if (CharCodes(normalized) is { } chars) yield return (chars, "códigos de carácter");
        if (FormatOperator(normalized) is { } fmt) yield return (fmt, "operador -f");
        if (BatchVariables(normalized) is { } bat) yield return (bat, "variables de batch");
        if (Reverse(normalized) is { } rev) yield return (rev, "texto invertido");
    }

    /// <summary>Elimina ofuscaciones triviales: acentos graves de PowerShell, ^ de cmd y concatenación de literales.</summary>
    public static string Normalize(string s)
    {
        var r = s.Replace("`", "").Replace("^", "");
        r = Safe(() => Concat().Replace(r, ""), r);
        return r;
    }

    private static string? DecodeBase64(string b64, bool preferUtf16)
    {
        if (b64.Length < 16 || b64.Length > 4 * MaxLayerChars) return null;
        byte[] bytes;
        try { bytes = Convert.FromBase64String(b64.PadRight(b64.Length + (4 - b64.Length % 4) % 4, '=')); }
        catch (FormatException) { return null; }
        // UTF-16LE (PowerShell) si hay muchos ceros alternos; si no, UTF-8/Latin-1.
        var zeros = 0;
        for (var i = 1; i < Math.Min(bytes.Length, 512); i += 2) if (bytes[i] == 0) zeros++;
        var utf16 = preferUtf16 || zeros > Math.Min(bytes.Length, 512) / 4;
        var text = utf16 ? Encoding.Unicode.GetString(bytes) : Encoding.UTF8.GetString(bytes);
        // Solo interesa si el resultado es texto (no binario comprimido o cifrado).
        var printable = text.Count(c => c is '\r' or '\n' or '\t' || (c >= ' ' && c != '�'));
        return printable >= text.Length * 0.85 ? text : null;
    }

    private static string? CharCodes(string s)
    {
        var sb = new StringBuilder();
        foreach (Match m in Safe(() => CharSequence().Matches(s).ToList(), []))
        {
            var codes = Safe(() => Number().Matches(m.Value).Select(n => n.Value).ToList(), []);
            if (codes.Count < 6) continue;
            foreach (var c in codes)
            {
                var v = c.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? Convert.ToInt32(c, 16) : int.Parse(c);
                if (v is > 0 and < 0x10000) sb.Append((char)v);
            }
            sb.Append('\n');
        }
        // Códigos guardados en un array y convertidos en un bucle: var c=[73,69,88,…]; … String.fromCharCode(c[i]).
        // Solo si el script convierte números en caracteres y todos los valores son ASCII imprimible (no tablas de datos).
        if (Safe(() => DynamicCharConversion().IsMatch(s)))
        {
            foreach (Match m in Safe(() => NumericList().Matches(s).ToList(), []))
            {
                var values = m.Groups[1].Value.Split(',').Select(v => int.Parse(v.Trim())).ToList();
                if (!values.All(v => v is 9 or 10 or 13 or (>= 32 and <= 126))) continue;
                foreach (var v in values) sb.Append((char)v);
                sb.Append('\n');
            }
        }
        return sb.Length > 8 ? sb.ToString() : null;
    }

    /// <summary>PowerShell: "{2}{0}{1}" -f 'b','c','a'  →  abc.</summary>
    private static string? FormatOperator(string s)
    {
        var sb = new StringBuilder();
        foreach (Match m in Safe(() => FormatExpr().Matches(s).ToList(), []))
        {
            var args = Safe(() => QuotedArg().Matches(m.Groups[2].Value).Select(a => a.Groups[1].Success ? a.Groups[1].Value : a.Groups[2].Value).ToList(), []);
            try
            {
                sb.Append(Regex.Replace(m.Groups[1].Value, @"\{(\d+)\}", x =>
                {
                    var i = int.Parse(x.Groups[1].Value);
                    return i < args.Count ? args[i] : x.Value;
                }, RegexOptions.None, Timeout)).Append('\n');
            }
            catch (RegexMatchTimeoutException) { }
        }
        return sb.Length > 8 ? sb.ToString() : null;
    }

    /// <summary>Batch: set "a=pow" / set a=pow seguido de %a%%b% → sustituye las variables definidas en el propio script.</summary>
    private static string? BatchVariables(string s)
    {
        var vars = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match m in Safe(() => BatchSet().Matches(s).ToList(), []))
            vars[m.Groups[1].Value] = m.Groups[2].Value;
        if (vars.Count < 2) return null;
        try
        {
            var replaced = Regex.Replace(s, @"%([A-Za-z0-9_#$]+)%", m => vars.TryGetValue(m.Groups[1].Value, out var v) ? v : m.Value, RegexOptions.None, Timeout);
            return replaced != s ? replaced : null;
        }
        catch (RegexMatchTimeoutException) { return null; }
    }

    /// <summary>Cadenas invertidas: 'llehsrewop'[-1..-100] -join '' o StrReverse("...").</summary>
    private static string? Reverse(string s)
    {
        var parts = Safe(() => Reversed().Matches(s).Select(m => new string((m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value).Reverse().ToArray())).ToList(), []);
        return parts.Count > 0 ? string.Join("\n", parts) : null;
    }

    private static T Safe<T>(Func<T> f, T fallback = default!)
    {
        try { return f(); }
        catch (RegexMatchTimeoutException) { return fallback; }
    }

    [GeneratedRegex(@"(?:^|[\s'""])[-/](?:e|ec|en|enc|enco|encod|encode|encodedcommand)\s+([A-Za-z0-9+/=]{20,})", RegexOptions.IgnoreCase, 400)]
    private static partial Regex EncodedCommand();

    [GeneratedRegex(@"(?:frombase64string|b64decode|atob|base64_decode|decodebase64)\s*\(\s*(?:b?['""])([A-Za-z0-9+/=\s]{16,})['""]", RegexOptions.IgnoreCase, 400)]
    private static partial Regex Base64Literal();

    [GeneratedRegex(@"(?:(?:\[char\]\s*(?:0x)?[0-9a-f]+\s*[+,]?\s*){6,}|\[char\[\]\]\s*\(\s*(?:(?:0x)?[0-9a-f]+\s*,\s*){5,}(?:0x)?[0-9a-f]+\s*\)|(?:chrw?\s*\(\s*\d+\s*\)\s*&?\s*){6,}|fromcharcode\s*\(\s*(?:\d+\s*,\s*){5,}\d+\s*\))", RegexOptions.IgnoreCase, 400)]
    private static partial Regex CharSequence();

    [GeneratedRegex(@"0x[0-9a-f]+|\d+", RegexOptions.IgnoreCase, 400)]
    private static partial Regex Number();

    [GeneratedRegex(@"fromcharcode|\bchrw?\s*\(|\[char\]", RegexOptions.IgnoreCase, 400)]
    private static partial Regex DynamicCharConversion();

    [GeneratedRegex(@"[\[\(]\s*((?:\d{1,3}\s*,\s*){11,}\d{1,3})\s*[\]\)]", RegexOptions.None, 400)]
    private static partial Regex NumericList();

    [GeneratedRegex(@"['""]\s*\+\s*['""]|['""]\s*&\s*['""]", RegexOptions.None, 400)]
    private static partial Regex Concat();

    [GeneratedRegex(@"[""']((?:\{\d+\}){2,}[^""']*)[""']\s*-f\s*((?:['""][^'""]*['""]\s*,?\s*){2,})", RegexOptions.IgnoreCase, 400)]
    private static partial Regex FormatExpr();

    [GeneratedRegex(@"'([^']*)'|""([^""]*)""", RegexOptions.None, 400)]
    private static partial Regex QuotedArg();

    [GeneratedRegex(@"(?im)^\s*set\s+""?([A-Za-z0-9_#$]+)=([^""\r\n]*)""?\s*$", RegexOptions.None, 400)]
    private static partial Regex BatchSet();

    [GeneratedRegex(@"(?:strreverse\s*\(\s*[""']([^""']{6,})[""']|['""]([^'""]{6,})['""]\s*\[\s*-1\s*\.\.)", RegexOptions.IgnoreCase, 400)]
    private static partial Regex Reversed();
}
