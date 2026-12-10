using System.Text;
using System.Text.RegularExpressions;

namespace Santalla.Engine.Yara;

public sealed record YaraMatch(string Namespace, string Rule, IReadOnlyDictionary<string, string> Meta);

/// <summary>
/// Envoltorio del binario oficial de YARA (yara64.exe / yarac64.exe, BSD-3).
/// Se ejecuta como proceso separado: un fallo de YARA no compromete al motor.
/// </summary>
public sealed partial class YaraCli
{
    /// <summary>Codificación para escribir reglas: UTF-8 sin BOM.</summary>
    public static readonly Encoding RuleEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    public string YaraExe { get; }
    public string YaracExe { get; }

    public YaraCli(string yaraExe, string yaracExe)
    {
        YaraExe = yaraExe;
        YaracExe = yaracExe;
    }

    public static YaraCli? Locate(string? binDir)
    {
        var yara = ToolLocator.Find(binDir, "yara", "yara64.exe");
        var yarac = ToolLocator.Find(binDir, "yara", "yarac64.exe");
        return yara is null || yarac is null ? null : new YaraCli(yara, yarac);
    }

    public async Task<string> VersionAsync(CancellationToken ct = default) =>
        (await ToolLocator.RunAsync(YaraExe, ["--version"], TimeSpan.FromSeconds(10), ct)).StdOut.Trim();

    /// <summary>Compila archivos (namespace, ruta) a un binario .yarc. Devuelve null si OK o el error.</summary>
    public async Task<string?> CompileAsync(IEnumerable<(string Namespace, string File)> sources, string output, CancellationToken ct = default)
    {
        var args = new List<string> { "-w" };
        args.AddRange(sources.Select(s => $"{s.Namespace}:{s.File}"));
        args.Add(output);
        var r = await ToolLocator.RunAsync(YaracExe, args, TimeSpan.FromMinutes(5), ct);
        return r.ExitCode == 0 && File.Exists(output) ? null : Failure(r);
    }

    public const string NotStarted = "YARA no se pudo ejecutar";

    /// <summary>
    /// Texto del error de una ejecución. Si YARA no escribió nada es que el proceso no llegó a arrancar o se cerró
    /// de forma anómala (p. ej. falta vcruntime140.dll): se indica de forma explícita para no confundirlo con una regla
    /// defectuosa.
    /// </summary>
    public static string Failure(ToolLocator.ProcessResult r)
    {
        var text = (r.StdErr + r.StdOut).Trim();
        if (text.Length > 0) return text;
        if (r.TimedOut) return $"{NotStarted}: tiempo agotado";
        return unchecked((uint)r.ExitCode) == 0xC0000135
            ? $"{NotStarted}: falta una DLL (0xC0000135), p. ej. vcruntime140.dll del runtime de Visual C++"
            : $"{NotStarted} (código 0x{r.ExitCode:X8})";
    }

    /// <summary>
    /// Errores del entorno, no de la regla: "could not open file" al compilar suele indicar que otro antivirus
    /// (p. ej. Defender) bloqueó el archivo temporal con el texto de la regla; o YARA no pudo ejecutarse.
    /// </summary>
    public static bool IsEnvironmentError(string? error) =>
        error is not null && (error.Contains("could not open file", StringComparison.OrdinalIgnoreCase) || error.StartsWith(NotStarted, StringComparison.Ordinal));

    /// <summary>Comprueba que un conjunto compilado (.yarc) carga en esta versión de YARA.</summary>
    public async Task<string?> TestCompiledAsync(string compiled, string tempDir, CancellationToken ct = default)
    {
        if (!File.Exists(compiled)) return "no existe " + compiled;
        Directory.CreateDirectory(tempDir);
        var probe = Path.Combine(tempDir, $"probe-{Guid.NewGuid():N}.bin");
        await File.WriteAllBytesAsync(probe, [0], ct);
        try
        {
            var r = await ToolLocator.RunAsync(YaraExe, ["-C", "-w", compiled, probe], TimeSpan.FromSeconds(60), ct);
            return r.ExitCode == 0 ? null : Failure(r);
        }
        finally
        {
            File.Delete(probe);
        }
    }

    /// <summary>
    /// Compila unidades de texto en un .yarc, repartiéndolas en namespaces sin colisiones de nombre.
    /// Un bloqueo transitorio del archivo fuente (antivirus) se reintenta una vez. Los fuentes se borran al terminar.
    /// </summary>
    public async Task<string?> CompileUnitsAsync(IReadOnlyList<(long Id, string Name, string Text)> units, string workDir, string output, CancellationToken ct)
    {
        for (var attempt = 0; ; attempt++)
        {
            var dir = Path.Combine(workDir, $"src-{Guid.NewGuid():N}");
            Directory.CreateDirectory(dir);
            try
            {
                var sources = await WriteBucketsAsync(units, dir, ct);
                var error = await CompileAsync(sources, output, ct);
                if (error is null || !IsEnvironmentError(error) || attempt >= 1) return error;
            }
            finally
            {
                try { Directory.Delete(dir, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
            await Task.Delay(500, ct);
        }
    }

    /// <summary>Escribe las unidades en ficheros ns{i}.yar sin colisiones de nombres de regla dentro de cada uno.</summary>
    public static async Task<List<(string Namespace, string File)>> WriteBucketsAsync(IReadOnlyList<(long Id, string Name, string Text)> units, string dir, CancellationToken ct)
    {
        var buckets = new List<(HashSet<string> Names, StringBuilder Text)>();
        foreach (var u in units)
        {
            var names = YaraEngine.RuleNames(u.Text);
            var bucket = buckets.FirstOrDefault(b => !names.Any(b.Names.Contains));
            if (bucket.Names is null) buckets.Add(bucket = (new HashSet<string>(StringComparer.Ordinal), new StringBuilder()));
            foreach (var n in names) bucket.Names.Add(n);
            bucket.Text.Append("// unit ").Append(u.Id).Append(' ').Append(u.Name).Append('\n').Append(u.Text).Append("\n\n");
        }
        var sources = new List<(string, string)>();
        for (var i = 0; i < buckets.Count; i++)
        {
            var file = Path.Combine(dir, $"ns{i}.yar");
            await File.WriteAllTextAsync(file, buckets[i].Text.ToString(), RuleEncoding, ct);
            sources.Add(($"ns{i}", file));
        }
        return sources;
    }

    /// <summary>Validación sintáctica de un texto de regla. Devuelve null si compila.</summary>
    public async Task<string?> CheckSyntaxAsync(string ruleText, string tempDir, CancellationToken ct = default)
    {
        Directory.CreateDirectory(tempDir);
        var src = Path.Combine(tempDir, $"chk-{Guid.NewGuid():N}.yar");
        var outp = src + "c";
        // Sin BOM: yarac rechaza el BOM UTF-8 como "non-ascii character".
        await File.WriteAllTextAsync(src, ruleText, RuleEncoding, ct);
        try
        {
            return await CompileAsync([("chk", src)], outp, ct);
        }
        finally
        {
            File.Delete(src);
            File.Delete(outp);
        }
    }

    /// <summary>
    /// Analiza una lista de archivos con reglas compiladas (--scan-list).
    /// Devuelve coincidencias por ruta y errores por ruta.
    /// </summary>
    public async Task<(Dictionary<string, List<YaraMatch>> Matches, string Errors)> ScanAsync(
        string compiledRules, IReadOnlyCollection<string> files, string tempDir, int threads, int timeoutSeconds, CancellationToken ct)
    {
        var matches = new Dictionary<string, List<YaraMatch>>(StringComparer.OrdinalIgnoreCase);
        if (files.Count == 0) return (matches, "");
        Directory.CreateDirectory(tempDir);
        var list = Path.Combine(tempDir, $"scan-{Guid.NewGuid():N}.lst");
        // La compilación Windows de YARA lee --scan-list como UTF-16LE sin BOM (con UTF-8 no abre ningún archivo).
        await File.WriteAllLinesAsync(list, files, new UnicodeEncoding(bigEndian: false, byteOrderMark: false), ct);
        try
        {
            var r = await ToolLocator.RunAsync(YaraExe,
                ["-C", "-w", "-e", "-m", "-p", threads.ToString(), "-a", timeoutSeconds.ToString(), "--scan-list", compiledRules, list],
                TimeSpan.FromSeconds(Math.Max(120, timeoutSeconds * 4 + files.Count)), ct);
            if (r.TimedOut) return (matches, "yara: tiempo de análisis agotado");

            var known = files.OrderByDescending(f => f.Length).ToList();
            foreach (var line in r.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var m = ParseLine(line, known);
                if (m is null) continue;
                if (!matches.TryGetValue(m.Value.Path, out var l)) matches[m.Value.Path] = l = [];
                l.Add(m.Value.Match);
            }
            return (matches, r.StdErr.Trim());
        }
        finally
        {
            File.Delete(list);
        }
    }

    /// <summary>Formato con -e -m: <c>ns:Regla [k="v",k2=3] ruta</c>.</summary>
    internal static (string Path, YaraMatch Match)? ParseLine(string line, IReadOnlyList<string> knownPaths)
    {
        var path = knownPaths.FirstOrDefault(p => line.EndsWith(" " + p, StringComparison.OrdinalIgnoreCase));
        if (path is null) return null;
        var head = line[..^(path.Length + 1)];
        var sp = head.IndexOf(' ');
        var id = sp < 0 ? head : head[..sp];
        var metaText = sp < 0 ? "" : head[(sp + 1)..].Trim();
        var colon = id.IndexOf(':');
        var ns = colon < 0 ? "default" : id[..colon];
        var rule = colon < 0 ? id : id[(colon + 1)..];

        var meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (metaText.StartsWith('[') && metaText.EndsWith(']'))
            foreach (Match mm in MetaRegex().Matches(metaText[1..^1]))
                meta[mm.Groups["k"].Value] = mm.Groups["s"].Success ? Regex.Unescape(mm.Groups["s"].Value) : mm.Groups["v"].Value;
        return (path, new YaraMatch(ns, rule, meta));
    }

    // YARA 4.6 imprime los metadatos enteros como "severity =100" (con espacio antes del '=').
    [GeneratedRegex("""(?<k>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"(?<s>(?:[^"\\]|\\.)*)"|(?<v>[^,\]]*))""")]
    private static partial Regex MetaRegex();
}
