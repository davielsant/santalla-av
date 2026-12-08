using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using Santalla.Core.Models;
using Santalla.Engine.Hashing;

namespace Santalla.Engine.Heuristics;

/// <summary>
/// Análisis estático de documentos: Office OOXML y OLE (macros VBA y XLM, plantillas remotas, DDE, objetos
/// incrustados, enlaces ms-msdt/mhtml), RTF (objetos OLE, Equation Editor), PDF (JavaScript, acciones automáticas,
/// /Launch, adjuntos, nombres ofuscados; descomprime FlateDecode), accesos directos LNK, OneNote y HTML smuggling.
/// Nunca abre los documentos con su aplicación ni ejecuta macros. Límites: 64 MiB por archivo, 2 000 entradas ZIP,
/// 20 MiB por entrada, 64 MiB descomprimidos en total por PDF.
/// </summary>
public sealed partial class DocumentEngine : PerFileEngine
{
    private const int MaxBytes = 64 * 1024 * 1024;
    private const int MaxZipEntries = 2000;
    private const long MaxEntryBytes = 20L * 1024 * 1024;
    private const long MaxInflatedPerPdf = 64L * 1024 * 1024;

    public override string Name => "Heuristic.Document";
    public override string ContentVersion => "doc-1";

    private sealed record Rule(int Weight, string Description);

    /// <summary>Pesos por indicio (heurística: sumados y limitados por ScoringPolicy.HeuristicCap).</summary>
    private static readonly Dictionary<string, Rule> Rules = new()
    {
        ["doc.macro"] = new(8, "Documento con macros VBA"),
        ["doc.vba_autoexec"] = new(15, "Macro que se ejecuta automáticamente al abrir o cerrar"),
        ["doc.vba_suspicious"] = new(25, "Macro con llamadas típicas de descarga o ejecución (Shell, URLDownloadToFile, WScript…)"),
        ["doc.vba_memory"] = new(35, "Macro que reserva memoria y ejecuta código (VirtualAlloc/CreateThread/RtlMoveMemory)"),
        ["doc.xlm_macro"] = new(25, "Hoja de macros de Excel 4.0 (XLM)"),
        ["doc.remote_template"] = new(35, "Plantilla remota (inyección de plantilla)"),
        ["doc.external_object"] = new(20, "Objeto OLE enlazado a un recurso externo"),
        ["doc.msdt_exploit"] = new(45, "Enlace ms-msdt/mhtml (técnica Follina, CVE-2022-30190)"),
        ["doc.dde"] = new(30, "Campo DDE que ejecuta comandos"),
        ["doc.embedded_object"] = new(8, "Objeto incrustado (OLE/ActiveX/paquete)"),
        ["doc.rtf_object"] = new(10, "RTF con objeto OLE incrustado"),
        ["doc.rtf_autoupdate"] = new(20, "RTF con objeto que se actualiza automáticamente (\\objupdate)"),
        ["doc.rtf_equation"] = new(45, "RTF con objeto Equation Editor (CVE-2017-11882 y similares)"),
        ["doc.pdf_javascript"] = new(15, "PDF con JavaScript"),
        ["doc.pdf_auto_js"] = new(20, "PDF que ejecuta JavaScript al abrirse"),
        ["doc.pdf_launch"] = new(35, "PDF con acción /Launch (ejecuta programas)"),
        ["doc.pdf_embedded_file"] = new(10, "PDF con archivos adjuntos"),
        ["doc.pdf_obfuscated_names"] = new(20, "PDF con nombres ofuscados en hexadecimal (#xx)"),
        ["doc.lnk_lolbin"] = new(25, "Acceso directo que lanza un intérprete del sistema con argumentos largos"),
        ["doc.onenote_embedded"] = new(10, "OneNote con archivos incrustados"),
        ["doc.onenote_script"] = new(35, "OneNote con un script o ejecutable incrustado"),
        ["doc.html_smuggling"] = new(30, "HTML que genera y descarga un archivo desde datos embebidos (HTML smuggling)"),
    };

    private static readonly HashSet<string> OfficeOle = new(StringComparer.OrdinalIgnoreCase) { ".doc", ".dot", ".xls", ".xlt", ".ppt", ".pps", ".pot" };
    private static readonly HashSet<string> Html = new(StringComparer.OrdinalIgnoreCase) { ".html", ".htm", ".svg", ".xhtml", ".shtml" };

    protected override IReadOnlyList<Finding> Analyze(ScanTarget t, CancellationToken ct)
    {
        if (t.Hashes.Size < 8 || t.Hashes.Size > MaxBytes) return [];
        byte[] head = new byte[8];
        using (var fs = FileHasher.OpenShared(t.PhysicalPath)) { if (fs.Read(head) < 8) return []; }
        var findings = new List<Finding>();
        void Hit(string id, string evidence)
        {
            if (findings.Any(f => f.RuleId == id)) return;
            var r = Rules[id];
            findings.Add(new Finding
            {
                Engine = Name, Category = FindingCategory.Heuristic, RuleId = id, Weight = r.Weight, Description = r.Description,
                Evidence = Core.Validation.Clip(evidence, 200), ThreatName = "Heur.Doc." + id[4..],
            });
        }

        var ext = t.Extension;
        try
        {
            Dispatch(t, head, ext, Hit, ct);
        }
        catch (Exception ex) when (ex is RegexMatchTimeoutException or InvalidDataException or ArgumentException)
        {
            findings.Add(Incomplete(Name, "documento: " + ex.Message));
        }
        return findings;
    }

    private static void Dispatch(ScanTarget t, byte[] head, string ext, Action<string, string> Hit, CancellationToken ct)
    {
        if (head[0] == 'P' && head[1] == 'K') AnalyzeOoxml(t.PhysicalPath, Hit, ct);
        else if (head.AsSpan().SequenceEqual(new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }))
        {
            if (OfficeOle.Contains(ext) || ext is "" or ".bin") AnalyzeOle(File.ReadAllBytes(t.PhysicalPath), Hit);
        }
        else if (head[0] == '{' && head[1] == '\\' && head[2] == 'r' && head[3] == 't') AnalyzeRtf(Read(t), Hit);
        else if (head.AsSpan(0, 5).SequenceEqual("%PDF-"u8)) AnalyzePdf(File.ReadAllBytes(t.PhysicalPath), Hit, ct);
        else if (BitConverter.ToUInt32(head, 0) == 0x4C && BitConverter.ToUInt32(head, 4) == 0x00021401) AnalyzeLnk(File.ReadAllBytes(t.PhysicalPath), Hit);
        else if (ext == ".one") AnalyzeOneNote(File.ReadAllBytes(t.PhysicalPath), Hit);
        else if (Html.Contains(ext) && t.Hashes.Size < 16 * 1024 * 1024) AnalyzeHtml(Read(t), Hit);
    }

    private static string Read(ScanTarget t) => Encoding.Latin1.GetString(File.ReadAllBytes(t.PhysicalPath));

    // ---------------------------------------------------------------- Office OOXML

    private static void AnalyzeOoxml(string path, Action<string, string> hit, CancellationToken ct)
    {
        ZipArchive zip;
        try { zip = new ZipArchive(FileHasher.OpenShared(path), ZipArchiveMode.Read); }
        catch (InvalidDataException) { return; }
        using (zip)
        {
            if (zip.GetEntry("[Content_Types].xml") is null) return;
            var count = 0;
            foreach (var e in zip.Entries)
            {
                ct.ThrowIfCancellationRequested();
                if (++count > MaxZipEntries) break;
                var name = e.FullName.Replace('\\', '/');
                var lower = name.ToLowerInvariant();
                if (lower.EndsWith("vbaproject.bin"))
                {
                    hit("doc.macro", name);
                    if (e.Length <= MaxEntryBytes) AnalyzeVba(ReadEntry(e), hit);
                }
                else if (lower.StartsWith("xl/macrosheets/")) hit("doc.xlm_macro", name);
                else if (lower.Contains("/embeddings/") || lower.Contains("/activex/")) hit("doc.embedded_object", name);
                else if (lower.EndsWith(".rels") && e.Length <= MaxEntryBytes)
                {
                    foreach (var (id, evidence) in ClassifyRelationships(Encoding.UTF8.GetString(ReadEntry(e))))
                        hit(id, $"{name}: {evidence}");
                }
                else if ((lower.EndsWith("document.xml") || lower.EndsWith("sharedstrings.xml") || lower.Contains("/worksheets/sheet")) && e.Length <= MaxEntryBytes)
                {
                    var xml = Encoding.UTF8.GetString(ReadEntry(e));
                    if (Dde().Match(xml) is { Success: true } dde) hit("doc.dde", dde.Value);
                }
            }
        }
    }

    /// <summary>Relaciones externas peligrosas de un archivo .rels (público para probarlo sin escribir muestras a disco).</summary>
    public static IEnumerable<(string RuleId, string Target)> ClassifyRelationships(string rels)
    {
        foreach (Match m in ExternalRel().Matches(rels))
        {
            var type = m.Groups["type"].Value;
            var target = m.Groups["target"].Value;
            if (MsdtTarget().IsMatch(target)) yield return ("doc.msdt_exploit", target);
            else if (type.EndsWith("/attachedTemplate", StringComparison.OrdinalIgnoreCase) && Remote().IsMatch(target)) yield return ("doc.remote_template", target);
            else if (type.EndsWith("/oleObject", StringComparison.OrdinalIgnoreCase) && Remote().IsMatch(target)) yield return ("doc.external_object", target);
        }
    }

    private static byte[] ReadEntry(ZipArchiveEntry e)
    {
        using var s = e.Open();
        using var ms = new MemoryStream();
        var buf = new byte[81920];
        int n;
        while ((n = s.Read(buf)) > 0)
        {
            ms.Write(buf, 0, n);
            if (ms.Length > MaxEntryBytes) break; // protección frente a bombas de compresión
        }
        return ms.ToArray();
    }

    // ---------------------------------------------------------------- Office OLE (doc/xls/ppt) y VBA

    private static void AnalyzeOle(byte[] data, Action<string, string> hit)
    {
        var span = data.AsSpan();
        if (span.IndexOf(Encoding.Unicode.GetBytes("_VBA_PROJECT")) >= 0 || span.IndexOf(Encoding.Unicode.GetBytes("VBA")) >= 0 && span.IndexOf("Attribut"u8) >= 0)
        {
            hit("doc.macro", "flujos VBA en el contenedor OLE");
            AnalyzeVba(data, hit);
        }
        if (span.IndexOf(Encoding.Unicode.GetBytes("Ole10Native")) >= 0 || span.IndexOf(Encoding.Unicode.GetBytes("ObjectPool")) >= 0)
            hit("doc.embedded_object", "objeto OLE incrustado");
    }

    /// <summary>Extrae el código VBA (contenedores comprimidos MS-OVBA) y busca indicios.</summary>
    private static void AnalyzeVba(byte[] container, Action<string, string> hit)
    {
        var source = VbaSource(container);
        if (source.Length == 0) return;
        if (AutoExec().Match(source) is { Success: true } auto) hit("doc.vba_autoexec", auto.Value);
        var suspicious = VbaSuspicious().Matches(source).Select(m => m.Value.ToLowerInvariant()).Distinct().ToList();
        if (suspicious.Count >= 2) hit("doc.vba_suspicious", string.Join(", ", suspicious.Take(8)));
        var memory = VbaMemory().Matches(source).Select(m => m.Value.ToLowerInvariant()).Distinct().ToList();
        if (memory.Count >= 2) hit("doc.vba_memory", string.Join(", ", memory));
    }

    /// <summary>
    /// Código fuente VBA: cada módulo es un contenedor comprimido (MS-OVBA 2.4.1) que empieza por 0x01 y cuyo texto
    /// comienza por "Attribute". Se localizan por la secuencia "\0Attribut" que deja el compresor y se descomprimen.
    /// </summary>
    public static string VbaSource(byte[] data)
    {
        var sb = new StringBuilder();
        var marker = "Attribut"u8.ToArray();
        var span = data.AsSpan();
        var pos = 0;
        var modules = 0;
        while (pos < data.Length && modules < 200)
        {
            var i = span[pos..].IndexOf(marker);
            if (i < 0) break;
            var at = pos + i;
            pos = at + marker.Length;
            // Bloque comprimido: 0x01 + cabecera (2 bytes) + byte de indicadores 0x00 + "Attribut".
            // Bloque sin comprimir: 0x01 + cabecera (2 bytes) + "Attribut".
            var start = at >= 4 && data[at - 1] == 0 && data[at - 4] == 0x01 ? at - 4 : at >= 3 && data[at - 3] == 0x01 ? at - 3 : -1;
            if (start < 0) continue;
            var text = Decompress(data, start, 4 * 1024 * 1024);
            if (text is not null) { sb.Append(text).Append('\n'); modules++; }
        }
        return sb.ToString();
    }

    /// <summary>Descompresión MS-OVBA con límite de salida. Null si el contenedor no es válido.</summary>
    public static string? Decompress(byte[] d, int offset, int maxOut)
    {
        if (offset >= d.Length || d[offset] != 0x01) return null;
        var output = new List<byte>(4096);
        var pos = offset + 1;
        while (pos + 2 <= d.Length && output.Count < maxOut)
        {
            var header = BitConverter.ToUInt16(d, pos);
            var chunkSize = (header & 0x0FFF) + 3;
            var compressed = (header & 0x8000) != 0;
            if (((header >> 12) & 0x7) != 0x3) break; // firma del bloque
            var chunkStart = pos + 2;
            var chunkEnd = Math.Min(d.Length, pos + chunkSize);
            var decompressedStart = output.Count;
            pos = chunkStart;
            if (!compressed)
            {
                for (var k = 0; k < 4096 && pos < d.Length; k++) output.Add(d[pos++]);
                continue;
            }
            while (pos < chunkEnd)
            {
                var flags = d[pos++];
                for (var bit = 0; bit < 8 && pos < chunkEnd; bit++)
                {
                    if ((flags & (1 << bit)) == 0) { output.Add(d[pos++]); continue; }
                    if (pos + 2 > chunkEnd) { pos = chunkEnd; break; }
                    var token = BitConverter.ToUInt16(d, pos);
                    pos += 2;
                    var difference = output.Count - decompressedStart;
                    var bitCount = Math.Max(4, (int)Math.Ceiling(Math.Log2(Math.Max(1, difference))));
                    var lengthMask = 0xFFFF >> bitCount;
                    var length = (token & lengthMask) + 3;
                    var copyOffset = (token >> (16 - bitCount)) + 1;
                    var src = output.Count - copyOffset;
                    if (src < decompressedStart) return output.Count > 0 ? Encoding.Latin1.GetString(output.ToArray()) : null;
                    for (var k = 0; k < length; k++) output.Add(output[src + k]);
                }
            }
            pos = chunkEnd;
        }
        return output.Count > 0 ? Encoding.Latin1.GetString(output.ToArray()) : null;
    }

    // ---------------------------------------------------------------- RTF

    private static void AnalyzeRtf(string rtf, Action<string, string> hit)
    {
        if (rtf.Contains("\\objdata", StringComparison.OrdinalIgnoreCase) || rtf.Contains("\\object", StringComparison.OrdinalIgnoreCase))
            hit("doc.rtf_object", "\\object/\\objdata");
        if (rtf.Contains("\\objupdate", StringComparison.OrdinalIgnoreCase)) hit("doc.rtf_autoupdate", "\\objupdate");
        // CLSID del Equation Editor 3.0 en los datos hexadecimales del objeto, o su ProgID.
        var compact = WhitespaceOrBraces().Replace(rtf.Length > 8_000_000 ? rtf[..8_000_000] : rtf, "");
        if (compact.Contains("02ce020000000000c000000000000046", StringComparison.OrdinalIgnoreCase)
            || EquationProgId().IsMatch(rtf) || compact.Contains("4571756174696f6e2e33", StringComparison.OrdinalIgnoreCase))
            hit("doc.rtf_equation", "Equation.3 / CLSID 0002CE02");
    }

    // ---------------------------------------------------------------- PDF

    private static void AnalyzePdf(byte[] data, Action<string, string> hit, CancellationToken ct)
    {
        // Texto plano del PDF + flujos FlateDecode descomprimidos (los objetos pueden ocultarse en ObjStm).
        var parts = new List<string> { Encoding.Latin1.GetString(data) };
        long inflated = 0;
        foreach (Match m in StreamRx().Matches(parts[0]).Take(500))
        {
            ct.ThrowIfCancellationRequested();
            if (!m.Groups["dict"].Value.Contains("FlateDecode", StringComparison.Ordinal)) continue;
            var start = m.Index + m.Length;
            var end = parts[0].IndexOf("endstream", start, StringComparison.Ordinal);
            if (end < 0 || end - start > 16 * 1024 * 1024) continue;
            try
            {
                using var z = new ZLibStream(new MemoryStream(data, start, end - start), CompressionMode.Decompress);
                using var ms = new MemoryStream();
                var buf = new byte[65536];
                int n;
                while ((n = z.Read(buf)) > 0 && inflated < MaxInflatedPerPdf) { ms.Write(buf, 0, n); inflated += n; }
                parts.Add(Encoding.Latin1.GetString(ms.ToArray()));
            }
            catch (InvalidDataException) { }
            if (inflated >= MaxInflatedPerPdf) break;
        }
        var all = string.Join("\n", parts);
        var js = PdfName("JavaScript").IsMatch(all) || PdfName("JS").IsMatch(all);
        if (js) hit("doc.pdf_javascript", "/JavaScript");
        if (js && (PdfName("OpenAction").IsMatch(all) || PdfName("AA").IsMatch(all))) hit("doc.pdf_auto_js", "/OpenAction o /AA con JavaScript");
        if (PdfName("Launch").IsMatch(all)) hit("doc.pdf_launch", "/Launch");
        if (PdfName("EmbeddedFile").IsMatch(all)) hit("doc.pdf_embedded_file", "/EmbeddedFile");
        if (ObfuscatedPdfName().Match(all) is { Success: true } obf) hit("doc.pdf_obfuscated_names", obf.Value);
    }

    /// <summary>Nombre PDF exacto (/JS no debe coincidir con /JSON…).</summary>
    private static Regex PdfName(string name) => new(@"/" + name + @"(?![A-Za-z0-9])", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(500));

    // ---------------------------------------------------------------- LNK, OneNote, HTML

    private static void AnalyzeLnk(byte[] data, Action<string, string> hit)
    {
        var text = Encoding.Unicode.GetString(data) + "\n" + Encoding.Latin1.GetString(data);
        if (LnkLolbin().Match(text) is { Success: true } m)
        {
            var args = LnkArgs().Matches(Encoding.Unicode.GetString(data)).Select(x => x.Value).OrderByDescending(x => x.Length).FirstOrDefault() ?? "";
            if (args.Length >= 120) hit("doc.lnk_lolbin", $"{m.Value} con {args.Length} caracteres de argumentos");
        }
    }

    private static readonly byte[] OneNoteFileData = [0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45, 0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A, 0x9E, 0xAC];

    private static void AnalyzeOneNote(byte[] data, Action<string, string> hit)
    {
        if (data.AsSpan().IndexOf(OneNoteFileData) < 0) return;
        hit("doc.onenote_embedded", "FileDataStoreObject");
        if (DangerousName().Match(Encoding.Unicode.GetString(data)) is { Success: true } m) hit("doc.onenote_script", m.Value);
    }

    private static void AnalyzeHtml(string html, Action<string, string> hit)
    {
        var blob = HtmlBlob().IsMatch(html);
        var save = HtmlSave().IsMatch(html);
        if (blob && save && LongBase64().IsMatch(html)) hit("doc.html_smuggling", "Blob/atob + descarga automática con datos embebidos");
    }

    // ---------------------------------------------------------------- expresiones

    [GeneratedRegex(@"<Relationship\b[^>]*?Type=""(?<type>[^""]+)""[^>]*?Target=""(?<target>[^""]+)""[^>]*?TargetMode=""External""|<Relationship\b[^>]*?Target=""(?<target>[^""]+)""[^>]*?Type=""(?<type>[^""]+)""[^>]*?TargetMode=""External""", RegexOptions.IgnoreCase, 500)]
    private static partial Regex ExternalRel();

    [GeneratedRegex(@"^(?:mhtml:|ms-msdt:|!x-usc:)|ms-msdt:", RegexOptions.IgnoreCase, 500)]
    private static partial Regex MsdtTarget();

    [GeneratedRegex(@"^(?:https?|ftp)://|^\\\\", RegexOptions.IgnoreCase, 500)]
    private static partial Regex Remote();

    [GeneratedRegex(@"\b(?:DDEAUTO|DDE)\b\s+(?:&quot;|"")?\w+", RegexOptions.IgnoreCase, 500)]
    private static partial Regex Dde();

    [GeneratedRegex(@"\b(?:Auto_?Open|AutoExec|AutoClose|Document_Open|Document_Close|DocumentOpen|Workbook_Open|Workbook_Activate|Auto_Close)\b", RegexOptions.IgnoreCase, 500)]
    private static partial Regex AutoExec();

    [GeneratedRegex(@"\b(?:Shell\s*\(|WScript\.Shell|Shell\.Application|URLDownloadToFile|MSXML2\.(?:Server)?XMLHTTP|WinHttp\.WinHttpRequest|ADODB\.Stream|powershell|cmd(?:\.exe)?\s+/c|CallByName|ExecuteExcel4Macro|GetObject\s*\(\s*""winmgmts|Scripting\.FileSystemObject|\.Run\s*\(|SaveToFile|Environ\s*\()", RegexOptions.IgnoreCase, 500)]
    private static partial Regex VbaSuspicious();

    [GeneratedRegex(@"\b(?:VirtualAlloc(?:Ex)?|RtlMoveMemory|CreateThread|WriteProcessMemory|EnumSystemLocalesA|CreateTimerQueueTimer)\b", RegexOptions.IgnoreCase, 500)]
    private static partial Regex VbaMemory();

    [GeneratedRegex(@"[\s{}]+", RegexOptions.None, 2000)]
    private static partial Regex WhitespaceOrBraces();

    [GeneratedRegex(@"\\objclass\s+Equation\.3", RegexOptions.IgnoreCase, 500)]
    private static partial Regex EquationProgId();

    [GeneratedRegex(@"<<(?<dict>(?:(?!>>).){0,2000})>>\s*stream\r?\n", RegexOptions.Singleline, 2000)]
    private static partial Regex StreamRx();

    [GeneratedRegex(@"/(?:J#[46]1vaScript|#4a|JavaScr#69pt|#4c#61unch|O#70enAction|[A-Za-z]*#[0-9a-fA-F]{2}[A-Za-z]*#[0-9a-fA-F]{2})", RegexOptions.None, 500)]
    private static partial Regex ObfuscatedPdfName();

    [GeneratedRegex(@"\b(?:powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|msiexec|conhost)\.exe\b", RegexOptions.IgnoreCase, 500)]
    private static partial Regex LnkLolbin();

    [GeneratedRegex(@"[\x20-\x7E]{60,}", RegexOptions.None, 500)]
    private static partial Regex LnkArgs();

    [GeneratedRegex(@"[\w\-. ]{1,80}\.(?:hta|bat|cmd|vbs|vbe|js|jse|wsf|exe|scr|ps1|lnk|chm|msi)\b", RegexOptions.IgnoreCase, 500)]
    private static partial Regex DangerousName();

    [GeneratedRegex(@"new\s+Blob\s*\(|atob\s*\(|Uint8Array", RegexOptions.IgnoreCase, 500)]
    private static partial Regex HtmlBlob();

    [GeneratedRegex(@"msSaveOrOpenBlob|msSaveBlob|\.download\s*=|createObjectURL[\s\S]{0,400}\.click\s*\(", RegexOptions.IgnoreCase, 500)]
    private static partial Regex HtmlSave();

    [GeneratedRegex(@"[A-Za-z0-9+/]{5000,}={0,2}", RegexOptions.None, 1000)]
    private static partial Regex LongBase64();
}
