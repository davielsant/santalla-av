using System.IO.Compression;
using Santalla.Core.Config;

namespace Santalla.Engine.Archives;

public sealed record ExtractedEntry(string PhysicalPath, string EntryName);

public sealed record ExtractionResult(IReadOnlyList<ExtractedEntry> Entries, IReadOnlyList<string> Problems);

/// <summary>
/// Extrae miembros de ZIP a un directorio temporal privado para analizarlos, con límites contra
/// bombas de descompresión y rutas maliciosas. Nunca se ejecuta nada extraído.
/// </summary>
public static class ArchiveExtractor
{
    public static bool IsZip(string path)
    {
        try
        {
            using var fs = Hashing.FileHasher.OpenShared(path);
            Span<byte> sig = stackalloc byte[4];
            return fs.Read(sig) == 4 && sig[0] == 'P' && sig[1] == 'K' && sig[2] == 3 && sig[3] == 4;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    public static ExtractionResult ExtractZip(string zipPath, string destDir, ScanLimits limits, CancellationToken ct)
    {
        var entries = new List<ExtractedEntry>();
        var problems = new List<string>();
        Directory.CreateDirectory(destDir);
        long total = 0;
        try
        {
            using var fs = Hashing.FileHasher.OpenShared(zipPath);
            using var zip = new ZipArchive(fs, ZipArchiveMode.Read);
            var index = 0;
            foreach (var e in zip.Entries)
            {
                ct.ThrowIfCancellationRequested();
                if (e.FullName.EndsWith('/') || e.Length == 0) continue;
                if (++index > limits.MaxArchiveEntries) { problems.Add($"más de {limits.MaxArchiveEntries} entradas"); break; }
                if (!Core.Validation.IsSafeRelativePath(e.FullName)) problems.Add($"ruta sospechosa en el ZIP: {Core.Validation.Clip(e.FullName, 120)}");
                if (e.Length > limits.MaxArchiveEntryBytes) { problems.Add($"entrada demasiado grande: {e.FullName}"); continue; }
                if (e.CompressedLength > 0 && e.Length / Math.Max(1, e.CompressedLength) > limits.MaxCompressionRatio)
                {
                    problems.Add($"ratio de compresión anómalo (posible bomba ZIP): {e.FullName}");
                    continue;
                }
                total += e.Length;
                if (total > limits.MaxArchiveTotalBytes) { problems.Add("tamaño total descomprimido supera el límite"); break; }

                // Nombre físico aleatorio conservando la extensión (la heurística depende de ella).
                var ext = Path.GetExtension(e.Name);
                if (ext.Length > 10 || ext.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0) ext = "";
                var dest = Path.Combine(destDir, $"{index:D5}{ext}");
                try
                {
                    using var src = e.Open();
                    using var dst = File.Create(dest);
                    CopyLimited(src, dst, limits.MaxArchiveEntryBytes);
                }
                catch (Exception ex) when (ex is InvalidDataException or NotSupportedException)
                {
                    // Entradas cifradas, métodos de compresión no soportados o tamaño falseado.
                    problems.Add($"entrada no extraíble ({ex.Message}): {Core.Validation.Clip(e.FullName, 120)}");
                    File.Delete(dest);
                    continue;
                }
                entries.Add(new ExtractedEntry(dest, e.FullName));
            }
        }
        catch (InvalidDataException ex)
        {
            problems.Add("ZIP dañado o no soportado: " + ex.Message);
        }
        return new ExtractionResult(entries, problems);
    }

    private static void CopyLimited(Stream src, Stream dst, long max)
    {
        var buf = new byte[81920];
        long written = 0;
        int n;
        while ((n = src.Read(buf)) > 0)
        {
            written += n;
            if (written > max) throw new InvalidDataException("la entrada supera el tamaño declarado (bomba ZIP)");
            dst.Write(buf, 0, n);
        }
    }
}
