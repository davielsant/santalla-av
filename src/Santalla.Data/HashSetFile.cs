using System.Buffers.Binary;
using Microsoft.Win32.SafeHandles;

namespace Santalla.Data;

/// <summary>
/// Conjunto de hashes muy grande (decenas de millones) en un archivo binario ordenado.
/// Formato: "SHSET001" | longitud de hash (int32) | número de entradas (int64) | entradas ordenadas.
/// La consulta es una búsqueda binaria con lecturas puntuales (≈26 lecturas para 67 M de entradas):
/// no se carga en memoria y el sistema operativo cachea las páginas más usadas.
/// </summary>
public sealed class HashSetFile : IDisposable
{
    private static readonly byte[] Magic = "SHSET001"u8.ToArray();
    private const int HeaderSize = 8 + 4 + 8;
    private readonly SafeFileHandle _handle;

    public string Path { get; }
    public int HashLength { get; }
    public long Count { get; }

    private HashSetFile(string path, SafeFileHandle handle, int hashLength, long count)
    {
        Path = path;
        _handle = handle;
        HashLength = hashLength;
        Count = count;
    }

    public static HashSetFile? Open(string path)
    {
        if (!File.Exists(path)) return null;
        var h = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete, FileOptions.RandomAccess);
        Span<byte> header = stackalloc byte[HeaderSize];
        if (RandomAccess.Read(h, header, 0) != HeaderSize || !header[..8].SequenceEqual(Magic))
        {
            h.Dispose();
            throw new InvalidDataException($"{path} no es un conjunto de hashes válido");
        }
        var len = BinaryPrimitives.ReadInt32LittleEndian(header[8..]);
        var count = BinaryPrimitives.ReadInt64LittleEndian(header[12..]);
        if (len is not (16 or 20 or 32) || count < 0 || HeaderSize + count * len != RandomAccess.GetLength(h))
        {
            h.Dispose();
            throw new InvalidDataException($"{path}: cabecera inconsistente");
        }
        return new HashSetFile(path, h, len, count);
    }

    public bool Contains(string hex) => hex.Length == HashLength * 2 && Contains(Convert.FromHexString(hex));

    public bool Contains(ReadOnlySpan<byte> hash)
    {
        if (hash.Length != HashLength) return false;
        Span<byte> probe = stackalloc byte[32];
        probe = probe[..HashLength];
        long lo = 0, hi = Count - 1;
        while (lo <= hi)
        {
            var mid = lo + (hi - lo) / 2;
            RandomAccess.Read(_handle, probe, HeaderSize + mid * HashLength);
            var cmp = probe.SequenceCompareTo(hash);
            if (cmp == 0) return true;
            if (cmp < 0) lo = mid + 1; else hi = mid - 1;
        }
        return false;
    }

    public void Dispose() => _handle.Dispose();

    // ---------------- Construcción incremental (ordenación externa) ----------------

    /// <summary>Lee hashes hexadecimales (uno por línea, ignora comentarios '#') y los guarda ordenados y sin duplicados.</summary>
    public static long WriteSortedChunk(TextReader reader, int hashLength, string chunkPath)
    {
        var list = new List<byte[]>();
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            line = line.Trim();
            if (line.Length != hashLength * 2 || line[0] == '#') continue;
            try { list.Add(Convert.FromHexString(line)); }
            catch (FormatException) { }
        }
        list.Sort((a, b) => a.AsSpan().SequenceCompareTo(b));
        using var fs = new FileStream(chunkPath, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20);
        WriteHeader(fs, hashLength, 0);
        long n = 0;
        byte[]? prev = null;
        foreach (var h in list)
        {
            if (prev is not null && prev.AsSpan().SequenceEqual(h)) continue;
            fs.Write(h);
            prev = h;
            n++;
        }
        WriteHeader(fs, hashLength, n);
        return n;
    }

    /// <summary>Fusiona conjuntos ordenados (k-way merge en streaming, memoria constante) en un nuevo archivo.</summary>
    public static long Merge(IReadOnlyList<string> inputs, int hashLength, string output)
    {
        var readers = inputs.Where(File.Exists).Select(p => new BufferedStream(File.OpenRead(p), 1 << 20)).ToList();
        try
        {
            var queue = new PriorityQueue<int, byte[]>(Comparer<byte[]>.Create((a, b) => a.AsSpan().SequenceCompareTo(b)));
            var current = new byte[readers.Count][];
            for (var i = 0; i < readers.Count; i++)
            {
                SkipHeader(readers[i], hashLength);
                if (ReadNext(readers[i], hashLength) is { } h) { current[i] = h; queue.Enqueue(i, h); }
            }
            var tmp = output + ".tmp";
            long n = 0;
            using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 20))
            {
                WriteHeader(fs, hashLength, 0);
                byte[]? prev = null;
                while (queue.TryDequeue(out var idx, out var h))
                {
                    if (prev is null || !prev.AsSpan().SequenceEqual(h))
                    {
                        fs.Write(h);
                        prev = h;
                        n++;
                    }
                    if (ReadNext(readers[idx], hashLength) is { } next) queue.Enqueue(idx, next);
                }
                WriteHeader(fs, hashLength, n);
            }
            foreach (var r in readers) r.Dispose();
            readers.Clear();
            File.Move(tmp, output, overwrite: true);
            return n;
        }
        finally
        {
            foreach (var r in readers) r.Dispose();
        }
    }

    private static void SkipHeader(Stream s, int hashLength)
    {
        Span<byte> header = stackalloc byte[HeaderSize];
        s.ReadExactly(header);
        if (!header[..8].SequenceEqual(Magic) || BinaryPrimitives.ReadInt32LittleEndian(header[8..]) != hashLength)
            throw new InvalidDataException("fragmento de conjunto de hashes inválido");
    }

    private static byte[]? ReadNext(Stream s, int len)
    {
        var buf = new byte[len];
        var read = s.ReadAtLeast(buf, len, throwOnEndOfStream: false);
        return read == len ? buf : null;
    }

    private static void WriteHeader(FileStream fs, int hashLength, long count)
    {
        var pos = fs.Position;
        fs.Position = 0;
        Span<byte> header = stackalloc byte[HeaderSize];
        Magic.CopyTo(header);
        BinaryPrimitives.WriteInt32LittleEndian(header[8..], hashLength);
        BinaryPrimitives.WriteInt64LittleEndian(header[12..], count);
        fs.Write(header);
        fs.Position = pos == 0 ? HeaderSize : pos;
    }

    public static string Describe(string path)
    {
        using var s = Open(path);
        return s is null ? "(no existe)" : $"{s.Count:N0} hashes de {s.HashLength * 8} bits";
    }
}

/// <summary>Registro de conjuntos de hashes instalados (directorio hashsets/).</summary>
public sealed class HashSetRegistry : IDisposable
{
    private readonly string _dir;
    private readonly Dictionary<string, HashSetFile> _open = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();

    public HashSetRegistry(string dir)
    {
        _dir = dir;
        Directory.CreateDirectory(dir);
    }

    public string Root => _dir;
    public string PathOf(string name) => System.IO.Path.Combine(_dir, name + ".set");

    /// <summary>Conjuntos instalados (nombre, longitud de hash, entradas). Reabre si cambiaron en disco.</summary>
    public IReadOnlyList<HashSetFile> Sets()
    {
        lock (_gate)
        {
            foreach (var f in Directory.EnumerateFiles(_dir, "*.set"))
            {
                var name = System.IO.Path.GetFileNameWithoutExtension(f);
                if (_open.TryGetValue(name, out var existing) && existing.Count == ExpectedCount(f)) continue;
                existing?.Dispose();
                try { if (HashSetFile.Open(f) is { } s) _open[name] = s; }
                catch (Exception ex) when (ex is IOException or InvalidDataException) { _open.Remove(name); }
            }
            return _open.Values.ToList();
        }
    }

    /// <summary>Libera un conjunto para poder reemplazar su archivo.</summary>
    public void Release(string name)
    {
        lock (_gate)
        {
            if (_open.Remove(name, out var s)) s.Dispose();
        }
    }

    private static long ExpectedCount(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        Span<byte> header = stackalloc byte[20];
        return fs.Read(header) == 20 ? BinaryPrimitives.ReadInt64LittleEndian(header[12..]) : -1;
    }

    public long TotalHashes => Sets().Sum(s => s.Count);

    public void Dispose()
    {
        lock (_gate)
        {
            foreach (var s in _open.Values) s.Dispose();
            _open.Clear();
        }
    }
}
