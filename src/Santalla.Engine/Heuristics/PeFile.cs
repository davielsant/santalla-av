using System.Buffers.Binary;
using System.Text;

namespace Santalla.Engine.Heuristics;

public sealed record PeSection(string Name, uint VirtualAddress, uint VirtualSize, uint RawOffset, uint RawSize, uint Characteristics, double Entropy)
{
    public bool IsExecutable => (Characteristics & 0x20000000) != 0;
    public bool IsWritable => (Characteristics & 0x80000000) != 0;
}

/// <summary>
/// Analizador PE mínimo y defensivo (solo lectura, límites estrictos). No ejecuta ni carga el binario.
/// </summary>
public sealed class PeFile
{
    public bool Is64 { get; private set; }
    public ushort Machine { get; private set; }
    public uint TimeDateStamp { get; private set; }
    public ushort Characteristics { get; private set; }
    public uint EntryPointRva { get; private set; }
    public uint SizeOfImage { get; private set; }
    public ushort Subsystem { get; private set; }
    public IReadOnlyList<PeSection> Sections { get; private set; } = [];
    public IReadOnlyList<string> ImportedDlls { get; private set; } = [];
    public IReadOnlyList<string> ImportedFunctions { get; private set; } = [];
    public bool HasSecurityDirectory { get; private set; }
    public bool HasClrHeader { get; private set; }
    public long OverlaySize { get; private set; }
    public double OverlayEntropy { get; private set; }
    public bool IsDll => (Characteristics & 0x2000) != 0;
    public List<string> Anomalies { get; } = [];

    private const int MaxSections = 96;
    private const int MaxImports = 4096;

    public static bool LooksLikePe(ReadOnlySpan<byte> head) =>
        head.Length >= 64 && head[0] == (byte)'M' && head[1] == (byte)'Z';

    /// <summary>Devuelve null si no es un PE válido.</summary>
    public static PeFile? TryParse(byte[] data)
    {
        try
        {
            var pe = new PeFile();
            return pe.Parse(data) ? pe : null;
        }
        catch (Exception ex) when (ex is ArgumentOutOfRangeException or IndexOutOfRangeException or OverflowException)
        {
            return null;
        }
    }

    private bool Parse(byte[] d)
    {
        if (!LooksLikePe(d)) return false;
        var lfanew = BinaryPrimitives.ReadInt32LittleEndian(d.AsSpan(0x3C));
        if (lfanew <= 0 || lfanew > d.Length - 24 || lfanew > 0x10000_000) return false;
        if (d[lfanew] != 'P' || d[lfanew + 1] != 'E' || d[lfanew + 2] != 0 || d[lfanew + 3] != 0) return false;

        var coff = lfanew + 4;
        Machine = U16(d, coff);
        var nSections = U16(d, coff + 2);
        TimeDateStamp = U32(d, coff + 4);
        var optSize = U16(d, coff + 16);
        Characteristics = U16(d, coff + 18);
        var opt = coff + 20;
        var magic = U16(d, opt);
        if (magic != 0x10B && magic != 0x20B) { Anomalies.Add("Optional header con magic inválido"); return false; }
        Is64 = magic == 0x20B;
        EntryPointRva = U32(d, opt + 16);
        SizeOfImage = U32(d, opt + 56);
        Subsystem = U16(d, opt + 68);
        var numDirs = U32(d, opt + (Is64 ? 108 : 92));
        var dirBase = opt + (Is64 ? 112 : 96);

        if (nSections == 0 || nSections > MaxSections) Anomalies.Add($"Número de secciones anómalo ({nSections})");
        var secTable = opt + optSize;
        var sections = new List<PeSection>();
        long maxRawEnd = 0;
        for (var i = 0; i < Math.Min((int)nSections, MaxSections); i++)
        {
            var s = secTable + i * 40;
            if (s + 40 > d.Length) { Anomalies.Add("Tabla de secciones truncada"); break; }
            var name = Encoding.ASCII.GetString(d, s, 8).TrimEnd('\0');
            var vsize = U32(d, s + 8);
            var va = U32(d, s + 12);
            var rawSize = U32(d, s + 16);
            var rawPtr = U32(d, s + 20);
            var ch = U32(d, s + 36);
            double entropy = 0;
            if (rawSize > 0 && rawPtr < d.Length)
            {
                var len = (int)Math.Min(rawSize, (uint)(d.Length - rawPtr));
                entropy = Entropy(d.AsSpan((int)rawPtr, len));
                maxRawEnd = Math.Max(maxRawEnd, (long)rawPtr + rawSize);
            }
            sections.Add(new PeSection(name, va, vsize, rawPtr, rawSize, ch, entropy));
        }
        Sections = sections;

        if (maxRawEnd > 0 && maxRawEnd < d.Length)
        {
            OverlaySize = d.Length - maxRawEnd;
            OverlayEntropy = Entropy(d.AsSpan((int)maxRawEnd, (int)Math.Min(OverlaySize, 4 * 1024 * 1024)));
        }

        if (numDirs > 4 && dirBase + 5 * 8 <= d.Length)
            HasSecurityDirectory = U32(d, dirBase + 4 * 8) != 0 && U32(d, dirBase + 4 * 8 + 4) != 0;
        if (numDirs > 14 && dirBase + 15 * 8 <= d.Length)
            HasClrHeader = U32(d, dirBase + 14 * 8) != 0;
        if (numDirs > 1 && dirBase + 2 * 8 <= d.Length)
            ParseImports(d, U32(d, dirBase + 8));
        return true;
    }

    private void ParseImports(byte[] d, uint importRva)
    {
        if (importRva == 0) return;
        var dlls = new List<string>();
        var funcs = new List<string>();
        var off = RvaToOffset(importRva);
        for (var i = 0; off >= 0 && i < 512; i++, off += 20)
        {
            if (off + 20 > d.Length) break;
            var origThunk = U32(d, off);
            var nameRva = U32(d, off + 12);
            var firstThunk = U32(d, off + 16);
            if (nameRva == 0 && firstThunk == 0) break;
            var dll = ReadAscii(d, RvaToOffset(nameRva), 256);
            if (dll is null) break;
            dlls.Add(dll.ToLowerInvariant());

            var thunkOff = RvaToOffset(origThunk != 0 ? origThunk : firstThunk);
            var step = Is64 ? 8 : 4;
            for (var j = 0; thunkOff >= 0 && j < 2048 && funcs.Count < MaxImports; j++, thunkOff += step)
            {
                if (thunkOff + step > d.Length) break;
                ulong thunk = Is64 ? BinaryPrimitives.ReadUInt64LittleEndian(d.AsSpan(thunkOff)) : U32(d, thunkOff);
                if (thunk == 0) break;
                var byOrdinal = Is64 ? (thunk & 0x8000000000000000UL) != 0 : (thunk & 0x80000000UL) != 0;
                if (byOrdinal) continue;
                var fn = ReadAscii(d, RvaToOffset((uint)(thunk & 0x7FFFFFFF)) + 2, 256);
                if (fn is not null) funcs.Add(fn);
            }
        }
        ImportedDlls = dlls;
        ImportedFunctions = funcs;
    }

    public int RvaToOffset(uint rva)
    {
        foreach (var s in Sections)
        {
            var size = Math.Max(s.VirtualSize, s.RawSize);
            if (rva >= s.VirtualAddress && rva < s.VirtualAddress + size)
            {
                var off = (long)rva - s.VirtualAddress + s.RawOffset;
                return off is >= 0 and < int.MaxValue ? (int)off : -1;
            }
        }
        return -1;
    }

    public PeSection? SectionOfRva(uint rva) =>
        Sections.FirstOrDefault(s => rva >= s.VirtualAddress && rva < s.VirtualAddress + Math.Max(s.VirtualSize, s.RawSize));

    private static string? ReadAscii(byte[] d, int off, int max)
    {
        if (off < 0 || off >= d.Length) return null;
        var end = off;
        while (end < d.Length && end - off < max && d[end] != 0) end++;
        if (end == off) return null;
        for (var i = off; i < end; i++) if (d[i] < 0x20 || d[i] > 0x7E) return null;
        return Encoding.ASCII.GetString(d, off, end - off);
    }

    public static double Entropy(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0) return 0;
        Span<int> counts = stackalloc int[256];
        foreach (var b in data) counts[b]++;
        double e = 0, len = data.Length;
        foreach (var c in counts)
        {
            if (c == 0) continue;
            var p = c / len;
            e -= p * Math.Log2(p);
        }
        return e;
    }

    private static ushort U16(byte[] d, int o) => BinaryPrimitives.ReadUInt16LittleEndian(d.AsSpan(o, 2));
    private static uint U32(byte[] d, int o) => BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(o, 4));
}
