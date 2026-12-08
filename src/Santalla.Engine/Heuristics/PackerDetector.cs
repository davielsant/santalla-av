using System.Text;

namespace Santalla.Engine.Heuristics;

public enum PackerKind
{
    /// <summary>Compresor de ejecutables (UPX, MPRESS…): habitual también en software legítimo.</summary>
    Packer,
    /// <summary>Protector/ofuscador comercial (Themida, VMProtect, ConfuserEx…): dificulta el análisis.</summary>
    Protector,
    /// <summary>Instalador o autoextraíble (NSIS, Inno Setup, WiX, 7z/RAR SFX): datos comprimidos legítimos.</summary>
    Installer,
    /// <summary>Empaquetador de intérprete (PyInstaller, AutoIt): el código real va en un recurso o overlay.</summary>
    Bundler,
}

public sealed record PackerMatch(string Name, PackerKind Kind, string Evidence);

/// <summary>
/// Identificación estática de empaquetadores, protectores e instaladores por nombres de sección y marcadores en
/// cabeceras/overlay. No desempaqueta ni ejecuta nada. Empaquetado no implica malicioso: solo aporta contexto.
/// </summary>
public static class PackerDetector
{
    private static readonly (string Prefix, string Name, PackerKind Kind)[] SectionNames =
    [
        ("UPX0", "UPX", PackerKind.Packer), ("UPX1", "UPX", PackerKind.Packer), ("UPX2", "UPX", PackerKind.Packer),
        (".MPRESS1", "MPRESS", PackerKind.Packer), (".MPRESS2", "MPRESS", PackerKind.Packer), ("MPRESS1", "MPRESS", PackerKind.Packer),
        (".aspack", "ASPack", PackerKind.Packer), (".adata", "ASPack", PackerKind.Packer),
        ("PEC2", "PECompact", PackerKind.Packer), ("pec1", "PECompact", PackerKind.Packer), ("PECompact", "PECompact", PackerKind.Packer),
        (".petite", "Petite", PackerKind.Packer), (".nsp0", "NsPack", PackerKind.Packer), (".nsp1", "NsPack", PackerKind.Packer),
        ("MEW", "MEW", PackerKind.Packer), (".kkrunchy", "kkrunchy", PackerKind.Packer), (".packed", "Packed", PackerKind.Packer),
        (".themida", "Themida", PackerKind.Protector), (".winlice", "WinLicense", PackerKind.Protector),
        (".vmp0", "VMProtect", PackerKind.Protector), (".vmp1", "VMProtect", PackerKind.Protector), (".vmp2", "VMProtect", PackerKind.Protector),
        (".enigma1", "Enigma", PackerKind.Protector), (".enigma2", "Enigma", PackerKind.Protector), (".MaskPE", "MaskPE", PackerKind.Protector),
        (".obsidium", "Obsidium", PackerKind.Protector), (".wixburn", "WiX Burn", PackerKind.Installer),
    ];

    private static readonly (byte[] Marker, string Name, PackerKind Kind, Scope Where)[] Markers =
    [
        (Ascii("UPX!"), "UPX", PackerKind.Packer, Scope.Head),
        (Ascii("FSG!"), "FSG", PackerKind.Packer, Scope.Head),
        (Ascii("PECompact2"), "PECompact", PackerKind.Packer, Scope.Head),
        (Ascii("ConfusedByAttribute"), "ConfuserEx", PackerKind.Protector, Scope.Any),
        (Ascii("Nullsoft Install System"), "NSIS", PackerKind.Installer, Scope.Any),
        (Ascii("NullsoftInst"), "NSIS", PackerKind.Installer, Scope.Overlay),
        (Ascii("Inno Setup Setup Data"), "Inno Setup", PackerKind.Installer, Scope.Any),
        (Ascii("InnoSetupLdrWindow"), "Inno Setup", PackerKind.Installer, Scope.Any),
        (Ascii("InstallShield"), "InstallShield", PackerKind.Installer, Scope.Any),
        ([0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C], "7-Zip SFX", PackerKind.Installer, Scope.Overlay),
        (Ascii("Rar!\u001A\u0007"), "WinRAR SFX", PackerKind.Installer, Scope.Overlay),
        ([0x4D, 0x45, 0x49, 0x0C, 0x0B, 0x0A, 0x0B, 0x0E], "PyInstaller", PackerKind.Bundler, Scope.Any),
        (Ascii("AU3!EA06"), "AutoIt", PackerKind.Bundler, Scope.Any),
    ];

    private enum Scope { Any, Overlay, Head }

    private static byte[] Ascii(string s) => Encoding.Latin1.GetBytes(s);

    public static IReadOnlyList<PackerMatch> Detect(PeFile pe, byte[] data)
    {
        var found = new List<PackerMatch>();
        foreach (var s in pe.Sections)
            foreach (var (prefix, name, kind) in SectionNames)
                if (s.Name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && found.All(f => f.Name != name))
                    found.Add(new PackerMatch(name, kind, $"sección {PeFile.Printable(s.Name)}"));

        // Marcadores de compresores solo en las cabeceras (primer 4 KiB): la misma cadena puede aparecer en cualquier
        // programa que los mencione (incluido un antivirus). Instaladores: overlay o archivo completo (hasta 32 MiB).
        var all = data.AsSpan(0, Math.Min(data.Length, 32 * 1024 * 1024));
        var head = data.AsSpan(0, Math.Min(data.Length, 4096));
        var overlay = pe.OverlaySize > 0 ? data.AsSpan((int)pe.OverlayOffset, (int)Math.Min(pe.OverlaySize, 8 * 1024 * 1024)) : default;
        foreach (var (marker, name, kind, scope) in Markers)
        {
            if (found.Any(f => f.Name == name)) continue;
            var where = scope switch { Scope.Head => head, Scope.Overlay => overlay, _ => all };
            if (!where.IsEmpty && where.IndexOf(marker) >= 0)
                found.Add(new PackerMatch(name, kind, scope switch { Scope.Head => "marcador en cabecera", Scope.Overlay => "marcador en overlay", _ => "marcador en el archivo" }));
        }

        // Protectores sin nombre: varias secciones con nombre vacío/no imprimible y entropía alta (Themida/VMProtect renombrados).
        var odd = pe.Sections.Count(s => (string.IsNullOrWhiteSpace(s.Name) || s.Name.Any(c => c < ' ' || c > '~')) && s.Entropy > 7.0 && s.RawSize > 4096);
        if (odd >= 2 && found.All(f => f.Kind != PackerKind.Protector))
            found.Add(new PackerMatch("Protector desconocido", PackerKind.Protector, $"{odd} secciones sin nombre con entropía alta"));
        return found;
    }
}
