using Santalla.Core.Models;
using Santalla.Data;

namespace Santalla.Engine.Signatures;

/// <summary>
/// Consulta los conjuntos masivos de hashes (VirusShare y otros) instalados en hashsets/.
/// Cada conjunto es una lista de muestras de malware sin familia: peso alto, confianza 0,9.
/// </summary>
public sealed class HashSetEngine(HashSetRegistry registry) : PerFileEngine
{
    /// <summary>
    /// Tipos en los que una coincidencia en una lista masiva es una señal fuerte. Las listas como VirusShare
    /// incluyen también archivos benignos que acompañaban a muestras (comprobado: 5 .Wdf legítimos de
    /// Windows); en otros tipos la coincidencia solo es informativa.
    /// </summary>
    private static readonly HashSet<string> ExecutableContent = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".sys", ".ocx", ".msi", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js",
        ".jse", ".wsf", ".hta", ".lnk", ".jar", ".sct", ".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm", ".rtf", ".pdf", ".zip", ".rar",
        ".7z", ".iso", ".one", ".chm", ".apk", ".elf",
    };

    public override string Name => "HashSets";
    public override string ContentVersion => string.Join(",", registry.Sets().Select(s => $"{System.IO.Path.GetFileNameWithoutExtension(s.Path)}:{s.Count}"));
    protected override int Parallelism => 4;

    protected override IReadOnlyList<Finding> Analyze(ScanTarget t, CancellationToken ct)
    {
        foreach (var set in registry.Sets())
        {
            var hash = set.HashLength switch
            {
                16 => t.Hashes.Md5,
                20 => t.Hashes.Sha1,
                32 => t.Hashes.Sha256,
                _ => null,
            };
            if (hash is null || !set.Contains(hash)) continue;
            var name = System.IO.Path.GetFileNameWithoutExtension(set.Path);
            var strong = ExecutableContent.Contains(t.Extension) || StartsWithMz(t.PhysicalPath);
            return
            [
                new Finding
                {
                    Engine = Name,
                    Category = FindingCategory.HashSignature,
                    RuleId = $"hashset:{name}",
                    Weight = strong ? 90 : 30,
                    Confidence = 0.9,
                    ThreatName = $"{name}.KnownMalware",
                    Description = $"Hash presente en la lista de malware {name}",
                    Evidence = hash,
                },
            ];
        }
        return [];
    }

    private static bool StartsWithMz(string path)
    {
        using var fs = Hashing.FileHasher.OpenShared(path);
        return fs.ReadByte() == 'M' && fs.ReadByte() == 'Z';
    }
}
