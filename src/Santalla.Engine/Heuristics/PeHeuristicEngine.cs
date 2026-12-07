using System.Text.RegularExpressions;
using Santalla.Core.Models;
using Santalla.Data;
using Santalla.Engine.Hashing;

namespace Santalla.Engine.Heuristics;

/// <summary>Análisis estático de estructura PE. Los pesos se leen de behavior.db (kind = "pe").</summary>
public sealed partial class PeHeuristicEngine(BehaviorStore store) : PerFileEngine
{
    private const int MaxBytes = 64 * 1024 * 1024;

    private static readonly string[] PackerSections =
    [
        "UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".nsp0", ".nsp1", ".petite", "MPRESS1", "MPRESS2",
        ".themida", ".winlice", ".vmp0", ".vmp1", ".enigma1", ".enigma2", "PEC2", "PECompact", ".packed", ".MaskPE", "FSG!",
    ];

    private static readonly string[] ExecutableExtensions = [".exe", ".scr", ".com", ".pif", ".cpl", ".dll", ".sys", ".ocx"];

    public override string Name => "Heuristic.PE";
    /// <summary>Al calcularse (inicio de cada análisis) fuerza la recarga si las reglas cambiaron.</summary>
    public override string ContentVersion => "pe-" + (_expected = store.Fingerprint("pe"));
    private string? _expected;
    private string? _loadedFingerprint;

    private Dictionary<string, BehaviorRule>? _rules;

    private readonly object _gate = new();

    private Dictionary<string, BehaviorRule> Rules()
    {
        lock (_gate)
        {
            if (_rules is null || _loadedFingerprint != _expected)
            {
                _rules = store.ActiveRules("pe").ToDictionary(r => r.Pattern, StringComparer.OrdinalIgnoreCase);
                _loadedFingerprint = _expected;
            }
            return _rules;
        }
    }

    protected override IReadOnlyList<Finding> Analyze(ScanTarget t, CancellationToken ct)
    {
        var findings = new List<Finding>();
        var rules = Rules();
        void Hit(string id, string evidence)
        {
            if (rules.TryGetValue(id, out var r))
                findings.Add(new Finding
                {
                    Engine = Name,
                    Category = FindingCategory.Heuristic,
                    RuleId = id,
                    Weight = r.Weight,
                    Confidence = 1,
                    Description = r.Description,
                    Evidence = evidence,
                    ThreatName = "Heur.PE." + id[3..],
                });
        }

        // La doble extensión se evalúa también para PE sin leer contenido.
        var fileName = Path.GetFileName(t.LogicalPath);
        if (DoubleExtension().IsMatch(fileName) && ExecutableExtensions.Contains(t.Extension))
            Hit("pe.double_extension", fileName);

        if (t.Hashes.Size < 64 || t.Hashes.Size > MaxBytes) return findings;
        byte[] data;
        using (var fs = FileHasher.OpenShared(t.PhysicalPath))
        {
            Span<byte> head = stackalloc byte[2];
            if (fs.Read(head) < 2 || head[0] != 'M' || head[1] != 'Z') return findings;
            fs.Position = 0;
            data = new byte[fs.Length];
            fs.ReadExactly(data);
        }

        var pe = PeFile.TryParse(data);
        if (pe is null)
        {
            Hit("pe.malformed", "Cabecera MZ sin estructura PE válida");
            return findings;
        }
        if (pe.Anomalies.Count > 0) Hit("pe.malformed", string.Join("; ", pe.Anomalies));

        var packer = pe.Sections.FirstOrDefault(s => PackerSections.Any(p => s.Name.StartsWith(p, StringComparison.OrdinalIgnoreCase)));
        if (packer is not null) Hit("pe.packer_section", packer.Name);

        var wx = pe.Sections.Where(s => s.IsExecutable && s.IsWritable).Select(s => s.Name).ToList();
        if (wx.Count > 0) Hit("pe.wx_section", string.Join(",", wx));

        if (pe.EntryPointRva != 0 && !pe.IsDll)
        {
            var epSection = pe.SectionOfRva(pe.EntryPointRva);
            if (epSection is null) Hit("pe.ep_outside_sections", $"EP=0x{pe.EntryPointRva:X}");
            else if (pe.Sections.Count > 1 && ReferenceEquals(epSection, pe.Sections[^1]) && !pe.HasClrHeader)
                Hit("pe.ep_in_last_section", $"{epSection.Name} EP=0x{pe.EntryPointRva:X}");
        }

        var hotCode = pe.Sections.Where(s => s.IsExecutable && s.RawSize > 4096 && s.Entropy > 7.2).ToList();
        if (hotCode.Count > 0) Hit("pe.high_entropy_code", string.Join(",", hotCode.Select(s => $"{s.Name}={s.Entropy:F2}")));

        if (pe.Sections.Any(s => s.IsExecutable && s.RawSize == 0 && s.VirtualSize > 4096))
            Hit("pe.virtual_only_exec", "sección ejecutable vacía en disco");

        if (!pe.HasClrHeader && pe.ImportedFunctions.Count is > 0 and < 5 && pe.Sections.Count > 0)
            Hit("pe.few_imports", string.Join(",", pe.ImportedFunctions));

        var imports = pe.ImportedFunctions.Select(f => f.TrimEnd('A', 'W')).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (imports.Contains("VirtualAllocEx") && imports.Contains("WriteProcessMemory") &&
            (imports.Contains("CreateRemoteThread") || imports.Contains("NtCreateThreadEx") || imports.Contains("QueueUserAPC") || imports.Contains("SetThreadContext")))
            Hit("pe.injection_apis", "VirtualAllocEx+WriteProcessMemory+ejecución remota");
        if (imports.Contains("SetWindowsHookEx") && (imports.Contains("GetAsyncKeyState") || imports.Contains("GetKeyboardState")))
            Hit("pe.keylogger_apis", "SetWindowsHookEx+GetAsyncKeyState");
        var antiDebug = new[] { "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugString" }.Count(imports.Contains);
        if (antiDebug >= 3) Hit("pe.anti_debug", $"{antiDebug} API anti-depuración");

        if (pe.OverlaySize > 512 * 1024 && pe.OverlayEntropy > 7.6 && !pe.HasSecurityDirectory)
            Hit("pe.overlay_high_entropy", $"overlay {pe.OverlaySize / 1024} KiB, entropía {pe.OverlayEntropy:F2}");

        return findings;
    }

    [GeneratedRegex(@"\.(?:pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|mp3|mp4|avi|zip|rar)\s*\.[a-z0-9]{2,4}$", RegexOptions.IgnoreCase)]
    private static partial Regex DoubleExtension();
}
