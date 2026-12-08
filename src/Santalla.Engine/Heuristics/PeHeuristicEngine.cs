using System.Text;
using System.Text.RegularExpressions;
using Santalla.Core.Models;
using Santalla.Data;
using Santalla.Engine.Hashing;

namespace Santalla.Engine.Heuristics;

/// <summary>
/// Análisis estático de estructura PE. Los pesos se leen de behavior.db (kind = "pe").
/// Principio: ningún indicio aislado convierte un archivo en malicioso. Empaquetado, TLS, pocas importaciones o
/// entropía alta son habituales en software legítimo; solo su combinación (y la falta de firma, que valora el
/// RiskScorer) eleva la puntuación. La heurística completa está limitada por ScoringPolicy.HeuristicCap.
/// </summary>
public sealed partial class PeHeuristicEngine(BehaviorStore store) : PerFileEngine
{
    private const int MaxBytes = 64 * 1024 * 1024;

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
        void Hit(string id, string evidence, string? threatSuffix = null)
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
                    ThreatName = "Heur.PE." + (threatSuffix ?? id[3..]),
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
        ct.ThrowIfCancellationRequested();

        // --- Empaquetado / protección / instaladores ---
        var packers = PackerDetector.Detect(pe, data);
        var installer = packers.Any(p => p.Kind == PackerKind.Installer);
        var packed = packers.Any(p => p.Kind is PackerKind.Packer or PackerKind.Protector);
        foreach (var p in packers.Where(p => p.Kind == PackerKind.Packer).Take(1)) Hit("pe.packer", $"{p.Name} ({p.Evidence})", "Packed." + p.Name.Replace(' ', '_'));
        foreach (var p in packers.Where(p => p.Kind == PackerKind.Protector).Take(1)) Hit("pe.protector", $"{p.Name} ({p.Evidence})", "Protected." + p.Name.Replace(' ', '_'));
        foreach (var p in packers.Where(p => p.Kind == PackerKind.Bundler).Take(1)) Hit("pe.bundler", $"{p.Name} ({p.Evidence})", "Bundled." + p.Name);

        // --- Secciones ---
        var wx = pe.Sections.Where(s => s.IsExecutable && s.IsWritable).Select(s => PeFile.Printable(s.Name)).ToList();
        if (wx.Count > 0) Hit("pe.wx_section", string.Join(",", wx));

        var badNames = pe.Sections.Count(s => string.IsNullOrWhiteSpace(s.Name) || s.Name.Any(c => c < ' ' || c > '~'));
        if (badNames >= 2) Hit("pe.section_name_anomaly", $"{badNames} secciones sin nombre o con nombre no imprimible");

        if (pe.Sections.Any(s => s.IsExecutable && s.RawSize == 0 && s.VirtualSize > 4096))
            Hit("pe.virtual_only_exec", "sección ejecutable vacía en disco");
        else if (pe.Sections.FirstOrDefault(s => s.IsExecutable && s.RawSize > 0 && s.VirtualSize > 16L * s.RawSize && s.VirtualSize > 64 * 1024) is { } grow)
            Hit("pe.size_mismatch", $"{PeFile.Printable(grow.Name)}: virtual {grow.VirtualSize / 1024} KiB frente a {grow.RawSize / 1024} KiB en disco");

        var hotCode = pe.Sections.Where(s => s.IsExecutable && s.RawSize > 4096 && s.Entropy > 7.2).ToList();
        if (hotCode.Count > 0) Hit("pe.high_entropy_code", string.Join(",", hotCode.Select(s => $"{PeFile.Printable(s.Name)}={s.Entropy:F2}")));

        // --- Punto de entrada ---
        if (pe.EntryPointRva != 0 && !pe.IsDll)
        {
            var epSection = pe.SectionOfRva(pe.EntryPointRva);
            if (epSection is null)
            {
                if (pe.EntryPointRva >= pe.SizeOfHeaders) Hit("pe.ep_outside_sections", $"EP=0x{pe.EntryPointRva:X}");
                else Hit("pe.ep_in_headers", $"EP=0x{pe.EntryPointRva:X} dentro de las cabeceras");
            }
            else
            {
                if (!epSection.IsExecutable && !epSection.ContainsCode) Hit("pe.ep_not_executable", $"EP en {PeFile.Printable(epSection.Name)} sin permiso de ejecución");
                if (pe.Sections.Count > 1 && ReferenceEquals(epSection, pe.Sections[^1]) && !pe.HasClrHeader)
                    Hit("pe.ep_in_last_section", $"{PeFile.Printable(epSection.Name)} EP=0x{pe.EntryPointRva:X}");
            }
        }

        // --- TLS: solo cuenta junto a otros indicios de empaquetado (Rust/MinGW/Go usan TLS legítimamente) ---
        if (pe.TlsCallbacks > 0 && (packed || hotCode.Count > 0 || wx.Count > 0))
            Hit("pe.tls_callbacks", $"{pe.TlsCallbacks} callback(s) TLS que se ejecutan antes del punto de entrada");

        // --- Importaciones ---
        var imports = pe.ImportedFunctions.Select(f => f.TrimEnd('A', 'W')).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (!pe.HasClrHeader && !installer && pe.ImportedFunctions.Count is > 0 and < 5 && pe.Sections.Count > 0)
            Hit("pe.few_imports", string.Join(",", pe.ImportedFunctions));
        else if (!pe.HasClrHeader && !installer && pe.ImportedFunctions.Count < 20
                 && (imports.Contains("LoadLibrary") || imports.Contains("LoadLibraryEx") || imports.Contains("LdrLoadDll")) && imports.Contains("GetProcAddress"))
            Hit("pe.dynamic_api_resolution", $"{pe.ImportedFunctions.Count} importaciones con LoadLibrary+GetProcAddress (resolución dinámica)");

        if (imports.Contains("VirtualAllocEx") && imports.Contains("WriteProcessMemory") &&
            (imports.Contains("CreateRemoteThread") || imports.Contains("NtCreateThreadEx") || imports.Contains("QueueUserAPC") || imports.Contains("SetThreadContext")))
            Hit("pe.injection_apis", "VirtualAllocEx+WriteProcessMemory+ejecución remota");
        if ((imports.Contains("NtUnmapViewOfSection") || imports.Contains("ZwUnmapViewOfSection")) && imports.Contains("WriteProcessMemory")
            && (imports.Contains("SetThreadContext") || imports.Contains("Wow64SetThreadContext")) && imports.Contains("ResumeThread"))
            Hit("pe.process_hollowing", "NtUnmapViewOfSection+WriteProcessMemory+SetThreadContext+ResumeThread");
        if (imports.Contains("SetWindowsHookEx") && (imports.Contains("GetAsyncKeyState") || imports.Contains("GetKeyboardState")))
            Hit("pe.keylogger_apis", "SetWindowsHookEx+GetAsyncKeyState");
        var antiDebug = new[] { "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugString" }.Count(imports.Contains);
        if (antiDebug >= 3) Hit("pe.anti_debug", $"{antiDebug} API anti-depuración");
        if (imports.Contains("MiniDumpWriteDump") && ContainsAny(data, "lsass.exe", "lsass"))
            Hit("pe.lsass_dump", "MiniDumpWriteDump y referencia a lsass");

        // --- Exportaciones ---
        if (pe.ExportedFunctions.Any(e => e.Contains("ReflectiveLoader", StringComparison.OrdinalIgnoreCase)))
            Hit("pe.reflective_loader", "exporta ReflectiveLoader (carga reflexiva en memoria)");

        // --- Evasión de entornos de análisis ---
        var vmHits = AntiVmMarkers.Count(m => ContainsAny(data, m));
        if (vmHits >= 3) Hit("pe.anti_vm", $"{vmHits} referencias a máquinas virtuales o sandboxes");

        // --- Overlay y coherencia ---
        if (!installer && pe.OverlaySize > 512 * 1024 && pe.OverlayEntropy > 7.6 && !pe.HasSecurityDirectory)
            Hit("pe.overlay_high_entropy", $"overlay {pe.OverlaySize / 1024} KiB, entropía {pe.OverlayEntropy:F2}");
        if (pe.OverlaySize > 0 && pe.OverlaySize >= 2L * 1024 && ContainsAny(data.AsSpan((int)pe.OverlayOffset), "MZ\u0090\0", "This program cannot be run in DOS mode"))
            Hit("pe.embedded_pe_overlay", $"otro ejecutable dentro del overlay ({pe.OverlaySize / 1024} KiB)");
        if (pe.CheckSum != 0 && !pe.HasSecurityDirectory && PeFile.ComputeChecksum(data, pe.CheckSumOffset) != pe.CheckSum)
            Hit("pe.checksum_mismatch", $"CheckSum declarado 0x{pe.CheckSum:X8} distinto del calculado");
        if (pe.IsDriver && !pe.HasSecurityDirectory)
            Hit("pe.unsigned_driver", "controlador de kernel sin firma incrustada");

        return CollapseCapabilities(CollapsePackingSymptoms(findings, packed, rules), rules);
    }

    /// <summary>
    /// Capacidades deducidas de las importaciones: indican qué PUEDE hacer el programa, no qué hace. Varias cuentan como
    /// una sola evidencia con peso máximo (cygwin1.dll importa las API de process hollowing porque así implementa fork()).
    /// </summary>
    public static readonly HashSet<string> ImportCapabilities = new(StringComparer.OrdinalIgnoreCase)
    {
        "pe.injection_apis", "pe.process_hollowing", "pe.keylogger_apis", "pe.anti_debug", "pe.anti_vm",
    };

    private List<Finding> CollapseCapabilities(List<Finding> findings, Dictionary<string, BehaviorRule> rules)
    {
        var caps = findings.Where(f => ImportCapabilities.Contains(f.RuleId)).ToList();
        if (caps.Count < 2 || !rules.TryGetValue("pe.capabilities", out var rule)) return findings;
        var rest = findings.Where(f => !ImportCapabilities.Contains(f.RuleId)).ToList();
        rest.Add(new Finding
        {
            Engine = Name,
            Category = FindingCategory.Heuristic,
            RuleId = "pe.capabilities",
            Weight = Math.Min(rule.Weight, caps.Sum(s => s.Weight)),
            Description = rule.Description,
            Evidence = Core.Validation.Clip(string.Join("; ", caps.Select(s => $"{s.RuleId[3..]}: {s.Evidence}")), 400),
            ThreatName = caps.OrderByDescending(c => c.Weight).First().ThreatName,
        });
        return rest;
    }

    /// <summary>Indicios que son consecuencia directa de empaquetar un ejecutable: cuentan como UNA sola evidencia.</summary>
    public static readonly HashSet<string> PackingSymptoms = new(StringComparer.OrdinalIgnoreCase)
    {
        "pe.wx_section", "pe.virtual_only_exec", "pe.size_mismatch", "pe.high_entropy_code", "pe.few_imports",
        "pe.dynamic_api_resolution", "pe.section_name_anomaly", "pe.ep_in_last_section", "pe.tls_callbacks",
    };

    /// <summary>
    /// Correlación interna: UPX y similares producen por diseño secciones W+X, secciones virtuales, entropía alta y
    /// pocas importaciones. Sumarlos por separado convertía cualquier programa empaquetado en sospechoso (16 falsos
    /// positivos de Total Commander en el banco). Con empaquetador identificado se descartan (ya cuenta pe.packer); sin
    /// él, varios síntomas se agrupan en pe.packing_symptoms con un peso máximo.
    /// </summary>
    private List<Finding> CollapsePackingSymptoms(List<Finding> findings, bool knownPacker, Dictionary<string, BehaviorRule> rules)
    {
        var symptoms = findings.Where(f => PackingSymptoms.Contains(f.RuleId)).ToList();
        if (symptoms.Count == 0 || (!knownPacker && symptoms.Count == 1)) return findings;
        var rest = findings.Where(f => !PackingSymptoms.Contains(f.RuleId)).ToList();
        if (knownPacker || !rules.TryGetValue("pe.packing_symptoms", out var rule)) return rest;
        rest.Add(new Finding
        {
            Engine = Name,
            Category = FindingCategory.Heuristic,
            RuleId = "pe.packing_symptoms",
            Weight = Math.Min(rule.Weight, symptoms.Sum(s => s.Weight)),
            Description = rule.Description,
            Evidence = Core.Validation.Clip(string.Join("; ", symptoms.Select(s => $"{s.RuleId[3..]}: {s.Evidence}")), 400),
            ThreatName = "Heur.PE.Packed.Unknown",
        });
        return rest;
    }

    private static readonly string[] AntiVmMarkers =
        ["VBoxService", "VBoxTray", "vmtoolsd", "VMwareTray", "SbieDll.dll", "wine_get_unix_file_name", "QEMU", "vboxmrxnp", "prl_tools"];

    private static bool ContainsAny(ReadOnlySpan<byte> data, params string[] needles)
    {
        foreach (var n in needles)
        {
            if (data.IndexOf(Encoding.ASCII.GetBytes(n)) >= 0) return true;
            if (data.IndexOf(Encoding.Unicode.GetBytes(n)) >= 0) return true;
        }
        return false;
    }

    private static bool ContainsAny(byte[] data, params string[] needles) => ContainsAny(data.AsSpan(), needles);

    [GeneratedRegex(@"\.(?:pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|mp3|mp4|avi|zip|rar)\s*\.[a-z0-9]{2,4}$", RegexOptions.IgnoreCase)]
    private static partial Regex DoubleExtension();
}
