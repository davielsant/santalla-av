using System.Diagnostics;
using System.Management;
using System.Text.RegularExpressions;
using Santalla.Core.Models;
using Santalla.Engine;
using Santalla.Engine.Hashing;
using Santalla.Core;
using Santalla.Host;

namespace Santalla.Protection;

public sealed record ProcessInfo(int Pid, int ParentPid, string Name, string? Image, string? CommandLine, string? ParentName);

/// <summary>
/// Supervisión de procesos: creación (WMI), relación padre-hijo, línea de comandos (reglas heurísticas de
/// behavior.db) y análisis de la imagen. Los comportamientos administrativos legítimos puntúan bajo: solo
/// combinaciones típicas de ataque generan alerta, y solo una imagen con veredicto Malicioso se termina.
/// </summary>
public sealed class ProcessMonitor : IDisposable
{
    private static readonly HashSet<string> OfficeAndReaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe", "onenote.exe", "visio.exe",
        "acrord32.exe", "acrobat.exe", "foxitreader.exe", "foxitpdfreader.exe",
    };

    private static readonly HashSet<string> ShellsAndLolbins = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
        "certutil.exe", "bitsadmin.exe", "msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "wmic.exe", "schtasks.exe",
    };

    private static readonly HashSet<string> ScriptHosts = new(StringComparer.OrdinalIgnoreCase) { "wscript.exe", "cscript.exe", "mshta.exe" };

    private readonly SantallaRuntime _rt;
    private readonly EventBus _bus;
    private readonly Action<string> _enqueueFile;
    private ManagementEventWatcher? _watcher;
    private List<(Data.BehaviorRule Rule, Regex Regex)> _rules = [];

    public string Mode { get; private set; } = "detenido";

    public ProcessMonitor(SantallaRuntime rt, EventBus bus, Action<string> enqueueFile)
    {
        _rt = rt;
        _bus = bus;
        _enqueueFile = enqueueFile;
    }

    public void Start()
    {
        _rules = _rt.Db.Behavior.ActiveRules("script")
            .Select(r => (r, new Regex(r.Pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200))))
            .ToList();
        // Win32_ProcessStartTrace es inmediato pero requiere administrador; si no, sondeo WMI cada segundo.
        try
        {
            _watcher = new ManagementEventWatcher(new WqlEventQuery("SELECT * FROM Win32_ProcessStartTrace"));
            _watcher.EventArrived += (_, e) => OnTrace(e.NewEvent);
            _watcher.Start();
            Mode = "traza de kernel (WMI Win32_ProcessStartTrace)";
        }
        catch (ManagementException)
        {
            _watcher?.Dispose();
            _watcher = new ManagementEventWatcher(new WqlEventQuery("__InstanceCreationEvent", TimeSpan.FromSeconds(1), "TargetInstance ISA 'Win32_Process'"));
            _watcher.EventArrived += (_, e) => OnInstance((ManagementBaseObject)e.NewEvent["TargetInstance"]);
            _watcher.Start();
            Mode = "sondeo WMI cada 1 s (sin privilegios; puede perder procesos muy breves)";
        }
        _rt.Log.Info("Monitor de procesos: " + Mode);
    }

    private void OnTrace(ManagementBaseObject e)
    {
        var pid = Convert.ToInt32(e["ProcessID"]);
        var ppid = Convert.ToInt32(e["ParentProcessID"]);
        var name = e["ProcessName"] as string ?? "";
        string? image = null, cmd = null;
        try
        {
            using var s = new ManagementObjectSearcher($"SELECT ExecutablePath, CommandLine FROM Win32_Process WHERE ProcessId={pid}");
            foreach (ManagementObject o in s.Get())
            {
                image = o["ExecutablePath"] as string;
                cmd = o["CommandLine"] as string;
            }
        }
        catch (ManagementException) { }
        Handle(new ProcessInfo(pid, ppid, name, image, cmd, ParentName(ppid)));
    }

    private void OnInstance(ManagementBaseObject o) =>
        Handle(new ProcessInfo(Convert.ToInt32(o["ProcessId"]), Convert.ToInt32(o["ParentProcessId"]), o["Name"] as string ?? "",
            o["ExecutablePath"] as string, o["CommandLine"] as string, ParentName(Convert.ToInt32(o["ParentProcessId"]))));

    private static string? ParentName(int ppid)
    {
        try
        {
            using var p = Process.GetProcessById(ppid);
            return p.ProcessName + ".exe";
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    private void Handle(ProcessInfo p)
    {
        try
        {
            var findings = Evaluate(p, _rules);
            Verdict? imageVerdict = null;
            string? sha = null;
            if (p.Image is not null && File.Exists(p.Image))
            {
                sha = FileHasher.Compute(p.Image).Sha256;
                imageVerdict = _rt.Db.Operational.GetCachedVerdict(sha)?.Verdict;
                if (imageVerdict is null) _enqueueFile(p.Image);
            }

            var heuristic = findings.Sum(f => f.Weight);
            _rt.Db.Operational.AddProcessEvent(p.Pid, p.ParentPid, p.Image ?? p.Name, p.CommandLine, sha, imageVerdict,
                findings.Count == 0 ? null : string.Join("; ", findings.Select(f => f.RuleId)));

            if (imageVerdict == Verdict.Malicious) { TerminateMalicious(p, sha!); return; }
            if (heuristic >= _rt.Settings.Scoring.SuspiciousThreshold)
            {
                _bus.Publish(new ProtectionEvent
                {
                    Kind = EventKind.SuspiciousProcess,
                    Severity = heuristic >= _rt.Settings.Scoring.MaliciousThreshold ? EventSeverity.Threat : EventSeverity.Warning,
                    Title = $"Proceso sospechoso: {p.Name} (padre {p.ParentName ?? p.ParentPid.ToString()})",
                    Detail = string.Join(" · ", findings.Select(f => f.Description)) + " | " + Core.Validation.Clip(p.CommandLine, 300),
                    Path = p.Image,
                    ProcessId = p.Pid,
                    Action = "Registrado (no se detienen procesos por heurística)",
                });
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            // El proceso pudo terminar antes de inspeccionarlo.
        }
    }

    /// <summary>Hallazgos sobre la línea de comandos y la relación padre-hijo (sin E/S, verificable en pruebas).</summary>
    public static List<Finding> Evaluate(ProcessInfo p, IReadOnlyList<(Data.BehaviorRule Rule, Regex Regex)> rules)
    {
        var list = new List<Finding>();
        if (!string.IsNullOrEmpty(p.CommandLine))
        {
            var normalized = Engine.Heuristics.ScriptHeuristicEngine.Normalize(p.CommandLine);
            foreach (var (rule, rx) in rules)
            {
                try
                {
                    if (rx.IsMatch(p.CommandLine) || rx.IsMatch(normalized))
                        list.Add(new Finding { Engine = "Process", Category = FindingCategory.Behavior, RuleId = "cmd." + rule.Id, Weight = rule.Weight, Description = rule.Description });
                }
                catch (RegexMatchTimeoutException) { }
            }
        }
        if (p.ParentName is not null && OfficeAndReaders.Contains(p.ParentName) && ShellsAndLolbins.Contains(p.Name))
            list.Add(new Finding { Engine = "Process", Category = FindingCategory.Behavior, RuleId = "proc.office_child_shell", Weight = 45, Description = $"{p.ParentName} lanzó {p.Name} (técnica habitual de macros maliciosas)" });
        if (p.ParentName is not null && ScriptHosts.Contains(p.ParentName) && p.Name is "powershell.exe" or "pwsh.exe" or "cmd.exe")
            list.Add(new Finding { Engine = "Process", Category = FindingCategory.Behavior, RuleId = "proc.scripthost_child_shell", Weight = 25, Description = $"{p.ParentName} lanzó {p.Name}" });
        if (p.Image is not null && IsUserWritable(p.Image) && p.Name.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase))
            list.Add(new Finding { Engine = "Process", Category = FindingCategory.Behavior, RuleId = "proc.masquerade", Weight = 60, Description = "Proceso de sistema ejecutándose desde una carpeta de usuario" });
        return list;
    }

    private static readonly string[] UserWritableRoots =
        UserFolders.All().Select(u => u.Profile).Append(Path.GetTempPath()).Where(p => p.Length > 0).ToArray();

    private static bool IsUserWritable(string path) =>
        UserWritableRoots.Any(r => path.StartsWith(r, StringComparison.OrdinalIgnoreCase));

    private void TerminateMalicious(ProcessInfo p, string sha)
    {
        string action;
        try
        {
            using var proc = Process.GetProcessById(p.Pid);
            proc.Kill(entireProcessTree: true);
            action = "Proceso terminado";
            _rt.Log.Audit("PROCESS_KILL", $"pid={p.Pid} image=\"{p.Image}\" sha256={sha}");
            if (p.Image is not null) _enqueueFile(p.Image);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            action = "No se pudo terminar: " + ex.Message;
        }
        _bus.Publish(new ProtectionEvent
        {
            Kind = EventKind.ProcessThreat,
            Severity = EventSeverity.Critical,
            Title = $"Ejecución de malware bloqueada: {p.Name}",
            Detail = Core.Validation.Clip(p.CommandLine, 300),
            Path = p.Image,
            ProcessId = p.Pid,
            Action = action,
        });
    }

    public void Dispose()
    {
        try { _watcher?.Stop(); } catch (ManagementException) { }
        _watcher?.Dispose();
    }
}
