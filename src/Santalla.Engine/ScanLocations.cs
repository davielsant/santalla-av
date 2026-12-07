using System.Diagnostics;
using Microsoft.Win32;

namespace Santalla.Engine;

/// <summary>Ubicaciones del análisis rápido: donde suele aterrizar y persistir el malware.</summary>
public static class ScanLocations
{
    public static IReadOnlyList<string> QuickScan()
    {
        var list = new List<string>();
        void Add(string? p)
        {
            if (!string.IsNullOrWhiteSpace(p) && (Directory.Exists(p) || File.Exists(p)) && !list.Contains(p, StringComparer.OrdinalIgnoreCase))
                list.Add(p);
        }

        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        Add(Path.Combine(profile, "Downloads"));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
        Add(Path.GetTempPath());
        Add(Environment.GetFolderPath(Environment.SpecialFolder.Startup));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup));
        Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Microsoft", "Windows", "Start Menu", "Programs", "Startup"));
        Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Tasks"));
        Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp"));
        Add(Environment.GetEnvironmentVariable("PUBLIC"));
        foreach (var p in AutorunTargets()) Add(p);
        foreach (var p in RunningProcessImages()) Add(p);
        return list;
    }

    public static IReadOnlyList<string> FullScan() =>
        DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed).Select(d => d.RootDirectory.FullName).ToList();

    /// <summary>Ejecutables referenciados en claves Run/RunOnce (HKCU y HKLM).</summary>
    public static IEnumerable<string> AutorunTargets()
    {
        string[] keys =
        [
            @"Software\Microsoft\Windows\CurrentVersion\Run",
            @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ];
        foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
            foreach (var k in keys)
            {
                using var key = hive.OpenSubKey(k);
                if (key is null) continue;
                foreach (var name in key.GetValueNames())
                    if (key.GetValue(name) is string cmd && ExtractPath(cmd) is { } path) yield return path;
            }
    }

    private static IEnumerable<string> RunningProcessImages()
    {
        foreach (var p in Process.GetProcesses())
        {
            string? path = null;
            try { path = p.MainModule?.FileName; }
            catch (Exception) { /* procesos protegidos o de otra arquitectura */ }
            finally { p.Dispose(); }
            if (path is not null && !path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase))
                yield return path;
        }
    }

    /// <summary>Extrae la ruta del ejecutable de una línea de comandos ("C:\a b\x.exe" -arg / C:\x.exe arg).</summary>
    public static string? ExtractPath(string command)
    {
        command = Environment.ExpandEnvironmentVariables(command.Trim());
        string candidate;
        if (command.StartsWith('"'))
        {
            var end = command.IndexOf('"', 1);
            candidate = end > 1 ? command[1..end] : command.Trim('"');
        }
        else
        {
            var idx = command.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            candidate = idx > 0 ? command[..(idx + 4)] : command.Split(' ')[0];
        }
        return File.Exists(candidate) ? candidate : null;
    }
}
