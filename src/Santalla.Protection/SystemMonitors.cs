using System.Text.Json;
using Microsoft.Win32;
using Santalla.Engine;
using Santalla.Host;

namespace Santalla.Protection;

/// <summary>
/// Detección de persistencia: claves Run/RunOnce, Winlogon, carpetas de inicio, tareas programadas y
/// servicios. La primera instantánea es la línea base (persistida); las entradas nuevas o cambiadas generan
/// un evento y se analiza el ejecutable al que apuntan.
/// </summary>
public sealed class PersistenceMonitor(SantallaRuntime rt, EventBus bus, Action<string> enqueueFile, Func<Dictionary<string, string>>? snapshot = null)
{
    private string BaselineFile => Path.Combine(rt.Paths.Feeds, "persistence-baseline.json");

    public static Dictionary<string, string> Snapshot()
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string[] runKeys =
        [
            @"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        ];
        foreach (var (hive, label) in new[] { (Registry.CurrentUser, "HKCU"), (Registry.LocalMachine, "HKLM") })
        {
            foreach (var k in runKeys) ReadValues(hive, k, $"{label}\\{k}", d);
            ReadValues(hive, @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", $"{label}\\Winlogon", d, ["Shell", "Userinit"]);
        }
        foreach (var dir in new[] { Environment.GetFolderPath(Environment.SpecialFolder.Startup), Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup) })
            if (Directory.Exists(dir))
                foreach (var f in Directory.EnumerateFiles(dir))
                    d[$"Startup\\{f}"] = $"{f}|{File.GetLastWriteTimeUtc(f):O}";
        var tasks = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Tasks");
        try
        {
            foreach (var f in Directory.EnumerateFiles(tasks, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true }))
                d[$"Task\\{f[tasks.Length..]}"] = ExtractTaskCommand(f);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { }
        using (var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services"))
            if (services is not null)
                foreach (var name in services.GetSubKeyNames())
                {
                    using var s = services.OpenSubKey(name);
                    if (s?.GetValue("ImagePath") is string img && s.GetValue("Start") is int start && start <= 2)
                        d[$"Service\\{name}"] = img;
                }
        return d;
    }

    private static void ReadValues(RegistryKey hive, string path, string label, Dictionary<string, string> d, string[]? only = null)
    {
        try
        {
            using var key = hive.OpenSubKey(path);
            if (key is null) return;
            foreach (var v in key.GetValueNames())
                if (only is null || only.Contains(v, StringComparer.OrdinalIgnoreCase))
                    d[$"{label}\\{v}"] = key.GetValue(v)?.ToString() ?? "";
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException) { }
    }

    private static string ExtractTaskCommand(string file)
    {
        try
        {
            var xml = File.ReadAllText(file);
            var a = xml.IndexOf("<Command>", StringComparison.Ordinal);
            var b = xml.IndexOf("</Command>", StringComparison.Ordinal);
            var cmd = a >= 0 && b > a ? xml[(a + 9)..b] : "";
            var c = xml.IndexOf("<Arguments>", StringComparison.Ordinal);
            var e = xml.IndexOf("</Arguments>", StringComparison.Ordinal);
            return cmd + (c >= 0 && e > c ? " " + xml[(c + 11)..e] : "");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return "";
        }
    }

    /// <summary>Compara con la línea base. Devuelve las entradas nuevas o modificadas.</summary>
    public IReadOnlyList<(string Key, string Value)> Check()
    {
        var current = (snapshot ?? Snapshot)();
        if (!File.Exists(BaselineFile))
        {
            File.WriteAllText(BaselineFile, JsonSerializer.Serialize(current));
            rt.Log.Info($"Persistencia: línea base con {current.Count} entradas");
            return [];
        }
        var baseline = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(BaselineFile)) ?? [];
        var changes = current.Where(kv => !baseline.TryGetValue(kv.Key, out var old) || old != kv.Value).Select(kv => (kv.Key, kv.Value)).ToList();
        if (changes.Count == 0 && current.Count == baseline.Count) return [];
        File.WriteAllText(BaselineFile, JsonSerializer.Serialize(current));
        foreach (var (key, value) in changes)
        {
            var target = ScanLocations.ExtractPath(value.Split('|')[0]);
            if (target is not null) enqueueFile(target);
            var critical = key.Contains("Winlogon", StringComparison.OrdinalIgnoreCase);
            bus.Publish(new ProtectionEvent
            {
                Kind = EventKind.Persistence,
                Severity = critical ? EventSeverity.Threat : EventSeverity.Warning,
                Title = $"Nueva entrada de inicio automático: {key.Split('\\')[0]} {Path.GetFileName(key)}",
                Detail = Core.Validation.Clip(value, 400),
                Path = target,
                Action = target is null ? "Registrado" : "Ejecutable enviado a análisis",
            });
        }
        return changes;
    }
}

/// <summary>
/// Vigila intentos de debilitar la seguridad: directivas que desactivan Microsoft Defender, cortafuegos o
/// UAC, y la integridad de las propias bases de Santalla. Solo alerta: nunca modifica la configuración del sistema.
/// </summary>
public sealed class TamperMonitor(SantallaRuntime rt, EventBus bus)
{
    private Dictionary<string, string>? _baseline;

    private static readonly (string Path, string Value, string Label, string Weak)[] Watched =
    [
        (@"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware", "Directiva que desactiva Microsoft Defender", "1"),
        (@"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring", "Directiva que desactiva la protección en tiempo real de Defender", "1"),
        (@"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableBehaviorMonitoring", "Directiva que desactiva la supervisión de comportamiento de Defender", "1"),
        (@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA", "Control de cuentas de usuario (UAC)", "0"),
        (@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile", "EnableFirewall", "Cortafuegos (perfil privado)", "0"),
        (@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile", "EnableFirewall", "Cortafuegos (perfil público)", "0"),
    ];

    public Dictionary<string, string> Snapshot()
    {
        var d = new Dictionary<string, string>();
        foreach (var (path, value, _, _) in Watched)
        {
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(path);
                d[$"{path}\\{value}"] = k?.GetValue(value)?.ToString() ?? "(ausente)";
            }
            catch (System.Security.SecurityException) { }
        }
        try
        {
            using var excl = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths");
            if (excl is not null) d["DefenderExclusions"] = string.Join(";", excl.GetValueNames().Order());
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException) { }
        foreach (var db in rt.Db.UpdatableDatabases.Select(x => x.Path).Append(rt.Paths.OperationalDb))
            d[$"File:{Path.GetFileName(db)}"] = File.Exists(db) ? "ok" : "ausente";
        return d;
    }

    public IReadOnlyList<string> Check()
    {
        var current = Snapshot();
        if (_baseline is null) { _baseline = current; return []; }
        var alerts = new List<string>();
        foreach (var (key, value) in current)
        {
            if (_baseline.TryGetValue(key, out var old) && old == value) continue;
            var watched = Watched.FirstOrDefault(w => $"{w.Path}\\{w.Value}" == key);
            string? title = null;
            if (watched.Label is not null && value == watched.Weak) title = $"Seguridad debilitada: {watched.Label}";
            else if (key == "DefenderExclusions") title = "Cambiaron las exclusiones de Microsoft Defender";
            else if (key.StartsWith("File:") && value == "ausente") title = $"Se eliminó la base de Santalla {key[5..]}";
            if (title is null) continue;
            alerts.Add(title);
            bus.Publish(new ProtectionEvent
            {
                Kind = EventKind.Tamper,
                Severity = EventSeverity.Threat,
                Title = title,
                Detail = $"{key}: {old ?? "(nuevo)"} → {value}",
                Action = "Registrado (Santalla no modifica la configuración del sistema)",
            });
            rt.Log.Audit("TAMPER", $"{key}: {old} -> {value}");
        }
        _baseline = current;
        return alerts;
    }
}
