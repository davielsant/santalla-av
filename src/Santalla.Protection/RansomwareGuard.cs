using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Santalla.Core;
using Santalla.Host;

namespace Santalla.Protection;

/// <summary>
/// Detección de ransomware sin kernel:
/// 1) Archivos señuelo ocultos en Documentos/Escritorio/Imágenes: ningún usuario los toca, así que su
///    modificación es una señal muy fiable. Se identifica el proceso con el Restart Manager de Windows.
/// 2) Tasa anómala de modificaciones/renombrados en carpetas de usuario.
/// Por defecto solo alerta (no termina procesos): una alerta de ransomware debe revisarse de inmediato.
/// </summary>
public sealed class RansomwareGuard(SantallaRuntime rt, EventBus bus)
{
    private const string CanaryPrefix = "!0000_santalla_";
    private readonly ConcurrentDictionary<string, string> _canaries = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentQueue<DateTime> _recentChanges = new();
    private DateTime _lastRateAlert = DateTime.MinValue;
    private string[] _userRoots = [];

    public int Canaries => _canaries.Count;

    /// <param name="roots">Carpetas a proteger; por defecto Documentos, Escritorio e Imágenes.</param>
    public void Start(IEnumerable<string>? roots = null)
    {
        _userRoots = (roots ?? UserFolders.All().SelectMany(u => new[] { u.Documents, u.Desktop, u.Pictures }))
            .Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        foreach (var dir in _userRoots)
        {
            foreach (var ext in new[] { ".docx", ".xlsx", ".pdf" })
            {
                var path = Path.Combine(dir, CanaryPrefix + "no_borrar" + ext);
                try
                {
                    if (!File.Exists(path))
                    {
                        File.WriteAllBytes(path, CanaryContent(ext));
                        File.SetAttributes(path, FileAttributes.Hidden);
                    }
                    _canaries[path] = Hash(path);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    rt.Log.Warn($"Ransomware: no se pudo crear el señuelo {path}: {ex.Message}");
                }
            }
        }
        rt.Log.Info($"Ransomware: {_canaries.Count} archivos señuelo activos");
    }

    /// <summary>Retira los señuelos (al detener una protección temporal, p. ej. la de la GUI o la consola).</summary>
    public void RemoveCanaries()
    {
        foreach (var path in _canaries.Keys)
            try { if (File.Exists(path)) { File.SetAttributes(path, FileAttributes.Normal); File.Delete(path); } }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        _canaries.Clear();
    }

    /// <summary>Recibe todos los cambios del monitor de archivos.</summary>
    public void OnChange(string path, WatcherChangeTypes type)
    {
        // Señuelos propios: cualquier cambio alerta. Con el mismo nombre pero de otra protección (sesión de la GUI):
        // solo modificación o renombrado, y solo dentro de las carpetas protegidas. Fuera de ellas un archivo con ese
        // nombre no es un señuelo de nadie (p. ej. las pruebas automatizadas) y no debe abrir incidentes críticos.
        var inUserRoots = _userRoots.Any(r => path.StartsWith(r, StringComparison.OrdinalIgnoreCase));
        if (_canaries.ContainsKey(path) || (inUserRoots && Path.GetFileName(path).StartsWith(CanaryPrefix, StringComparison.OrdinalIgnoreCase)
                                            && type is WatcherChangeTypes.Changed or WatcherChangeTypes.Renamed))
        {
            CanaryTouched(path, type);
            return;
        }
        if (!inUserRoots) return;
        var now = DateTime.UtcNow;
        _recentChanges.Enqueue(now);
        while (_recentChanges.TryPeek(out var t) && now - t > TimeSpan.FromMinutes(1)) _recentChanges.TryDequeue(out _);
        if (_recentChanges.Count >= rt.Settings.RealTime.RansomwareChangesPerMinute && now - _lastRateAlert > TimeSpan.FromMinutes(5))
        {
            _lastRateAlert = now;
            bus.Publish(new ProtectionEvent
            {
                Kind = EventKind.Ransomware,
                Severity = EventSeverity.Threat,
                Title = "Actividad masiva de archivos en carpetas de usuario",
                Detail = $"{_recentChanges.Count} cambios en el último minuto. Puede ser una copia o sincronización legítima, o cifrado por ransomware. Procesos con más escritura: {TopWriters()}",
                Action = "Alerta",
            });
        }
    }

    private void CanaryTouched(string path, WatcherChangeTypes type)
    {
        if (type == WatcherChangeTypes.Changed && File.Exists(path) && _canaries.TryGetValue(path, out var h) && Hash(path) == h) return;
        var holders = File.Exists(path) ? ProcessesUsing(path) : [];
        bus.Publish(new ProtectionEvent
        {
            Kind = EventKind.Ransomware,
            Severity = EventSeverity.Critical,
            Title = "Posible RANSOMWARE: se modificó un archivo señuelo",
            Detail = $"{type} {path}. Procesos que lo tienen abierto: {(holders.Count == 0 ? "no identificados" : string.Join(", ", holders))}. Procesos con más escritura: {TopWriters()}",
            Path = path,
            Action = "Alerta crítica (revise y aísle el equipo si procede)",
        });
        rt.Log.Audit("RANSOMWARE_CANARY", $"{type} {path} holders={string.Join(",", holders)}");
        // Se regenera el señuelo para seguir vigilando.
        Task.Delay(5000).ContinueWith(_ =>
        {
            try
            {
                var ext = Path.GetExtension(path);
                File.WriteAllBytes(path, CanaryContent(ext));
                File.SetAttributes(path, FileAttributes.Hidden);
                _canaries[path] = Hash(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        });
    }

    private static byte[] CanaryContent(string ext)
    {
        var body = Encoding.UTF8.GetBytes($"Documento interno {ext} — no modificar. {Convert.ToHexString(RandomNumberGenerator.GetBytes(256))}");
        return ext == ".pdf" ? [.. "%PDF-1.4\n"u8.ToArray(), .. body] : [.. "PK\u0003\u0004"u8.ToArray(), .. body];
    }

    private static string Hash(string path)
    {
        try { return Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))); }
        catch (IOException) { return ""; }
    }

    /// <summary>Procesos con más bytes escritos (aproximación sin kernel para señalar al culpable).</summary>
    private static string TopWriters()
    {
        var list = new List<(string, ulong)>();
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                if (GetProcessIoCounters(p.Handle, out var io)) list.Add(($"{p.ProcessName}({p.Id})", io.WriteTransferCount));
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception) { }
            finally { p.Dispose(); }
        }
        return string.Join(", ", list.OrderByDescending(x => x.Item2).Take(3).Select(x => $"{x.Item1} {x.Item2 / (1024 * 1024)} MB"));
    }

    /// <summary>Restart Manager: procesos que tienen abierto el archivo.</summary>
    public static IReadOnlyList<string> ProcessesUsing(string path)
    {
        var result = new List<string>();
        if (RmStartSession(out var session, 0, Guid.NewGuid().ToString("N")) != 0) return result;
        try
        {
            if (RmRegisterResources(session, 1, [path], 0, null, 0, null) != 0) return result;
            uint needed = 0, count = 0;
            var rc = RmGetList(session, out needed, ref count, null, out _);
            if (rc != 234 || needed == 0) return result; // ERROR_MORE_DATA
            var infos = new RM_PROCESS_INFO[needed];
            count = needed;
            if (RmGetList(session, out needed, ref count, infos, out _) != 0) return result;
            for (var i = 0; i < count; i++) result.Add($"{infos[i].strAppName} (pid {infos[i].Process.dwProcessId})");
        }
        finally
        {
            RmEndSession(session);
        }
        return result;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS
    {
        public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount, ReadTransferCount, WriteTransferCount, OtherTransferCount;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessIoCounters(IntPtr hProcess, out IO_COUNTERS counters);

    [StructLayout(LayoutKind.Sequential)]
    private struct RM_UNIQUE_PROCESS
    {
        public int dwProcessId;
        public System.Runtime.InteropServices.ComTypes.FILETIME ProcessStartTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RM_PROCESS_INFO
    {
        public RM_UNIQUE_PROCESS Process;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string strAppName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string strServiceShortName;
        public int ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;
        [MarshalAs(UnmanagedType.Bool)] public bool bRestartable;
    }

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmStartSession(out uint pSessionHandle, int dwSessionFlags, string strSessionKey);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmEndSession(uint pSessionHandle);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmRegisterResources(uint pSessionHandle, uint nFiles, string[] rgsFilenames, uint nApplications,
        RM_UNIQUE_PROCESS[]? rgApplications, uint nServices, string[]? rgsServiceNames);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmGetList(uint dwSessionHandle, out uint pnProcInfoNeeded, ref uint pnProcInfo, [In, Out] RM_PROCESS_INFO[]? rgAffectedApps, out uint lpdwRebootReasons);
}
