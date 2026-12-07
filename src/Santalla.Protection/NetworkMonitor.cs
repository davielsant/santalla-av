using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using Santalla.Core.Models;
using Santalla.Host;

namespace Santalla.Protection;

public sealed record TcpConnection(IPAddress Remote, int RemotePort, int Pid);

/// <summary>
/// Correlación de conexiones activas con IOC de red (Feodo Tracker, ThreatFox): una conexión a un C2 conocido
/// es un indicio fuerte de infección. Identifica el proceso propietario (GetExtendedTcpTable) y analiza su imagen.
/// </summary>
public sealed class NetworkMonitor(SantallaRuntime rt, EventBus bus, Action<string> enqueueFile)
{
    private readonly HashSet<string> _alerted = [];
    private HashSet<string> _ipPorts = [];
    private HashSet<string> _ips = [];
    private DateTime _loaded = DateTime.MinValue;

    public int Indicators => _ipPorts.Count + _ips.Count;

    private void Reload()
    {
        if (DateTime.UtcNow - _loaded < TimeSpan.FromMinutes(10)) return;
        _ipPorts = rt.Db.Intel.Query(IndicatorType.IpPort, ValidationState.Validated).Select(i => i.Value).ToHashSet();
        _ips = rt.Db.Intel.Query(IndicatorType.Ip, ValidationState.Validated).Select(i => i.Value).ToHashSet();
        _loaded = DateTime.UtcNow;
    }

    public IReadOnlyList<(TcpConnection Conn, string Ioc)> Check()
    {
        Reload();
        var hits = new List<(TcpConnection, string)>();
        if (_ipPorts.Count + _ips.Count == 0) return hits;
        foreach (var c in Connections())
        {
            var ip = c.Remote.ToString();
            var key = $"{ip}:{c.RemotePort}";
            var ioc = _ipPorts.Contains(key) ? key : _ips.Contains(ip) ? ip : null;
            if (ioc is null) continue;
            hits.Add((c, ioc));
            if (!_alerted.Add($"{c.Pid}|{key}")) continue;
            string? image = null;
            try
            {
                using var p = Process.GetProcessById(c.Pid);
                image = p.MainModule?.FileName;
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception) { }
            if (image is not null) enqueueFile(image);
            var info = rt.Db.Intel.Find(_ipPorts.Contains(key) ? IndicatorType.IpPort : IndicatorType.Ip, ioc);
            bus.Publish(new ProtectionEvent
            {
                Kind = EventKind.Network,
                Severity = EventSeverity.Critical,
                Title = $"Conexión a servidor de control conocido ({info?.Family ?? "botnet"}): {key}",
                Detail = $"Proceso {c.Pid} {image}. Fuente del indicador: {info?.Source}. Confianza {info?.Confidence:P0}",
                Path = image,
                ProcessId = c.Pid,
                Action = "Alerta; ejecutable enviado a análisis",
            });
            rt.Log.Audit("C2_CONNECTION", $"pid={c.Pid} image=\"{image}\" remote={key} ioc={ioc}");
        }
        return hits;
    }

    /// <summary>Conexiones TCP IPv4 establecidas con el PID propietario.</summary>
    public static IReadOnlyList<TcpConnection> Connections()
    {
        var list = new List<TcpConnection>();
        var size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, 2 /*AF_INET*/, 5 /*TCP_TABLE_OWNER_PID_ALL*/, 0);
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buffer, ref size, false, 2, 5, 0) != 0) return list;
            var count = Marshal.ReadInt32(buffer);
            var rowPtr = buffer + 4;
            var rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();
            for (var i = 0; i < count; i++, rowPtr += rowSize)
            {
                var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                if (row.state != 5 /*ESTABLISHED*/) continue;
                var remote = new IPAddress(row.remoteAddr);
                if (IPAddress.IsLoopback(remote)) continue;
                var port = (ushort)IPAddress.NetworkToHostOrder((short)(row.remotePort & 0xFFFF));
                list.Add(new TcpConnection(remote, port, (int)row.owningPid));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
        return list;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint state, localAddr, localPort, remoteAddr, remotePort, owningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int dwOutBufLen, bool sort, int ipVersion, int tblClass, uint reserved);
}
