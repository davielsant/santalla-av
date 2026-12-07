using System.Buffers.Binary;
using System.Net.Sockets;
using System.Text;

namespace Santalla.Engine.ClamAv;

public sealed record ClamdScanResult(bool Infected, string? Signature, string? Error);

/// <summary>
/// Cliente del protocolo de clamd (TCP en localhost). ClamAV es GPLv2: se usa como proceso
/// independiente a través de su socket, nunca enlazado en este proceso (ver docs/ARCHITECTURE.md §8).
/// </summary>
public sealed class ClamdClient(string host, int port, TimeSpan timeout)
{
    private const int ChunkSize = 64 * 1024;

    public async Task<bool> PingAsync(CancellationToken ct = default)
    {
        try
        {
            return (await CommandAsync("zPING", ct)).Trim() == "PONG";
        }
        catch (Exception ex) when (ex is SocketException or IOException or TimeoutException or OperationCanceledException)
        {
            return false;
        }
    }

    /// <summary>Recarga las bases tras añadir o actualizar firmas ("RELOADING").</summary>
    public Task<string> ReloadAsync(CancellationToken ct = default) => CommandAsync("zRELOAD", ct);

    /// <summary>Ej.: "ClamAV 1.5.5/28204/Mon Dec  7 09:21:00 2026".</summary>
    public Task<string> VersionAsync(CancellationToken ct = default) => CommandAsync("zVERSION", ct);

    /// <summary>Envía el contenido con INSTREAM (no requiere que clamd tenga acceso a la ruta).</summary>
    public async Task<ClamdScanResult> ScanStreamAsync(Stream content, CancellationToken ct)
    {
        using var client = await ConnectAsync(ct);
        await using var ns = client.GetStream();
        await ns.WriteAsync(Encoding.ASCII.GetBytes("zINSTREAM\0"), ct);

        var buffer = new byte[ChunkSize + 4];
        int read;
        while ((read = await content.ReadAsync(buffer.AsMemory(4, ChunkSize), ct)) > 0)
        {
            BinaryPrimitives.WriteUInt32BigEndian(buffer, (uint)read);
            await ns.WriteAsync(buffer.AsMemory(0, read + 4), ct);
        }
        await ns.WriteAsync(new byte[4], ct);

        var reply = (await ReadReplyAsync(ns, ct)).Trim();
        return Parse(reply);
    }

    /// <summary>Formatos: "stream: OK", "stream: Firma FOUND", "INSTREAM size limit exceeded. ERROR".</summary>
    public static ClamdScanResult Parse(string reply)
    {
        var body = reply.StartsWith("stream:", StringComparison.Ordinal) ? reply[7..].Trim() : reply;
        if (body == "OK") return new ClamdScanResult(false, null, null);
        if (body.EndsWith(" FOUND", StringComparison.Ordinal)) return new ClamdScanResult(true, body[..^6].Trim(), null);
        return new ClamdScanResult(false, null, body);
    }

    private async Task<string> CommandAsync(string command, CancellationToken ct)
    {
        using var client = await ConnectAsync(ct);
        await using var ns = client.GetStream();
        await ns.WriteAsync(Encoding.ASCII.GetBytes(command + "\0"), ct);
        return (await ReadReplyAsync(ns, ct)).Trim();
    }

    private async Task<TcpClient> ConnectAsync(CancellationToken ct)
    {
        var client = new TcpClient { ReceiveTimeout = (int)timeout.TotalMilliseconds, SendTimeout = (int)timeout.TotalMilliseconds };
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(3));
        try
        {
            await client.ConnectAsync(host, port, cts.Token);
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private async Task<string> ReadReplyAsync(NetworkStream ns, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        var ms = new MemoryStream();
        var buf = new byte[1024];
        int n;
        while ((n = await ns.ReadAsync(buf, cts.Token)) > 0)
        {
            var zero = Array.IndexOf(buf, (byte)0, 0, n);
            ms.Write(buf, 0, zero < 0 ? n : zero);
            if (zero >= 0 || ms.Length > 64 * 1024) break;
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }
}
