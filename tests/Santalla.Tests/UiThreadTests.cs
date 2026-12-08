using System.Net;
using System.Net.Sockets;
using System.Text;
using Santalla.Core.Config;
using Santalla.Engine.ClamAv;

namespace Santalla.Tests;

/// <summary>
/// Regresión del congelamiento de la GUI: el panel principal sondeaba clamd de forma síncrona desde el hilo de
/// interfaz. Este contexto imita al de WPF bloqueado (acepta continuaciones pero nunca las ejecuta).
/// </summary>
public class UiThreadTests
{
    private sealed class BlockedUiContext : SynchronizationContext
    {
        public int Posted;
        public override void Post(SendOrPostCallback d, object? state) => Interlocked.Increment(ref Posted);
    }

    [Fact]
    public async Task ClamAv_probe_does_not_deadlock_on_a_ui_synchronization_context()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var server = Task.Run(async () =>
        {
            for (var i = 0; i < 2; i++)   // zPING y zVERSION
            {
                using var c = await listener.AcceptTcpClientAsync();
                var ns = c.GetStream();
                var buf = new byte[64];
                var n = await ns.ReadAsync(buf);
                var cmd = Encoding.ASCII.GetString(buf, 0, n).TrimEnd('\0');
                await ns.WriteAsync(Encoding.ASCII.GetBytes((cmd == "zPING" ? "PONG" : "ClamAV 1.5.5/28205/x") + "\0"));
            }
        });

        var engine = new ClamAvEngine(new ClamAvSettings { Port = port, Host = "127.0.0.1" });
        var done = new TaskCompletionSource<bool>();
        var thread = new Thread(() =>
        {
            SynchronizationContext.SetSynchronizationContext(new BlockedUiContext());
            engine.Probe(force: true);
            done.SetResult(engine.IsAvailable);
        }) { IsBackground = true };
        thread.Start();

        var finished = await Task.WhenAny(done.Task, Task.Delay(TimeSpan.FromSeconds(10)));
        Assert.Same(done.Task, finished);
        Assert.True(await done.Task);
        await server;
    }
}
