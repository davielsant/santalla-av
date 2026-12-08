using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Santalla.Core.Config;
using Santalla.Host;

namespace Santalla.Protection;

/// <summary>
/// Canal local entre el servicio y la GUI (tubería con nombre, una petición JSON por línea).
/// Solo expone lecturas de estado/eventos y acciones inocuas (forzar actualización, analizar un archivo):
/// no permite desactivar la protección ni cambiar la configuración.
/// </summary>
public static class ProtectionIpc
{
    public const string PipeName = "SantallaAV.Protection";
    /// <summary>JSON compacto: el protocolo es de una línea por mensaje.</summary>
    private static readonly JsonSerializerOptions Json = new(SantallaSettings.JsonOptions) { WriteIndented = false };

    public sealed record Request(string Cmd, long Since = 0, string? Path = null);
    public sealed record Response(bool Ok, ProtectionStatus? Status = null, IReadOnlyList<ProtectionEvent>? Events = null, string? Message = null);

    public static async Task ServeAsync(ProtectionHost host, SantallaRuntime rt, CancellationToken ct, string pipeName = PipeName)
    {
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream server;
            try
            {
                server = CreateServer(pipeName);
                await server.WaitForConnectionAsync(ct);
            }
            catch (OperationCanceledException) { break; }
            _ = Task.Run(async () =>
            {
                await using (server)
                {
                    try
                    {
                        using var reader = new StreamReader(server, Encoding.UTF8, leaveOpen: true);
                        var line = await reader.ReadLineAsync(ct);
                        if (line is null || line.Length > 8192) return;
                        var req = JsonSerializer.Deserialize<Request>(line, Json);
                        var resp = req?.Cmd switch
                        {
                            "status" => new Response(true, host.Status()),
                            "events" => new Response(true, Events: host.Events.Since(req.Since)),
                            "update" => await RunFeedsAsync(rt, ct),
                            "scan" when req.Path is not null && File.Exists(req.Path) => Enqueue(host, req.Path),
                            _ => new Response(false, Message: "orden no válida"),
                        };
                        var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(resp, Json) + "\n");
                        await server.WriteAsync(bytes, ct);
                        await server.FlushAsync(ct);
                    }
                    catch (Exception ex) when (ex is IOException or JsonException or OperationCanceledException) { }
                }
            }, ct);
        }
    }

    private static Response Enqueue(ProtectionHost host, string path)
    {
        host.Enqueue(path);
        return new Response(true, Message: "encolado");
    }

    private static async Task<Response> RunFeedsAsync(SantallaRuntime rt, CancellationToken ct)
    {
        var r = await rt.Feeds.RunDueAsync(force: false, only: null, ct);
        return new Response(true, Message: r.Count == 0 ? "Todo al día" : string.Join("; ", r.Select(x => $"{x.Feed}: {(x.Result.Ok ? "ok" : x.Result.Message)}")));
    }

    /// <summary>Usuarios autenticados pueden consultar; solo SYSTEM/Administradores administran la tubería.</summary>
    private static NamedPipeServerStream CreateServer(string pipeName)
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        // El creador debe conservar control total o Windows deniega crear nuevas instancias de la tubería.
        using (var me = WindowsIdentity.GetCurrent())
            security.AddAccessRule(new PipeAccessRule(me.User!, PipeAccessRights.FullControl, AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(pipeName, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, security);
    }

    /// <summary>Cliente (GUI/CLI). Devuelve null si el servicio no está en ejecución.</summary>
    public static async Task<Response?> SendAsync(Request request, TimeSpan timeout, CancellationToken ct = default, string pipeName = PipeName)
    {
        try
        {
            await using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await client.ConnectAsync((int)Math.Min(timeout.TotalMilliseconds, 2000), ct);
            var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(request, Json) + "\n");
            await client.WriteAsync(bytes, ct);
            await client.FlushAsync(ct);
            using var reader = new StreamReader(client, Encoding.UTF8);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeout);
            var line = await reader.ReadLineAsync(cts.Token);
            return line is null ? null : JsonSerializer.Deserialize<Response>(line, Json);
        }
        catch (Exception ex) when (ex is TimeoutException or IOException or OperationCanceledException or JsonException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
