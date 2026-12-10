using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Santalla.Core.Config;
using Santalla.Core.Models;
using Santalla.Host;

namespace Santalla.Protection;

/// <summary>
/// Canal local entre el servicio y la GUI/CLI (tubería con nombre, una petición JSON por línea).
/// El servicio es el único escritor de los datos protegidos: cada petición se atiende con la identidad del cliente
/// (obtenida de la tubería, no declarada por él). Las operaciones que debilitan la protección (exclusiones, lista
/// blanca, configuración, restaurar o borrar de la cuarentena, credenciales, paquetes) exigen un administrador con
/// token elevado. Los accesos a archivos se comprueban suplantando al cliente: nadie obtiene a través del servicio
/// información de archivos que no podría leer por sí mismo.
/// </summary>
public static class ProtectionIpc
{
    public const string PipeName = "SantallaAV.Protection";
    private const int MaxRequestChars = 64 * 1024;
    /// <summary>JSON compacto: el protocolo es de una línea por mensaje.</summary>
    private static readonly JsonSerializerOptions Json = new(SantallaSettings.JsonOptions) { WriteIndented = false };

    public sealed record Request(string Cmd, long Since = 0, string? Path = null)
    {
        public long Id { get; init; }
        public string? Arg { get; init; }
        public string? Value { get; init; }
        public bool Flag { get; init; }
        /// <summary>scan.start: reanalizar sin usar veredictos en caché.</summary>
        public bool NoCache { get; init; }
        public ScanKind? Kind { get; init; }
        public IReadOnlyList<string>? Paths { get; init; }
        public SettingsPatch? Patch { get; init; }
    }

    public sealed record Response(bool Ok, ProtectionStatus? Status = null, IReadOnlyList<ProtectionEvent>? Events = null, string? Message = null)
    {
        public long JobId { get; init; }
        public ScanJobStatus? Job { get; init; }
        public IReadOnlyList<QuarantineEntry>? Quarantine { get; init; }
        /// <summary>True si la orden se rechazó por falta de privilegios (la GUI ofrece reiniciarse como administrador).</summary>
        public bool NeedsElevation { get; init; }
    }

    /// <summary>Órdenes que solo puede ejecutar un administrador elevado (o SYSTEM).</summary>
    public static readonly HashSet<string> AdminCommands =
    [
        "quarantine.restore", "quarantine.delete", "whitelist.add", "whitelist.remove", "exclusion.add", "exclusion.remove",
        "settings.update", "secret.set", "secret.clear", "update.apply", "update.rollback", "incidents.close",
    ];

    public static async Task ServeAsync(ProtectionHost host, SantallaRuntime rt, CancellationToken ct, string pipeName = PipeName)
    {
        var jobs = new ScanJobManager();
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
                        var line = await ReadLineLimitedAsync(reader, ct);
                        if (line is null) return;
                        var req = JsonSerializer.Deserialize<Request>(line, Json);
                        if (req is null) return;
                        // La identidad se toma del token del cliente (requiere haber leído de la tubería antes).
                        WindowsIdentity? client = null;
                        server.RunAsClient(() => client = WindowsIdentity.GetCurrent());
                        Response resp;
                        using (var caller = new Caller(client!))
                            resp = await HandleAsync(req, caller, host, rt, jobs, ct);
                        var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(resp, Json) + "\n");
                        await server.WriteAsync(bytes, ct);
                        await server.FlushAsync(ct);
                    }
                    catch (Exception ex) when (ex is IOException or JsonException or OperationCanceledException or UnauthorizedAccessException)
                    {
                    }
                    catch (Exception ex)
                    {
                        rt.Log.Error("IPC: error atendiendo una petición", ex);
                    }
                }
            }, ct);
        }
    }

    private static async Task<string?> ReadLineLimitedAsync(StreamReader reader, CancellationToken ct)
    {
        var sb = new StringBuilder();
        var buf = new char[4096];
        while (sb.Length <= MaxRequestChars)
        {
            var n = await reader.ReadAsync(buf, ct);
            if (n == 0) return null;
            var nl = Array.IndexOf(buf, '\n', 0, n);
            if (nl >= 0) return sb.Append(buf, 0, nl).ToString();
            sb.Append(buf, 0, n);
        }
        return null;
    }

    /// <summary>Identidad del cliente de una petición, con comprobaciones de acceso hechas suplantándolo.</summary>
    public sealed class Caller : IDisposable
    {
        public WindowsIdentity Identity { get; }
        public bool IsAdmin { get; }
        public string Name { get; }

        public Caller(WindowsIdentity identity)
        {
            Identity = identity;
            IsAdmin = identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) == true
                      || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
            Name = identity.Name;
        }

        /// <summary>True si el cliente puede leer el archivo, o listar el directorio.</summary>
        public bool CanRead(string path)
        {
            if (IsAdmin) return true;
            try
            {
                return WindowsIdentity.RunImpersonated(Identity.AccessToken, () =>
                {
                    try
                    {
                        if (File.Exists(path))
                        {
                            using var _ = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                            return true;
                        }
                        if (Directory.Exists(path))
                        {
                            using var e = Directory.EnumerateFileSystemEntries(path).GetEnumerator();
                            e.MoveNext();
                            return true;
                        }
                        return false;
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
                });
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.ComponentModel.Win32Exception) { return false; }
        }

        /// <summary>Para rutas que pueden no existir ya (un archivo en cuarentena): se comprueba su carpeta.</summary>
        public bool CanSee(string? path) =>
            path is null || IsAdmin || CanRead(path) || (Path.GetDirectoryName(path) is { } dir && CanRead(dir));

        /// <summary>Copia de la identidad que sobrevive a la petición (análisis en segundo plano).</summary>
        public Caller Clone() => new(new WindowsIdentity(Identity.Token));

        public void Dispose() => Identity.Dispose();
    }

    private static async Task<Response> HandleAsync(Request req, Caller caller, ProtectionHost host, SantallaRuntime rt, ScanJobManager jobs, CancellationToken ct)
    {
        if (AdminCommands.Contains(req.Cmd) && !caller.IsAdmin)
        {
            rt.Log.Audit("IPC_DENIED", $"{req.Cmd} usuario={caller.Name}");
            return new Response(false, Message: "Esta acción requiere un administrador (ejecute Santalla AV como administrador).") { NeedsElevation = true };
        }
        if (AdminCommands.Contains(req.Cmd)) rt.Log.Audit("IPC_ADMIN", $"{req.Cmd} usuario={caller.Name}");

        static Response From(OpResult r) => new(r.Ok, Message: r.Message);
        switch (req.Cmd)
        {
            case "status":
                return new Response(true, host.Status());
            case "events":
                return new Response(true, Events: host.Events.Since(req.Since).Where(e => caller.CanSee(e.Path)).ToList());
            case "update":
                return From(await Operations.RunFeedsAsync(rt, req.Flag, ct));
            case "clamav.update":
                return From(await Operations.ClamAvUpdateAsync(rt, ct));
            case "update.check":
                return From(await Operations.CheckUpdatesAsync(rt, ct));
            case "scan" when req.Path is not null && File.Exists(req.Path) && caller.CanRead(req.Path):
                host.Enqueue(req.Path);
                return new Response(true, Message: "encolado");

            case "scan.start":
            {
                var kind = req.Kind ?? ScanKind.Custom;
                var paths = LocalBackend.ResolvePaths(kind, req.Paths);
                if (kind == ScanKind.Custom && (paths.Count == 0 || paths.Any(p => !Path.IsPathFullyQualified(p) || !caller.CanRead(p))))
                    return new Response(false, Message: "Ruta inexistente o sin permiso de lectura");
                var owner = caller.Clone();
                Func<string, bool>? include = owner.IsAdmin ? null : owner.CanRead;
                var id = jobs.Start(rt, kind, paths, req.Flag, include, owner, useCache: !req.NoCache);
                rt.Log.Info($"IPC: análisis {kind} solicitado por {caller.Name} (trabajo {id})");
                return new Response(true) { JobId = id };
            }
            case "scan.poll":
                return jobs.Poll(req.Id, (int)req.Since) is { } job ? new Response(true) { Job = job } : new Response(false, Message: "Trabajo inexistente");
            case "scan.cancel":
                jobs.Cancel(req.Id);
                return new Response(true);

            case "quarantine.list":
                return new Response(true) { Quarantine = rt.Quarantine.List().Where(q => caller.CanSee(q.OriginalPath)).ToList() };
            case "quarantine.verify":
                return From(Operations.Verify(rt));
            case "quarantine.isolate":
                return From(await IsolateAsync(req, caller, rt, ct));
            case "quarantine.restore":
                return From(Operations.Restore(rt, req.Id, req.Path, req.Flag));
            case "quarantine.delete":
                return From(Operations.Delete(rt, req.Id));
            case "whitelist.add" or "whitelist.remove":
                return From(Operations.Whitelist(rt, req.Arg ?? "", req.Value ?? "", req.Cmd == "whitelist.add"));
            case "exclusion.add" or "exclusion.remove":
                return From(Operations.Exclusion(rt, req.Path ?? "", req.Cmd == "exclusion.add"));
            case "settings.update" when req.Patch is not null:
                return From(Operations.UpdateSettings(rt, req.Patch));
            case "secret.set":
                return From(Operations.SetSecret(rt, req.Arg ?? "", req.Value));
            case "secret.clear":
                return From(Operations.SetSecret(rt, req.Arg ?? "", null));
            case "update.apply" when req.Path is not null:
                return From(await Operations.ApplyPackageAsync(rt, req.Path, ct));
            case "update.rollback":
                return From(Operations.Rollback(rt));
            case "incidents.close":
                return From(Operations.CloseAlerts(rt, caller.Name, req.Path));
            default:
                return new Response(false, Message: "orden no válida");
        }
    }

    /// <summary>
    /// Aislar es una acción de protección y la puede pedir cualquier usuario, pero solo para archivos que él puede leer
    /// y que el servicio vuelve a analizar y confirma como amenaza: así no sirve para borrar archivos arbitrarios.
    /// </summary>
    private static async Task<OpResult> IsolateAsync(Request req, Caller caller, SantallaRuntime rt, CancellationToken ct)
    {
        if (req.Path is not { } path || !Path.IsPathFullyQualified(path) || !File.Exists(path) || !caller.CanRead(path))
            return OpResult.Fail("Archivo inexistente o sin permiso de lectura");
        var summary = await rt.Scanner.ScanAsync(new Engine.ScanRequest { Kind = ScanKind.Custom, Paths = [path], UseReputation = false }, null, ct);
        var hit = summary.Detections.FirstOrDefault(d => d.Target.ContainerPath is null);
        if (hit is null && !caller.IsAdmin) return OpResult.Fail("El servicio no confirma el archivo como amenaza; solo un administrador puede aislarlo");
        var sha = hit?.Target.Hashes.Sha256 ?? Engine.Hashing.FileHasher.Compute(path).Sha256;
        if (hit?.QuarantineId is { } already) return OpResult.Done($"Ya estaba en cuarentena (#{already})");
        return Operations.Quarantine(rt, path, sha, $"Acción de {caller.Name}: {req.Value}", hit?.Assessment.ThreatName ?? req.Arg);
    }

    /// <summary>Usuarios autenticados pueden conectar; solo SYSTEM/Administradores administran la tubería.</summary>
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

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint serverProcessId);

    /// <summary>
    /// Cliente (GUI/CLI). Devuelve null si el servicio no está en ejecución. Con <paramref name="requireServer"/>, la
    /// petición solo se envía si quien atiende la tubería es el proceso del servicio SantallaAV: evita entregar
    /// credenciales a un proceso que haya ocupado el nombre de la tubería.
    /// </summary>
    public static async Task<Response?> SendAsync(Request request, TimeSpan timeout, CancellationToken ct = default, string pipeName = PipeName,
        Func<int, bool>? requireServer = null)
    {
        try
        {
            await using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation);
            await client.ConnectAsync((int)Math.Min(timeout.TotalMilliseconds, 2000), ct);
            if (requireServer is not null)
            {
                if (!GetNamedPipeServerProcessId(client.SafePipeHandle, out var pid) || !requireServer((int)pid))
                    return new Response(false, Message: "La tubería no la atiende el servicio Santalla AV: petición no enviada");
            }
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

/// <summary>Las operaciones las ejecuta el servicio SantallaAV a través de la tubería.</summary>
public sealed class ServiceBackend(string pipeName = ProtectionIpc.PipeName, bool verifyServer = true) : ISantallaBackend
{
    private static readonly TimeSpan Short = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan Long = TimeSpan.FromMinutes(30);

    public bool IsService => true;

    /// <summary>True si el servicio SantallaAV está registrado en este equipo.</summary>
    public static bool ServiceInstalled()
    {
        try
        {
            using var sc = new System.ServiceProcess.ServiceController("SantallaAV");
            _ = sc.Status;
            return true;
        }
        catch (InvalidOperationException) { return false; }
    }

    /// <summary>
    /// PID del proceso del servicio, para verificar quién atiende la tubería. Se consulta al gestor de servicios
    /// directamente (sin WMI, que puede faltar o fallar en sistemas antiguos).
    /// </summary>
    public static int? ServiceProcessId()
    {
        const uint ScManagerConnect = 0x0001, ServiceQueryStatus = 0x0004;
        var scm = OpenSCManagerW(null, null, ScManagerConnect);
        if (scm == IntPtr.Zero) return null;
        try
        {
            var svc = OpenServiceW(scm, "SantallaAV", ServiceQueryStatus);
            if (svc == IntPtr.Zero) return null;
            try
            {
                var buf = new byte[36]; // SERVICE_STATUS_PROCESS
                if (!QueryServiceStatusEx(svc, 0 /* SC_STATUS_PROCESS_INFO */, buf, buf.Length, out _)) return null;
                var pid = BitConverter.ToInt32(buf, 28);
                return pid == 0 ? null : pid;
            }
            finally { CloseServiceHandle(svc); }
        }
        finally { CloseServiceHandle(scm); }
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManagerW(string? machine, string? database, uint access);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenServiceW(IntPtr scm, string name, uint access);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatusEx(IntPtr service, int infoLevel, byte[] buffer, int size, out int needed);

    [DllImport("advapi32.dll")]
    private static extern bool CloseServiceHandle(IntPtr handle);

    private async Task<ProtectionIpc.Response> Send(ProtectionIpc.Request r, TimeSpan timeout)
    {
        Func<int, bool>? check = verifyServer ? pid => ServiceProcessId() == pid : null;
        return await ProtectionIpc.SendAsync(r, timeout, pipeName: pipeName, requireServer: check).ConfigureAwait(false)
               ?? new ProtectionIpc.Response(false, Message: "El servicio Santalla AV no responde");
    }

    private async Task<OpResult> Op(ProtectionIpc.Request r, TimeSpan? timeout = null)
    {
        var resp = await Send(r, timeout ?? Short).ConfigureAwait(false);
        return new OpResult(resp.Ok, resp.Message ?? (resp.Ok ? "Hecho" : "Error")) { NeedsElevation = resp.NeedsElevation };
    }

    public async Task<long> StartScanAsync(ScanKind kind, IReadOnlyList<string>? paths, bool useReputation, bool useCache = true)
    {
        var r = await Send(new("scan.start") { Kind = kind, Paths = paths, Flag = useReputation, NoCache = !useCache }, Short).ConfigureAwait(false);
        return r.Ok ? r.JobId : throw new InvalidOperationException(r.Message ?? "No se pudo iniciar el análisis");
    }

    public async Task<ScanJobStatus?> PollScanAsync(long jobId, int since) =>
        (await Send(new("scan.poll", since) { Id = jobId }, Short).ConfigureAwait(false)).Job;

    public Task CancelScanAsync(long jobId) => Send(new("scan.cancel") { Id = jobId }, Short);

    public Task<OpResult> QuarantineAsync(string path, string sha256, string reason, string? threatName) =>
        Op(new("quarantine.isolate", Path: path) { Value = reason, Arg = threatName }, Long);

    public async Task<IReadOnlyList<QuarantineEntry>> QuarantineListAsync() =>
        (await Send(new("quarantine.list"), Short).ConfigureAwait(false)).Quarantine ?? [];

    public Task<OpResult> RestoreAsync(long id, string? alternatePath, bool whitelist) =>
        Op(new("quarantine.restore", Path: alternatePath) { Id = id, Flag = whitelist });
    public Task<OpResult> DeleteQuarantineAsync(long id) => Op(new("quarantine.delete") { Id = id });
    public Task<OpResult> VerifyQuarantineAsync() => Op(new("quarantine.verify"), Long);
    public Task<OpResult> WhitelistAsync(string sha256, string reason, bool add) =>
        Op(new(add ? "whitelist.add" : "whitelist.remove") { Arg = sha256, Value = reason });
    public Task<OpResult> ExclusionAsync(string path, bool add) => Op(new(add ? "exclusion.add" : "exclusion.remove", Path: path));
    public Task<OpResult> UpdateSettingsAsync(SettingsPatch patch) => Op(new("settings.update") { Patch = patch });
    public Task<OpResult> SetSecretAsync(string name, string? value) =>
        Op(value is null ? new("secret.clear") { Arg = name } : new("secret.set") { Arg = name, Value = value });
    public Task<OpResult> RunFeedsAsync(bool force) => Op(new("update") { Flag = force }, Long);
    public Task<OpResult> ClamAvUpdateAsync() => Op(new("clamav.update"), Long);
    public Task<OpResult> CheckUpdatesAsync() => Op(new("update.check"), Long);
    public Task<OpResult> ApplyPackageAsync(string packagePath) => Op(new("update.apply", Path: packagePath), Long);
    public Task<OpResult> RollbackAsync() => Op(new("update.rollback"), Long);
    public Task<OpResult> CloseAlertsAsync(string? pathPrefix = null) => Op(new("incidents.close", Path: pathPrefix));
}
