using System.Text.Json;
using Santalla.Core;
using Santalla.Core.Config;
using Santalla.Core.Models;
using Santalla.Engine;
using Santalla.Engine.Hashing;
using Santalla.Host;
using Santalla.Intel.Secrets;
using Santalla.Intel.VirusTotal;

namespace Santalla.Cli;

public sealed class Commands(SantallaRuntime rt, Protection.ISantallaBackend backend, CliArgs cli, CancellationToken ct)
{
    public const string Help = """
        Santalla AV — antivirus para Windows (CLI)

        Uso: santalla <comando> [opciones]        (--home <dir> usa otro directorio de datos)
        Con el servicio instalado, los cambios los ejecuta el servicio; los que debilitan la protección
        (exclusiones, lista blanca, configuración, restaurar/eliminar de la cuarentena, claves) requieren
        una consola de administrador.

        Análisis
          status                               Estado de protección, motores e inteligencia
          scan [rutas…] [--quick|--full]       Analiza (por defecto: análisis rápido)
               [--no-reputation] [--no-cache] [--quarantine] [--json] [--all]
          history | incidents                  Historial de análisis / incidentes
          incidents close [--path <prefijo>]   Marca como revisadas las alertas abiertas (administrador)
          verify                               Integridad del programa (manifest.json) y de las bases
          stats [--days N]                     Detecciones y falsos positivos por motor/fuente
          yara check                           Compila el conjunto YARA activo

        Cuarentena y listas
          quarantine list [--all] | verify
          quarantine restore <id> [--to <ruta>] [--whitelist]
          quarantine delete <id> --yes         Eliminación definitiva (irreversible)
          whitelist add <sha256|archivo> [--reason t] | remove <sha256> | list
          blacklist add <sha256|archivo> --threat <nombre> [--reason t]

        Protección en tiempo real (Fase 2)
          protect                              Ejecuta la protección en primer plano (Ctrl+C para salir)
          service status                       Estado del servicio SantallaAV (si está instalado)
          service events                       Últimos eventos del servicio
          correlate                            Correlación de incidentes, familias, procesos y C2

        Fuentes de firmas de este equipo (modelo por equipo, gratuitas)
          feeds status                         Estado y próxima ejecución de cada fuente
          feeds update [--force] [--only a,b]  ClamAV, ClamAV-NoOficial, VirusShare, LOLDrivers, abuse.ch…

        Inteligencia externa
          vt set-key | clear-key | enable | disable | status
          vt lookup <sha256|archivo>           Consulta por hash (no envía el archivo)
          vt submit <archivo> --confirm        Envío explícito, sujeto a la política
          vt pending [--max n]                 Procesa la cola de consultas pendientes
          abusech set-key | clear-key          Auth-Key gratuita de abuse.ch de este equipo
          clamav update [--force] | start | status

        Threat Intelligence Manager (equipo editor/laboratorio)
          intel status | fetch [--sources a,b] | promote | validate-yara [--limit n]
          intel rules [--state Proposed|Validated|Approved|Rejected]
          intel approve <id…>|--all-validated --by <nombre> | reject <id…>
          intel keygen [--force] | package --out <dir> [--publish <canal>] | endpoints
          intel propose-rule <carpeta-muestras> [--name familia]   Propone una regla YARA (estado Proposed)
          intel ioc search <valor> | intel ioc fp <tipo> <valor>

        Actualizaciones (cliente)
          update trust <clave-publica.pem> | channel <carpeta|url>
          update check | apply <paquete.zip> | rollback | history
        """;

    /// <summary>Escribe el resultado de una operación; con el servicio, indica si hace falta un administrador.</summary>
    private static int Print(Protection.OpResult r)
    {
        (r.Ok ? Console.Out : Console.Error).WriteLine(r.Message);
        if (r.NeedsElevation) Console.Error.WriteLine("Ejecute la consola como administrador.");
        return r.Ok ? 0 : 1;
    }

    /// <summary>Operaciones que solo existen sin servicio (en modo cliente no se escriben los datos protegidos).</summary>
    private int StandaloneOnly(string what)
    {
        Console.Error.WriteLine($"{what}: no disponible con el servicio instalado (los datos protegidos solo los modifica el servicio). " +
                                "Use --home <dir> para un directorio de laboratorio.");
        return 1;
    }

    public static int Unknown(string command)
    {
        Console.Error.WriteLine($"Comando desconocido: {command}. Use 'santalla help'.");
        return 2;
    }

    // ---------------- status ----------------

    public async Task<int> StatusAsync()
    {
        rt.ClamAv.Probe(force: true);
        if (!rt.ReadOnly) await rt.Yara.EnsureCompiledAsync(ct);
        var d = rt.Dashboard();
        var vt = rt.VirusTotal.Status();
        Console.WriteLine($"Santalla AV {typeof(Commands).Assembly.GetName().Version?.ToString(3)}  ·  datos: {rt.Paths.Root}  ·  modo: {rt.Mode}  ·  perfil de uso: {rt.Settings.Licensing.Profile}");
        var svc = await Protection.ProtectionIpc.SendAsync(new("status"), TimeSpan.FromSeconds(2), ct);
        Console.WriteLine(svc?.Status is { Running: true } s
            ? $"Protección en tiempo real: ACTIVA ({s.Host}, {s.WatchedRoots} raíces, {s.FilesScanned:N0} analizados, {s.Threats} amenazas)"
            : "Protección en tiempo real: DESACTIVADA (servicio no instalado o detenido; 'santalla protect' para una sesión)");
        Console.WriteLine();
        Console.WriteLine("Motores:");
        foreach (var e in rt.Scanner.Engines)
            Console.WriteLine($"  {(e.IsAvailable ? "✔" : "✘")} {e.Name,-18} {(e.IsAvailable ? e.ContentVersion : "no disponible")}");
        Console.WriteLine();
        Console.WriteLine("Inteligencia:");
        Console.WriteLine($"  Firmas de hash Santalla:   {d.HashSignatures:N0}  (paquete {d.SignaturePackageVersion})");
        Console.WriteLine($"  Firmas ClamAV:             {d.ClamAvSignatures:N0}  (no oficiales {d.ClamAvUnofficialSignatures:N0}; {d.ClamAvVersion ?? "sin bases"})");
        Console.WriteLine($"  Hashes masivos:            {d.BulkHashes:N0}  (VirusShare)");
        Console.WriteLine($"  TOTAL firmas locales:      {d.TotalSignatures:N0}");
        Console.WriteLine($"  Reglas YARA activas:       {d.ActiveYaraRules}  (unidades compiladas: {rt.Yara.LoadedRuleUnits}; propuestas: {d.ProposedYaraRules})");
        Console.WriteLine($"  Reglas heurísticas:        {d.BehaviorRules}");
        Console.WriteLine($"  IOC:                       {d.Indicators:N0}");
        Console.WriteLine($"  VirusTotal:                {(vt.Enabled ? "activado" : "desactivado")}, clave {vt.MaskedKey}, uso hoy {vt.UsedToday}/{vt.DailyQuota}, pendientes {vt.Pending}");
        Console.WriteLine($"  Cuarentena:                {(await backend.QuarantineListAsync()).Count} elementos visibles para este usuario");
        var last = rt.Db.Operational.ScanHistory(1).FirstOrDefault();
        Console.WriteLine($"  Último análisis:           {(last is null ? "nunca" : $"#{last.Id} {last.Kind} {last.Started.ToLocalTime():g}: {last.Files} archivos, {last.Detections} detecciones")}");
        return 0;
    }

    // ---------------- scan ----------------

    public async Task<int> ScanAsync()
    {
        var paths = cli.Positional.Skip(1).Select(Path.GetFullPath).ToList();
        var kind = cli.Has("full") ? ScanKind.Full : paths.Count > 0 ? ScanKind.Custom : ScanKind.Quick;
        if (!rt.ReadOnly && rt.Settings.ClamAv.Enabled && rt.ClamAvManager.IsInstalled)
        {
            Console.Error.WriteLine("Comprobando clamd…");
            await rt.ClamAvManager.EnsureDaemonAsync(rt.ClamAv.Client, ct);
            rt.ClamAv.Probe(force: true);
        }
        var json = cli.Has("json");
        var results = new List<ScanResult>();
        // Con el servicio, el análisis lo ejecuta el servicio (solo sobre archivos que este usuario puede leer).
        var job = await backend.StartScanAsync(kind, kind == ScanKind.Custom ? paths : null, !cli.Has("no-reputation"), useCache: !cli.Has("no-cache"));
        using var reg = ct.Register(() => backend.CancelScanAsync(job));
        Protection.ScanJobStatus s;
        var index = 0;
        while (true)
        {
            s = await backend.PollScanAsync(job, index) ?? throw new InvalidOperationException("El análisis dejó de responder");
            foreach (var r in s.Results)
            {
                results.Add(r);
                if (!json && r.Assessment.Verdict >= Verdict.Suspicious) PrintResult(r);
            }
            index = s.NextIndex;
            if (!json) Console.Error.Write($"\r  {s.FilesScanned} archivos, {s.Detections} detecciones   ");
            if (s.Done) break;
            if (s.Results.Count == 0) await Task.Delay(500, CancellationToken.None);
        }
        if (s.Error is not null) throw new InvalidOperationException("El análisis falló: " + s.Error);
        var sum = s.Summary!;
        if (!json) Console.Error.WriteLine();

        if (cli.Has("quarantine"))
            foreach (var r in results.Where(r => r.Assessment.Verdict == Verdict.Malicious && r.QuarantineId is null && r.Target.ContainerPath is null))
            {
                var q = await backend.QuarantineAsync(r.Target.PhysicalPath, r.Target.Hashes.Sha256, "CLI --quarantine", r.Assessment.ThreatName);
                if (q.Ok) r.QuarantineId = -1;
                if (!json) Console.WriteLine($"  {(q.Ok ? "⇒ cuarentena" : "✘ no aislado")}: {r.Target.LogicalPath} {(q.Ok ? "" : q.Message)}");
            }

        if (json)
        {
            var output = new
            {
                JobId = job, Kind = kind, sum.Files, sum.Errors, sum.Unknown, sum.Cancelled,
                Results = results.Select(r => new
                {
                    Path = r.Target.LogicalPath, r.Target.Hashes.Sha256, Verdict = r.Assessment.Verdict.ToString(), r.Assessment.Score,
                    r.Assessment.ThreatName, r.Assessment.Explanation, Action = r.ActionTaken.ToString(), r.QuarantineId, r.FromCache,
                    Findings = r.Assessment.Findings.Select(f => new { f.Engine, Category = f.Category.ToString(), f.RuleId, f.Weight, f.ThreatName }),
                }),
            };
            Console.WriteLine(JsonSerializer.Serialize(output, SantallaSettings.JsonOptions));
        }
        else
        {
            Console.WriteLine();
            Console.WriteLine($"Análisis {kind}{(sum.Cancelled ? " CANCELADO" : "")}{(backend.IsService ? " (ejecutado por el servicio)" : "")}: {sum.Files} archivos en {sum.Seconds:F1} s");
            Console.WriteLine($"  Maliciosos: {sum.Malicious}  Sospechosos: {sum.Suspicious}  Desconocidos: {sum.Unknown}  Errores de lectura: {sum.Errors}");
            if (results.Any(r => r.Assessment.Verdict == Verdict.Malicious && r.QuarantineId is null))
                Console.WriteLine("  Para aislar las amenazas use --quarantine o la interfaz gráfica.");
        }
        return sum.Malicious > 0 ? 3 : 0;
    }

    private static void PrintResult(ScanResult r)
    {
        var a = r.Assessment;
        var color = a.Verdict switch
        {
            Verdict.Malicious => ConsoleColor.Red,
            Verdict.Suspicious => ConsoleColor.Yellow,
            Verdict.Unknown => ConsoleColor.DarkGray,
            _ => ConsoleColor.Green,
        };
        Console.Error.Write("\r");
        Console.ForegroundColor = color;
        Console.Write($"[{Label(a.Verdict)} {a.Score,3}] ");
        Console.ResetColor();
        Console.WriteLine($"{r.Target.LogicalPath}{(a.ThreatName is null ? "" : $"  →  {a.ThreatName}")}{(r.FromCache ? " (caché)" : "")}");
        foreach (var e in a.Explanation) Console.WriteLine($"        · {e}");
        if (a.Verdict >= Verdict.Suspicious) Console.WriteLine($"        Gravedad: {a.Severity} · Acción recomendada: {a.RecommendedAction}");
        if (r.QuarantineId is { } q) Console.WriteLine($"        ⇒ en cuarentena (id {q})");
    }

    public static string Label(Verdict v) => v switch
    {
        Verdict.Malicious => "MALICIOSO",
        Verdict.Suspicious => "SOSPECHOSO",
        Verdict.Safe => "SEGURO",
        _ => "DESCONOCIDO",
    };

    // ---------------- quarantine ----------------

    public async Task<int> QuarantineAsync()
    {
        switch (cli.At(1))
        {
            case "list" or null:
                IReadOnlyList<QuarantineEntry> items = cli.Has("all") && !rt.ReadOnly ? rt.Db.Operational.ListQuarantine(true) : await backend.QuarantineListAsync();
                if (items.Count == 0) Console.WriteLine("La cuarentena está vacía.");
                foreach (var q in items)
                    Console.WriteLine($"{q.Id,4}  {q.State,-11} {q.QuarantinedAt.ToLocalTime():g}  {q.ThreatName ?? "-",-30} {q.OriginalPath}\n      sha256 {q.Sha256}  motivo: {q.Reason}");
                return 0;
            case "restore":
                var restore = await backend.RestoreAsync(long.Parse(cli.At(2) ?? throw new ArgumentException("Falta el id")), cli.Opt("to"), cli.Has("whitelist"));
                if (restore.Ok) Console.WriteLine($"Restaurado en {restore.Message}." + (cli.Has("whitelist") ? " Añadido a la lista blanca." : " Use --whitelist si es un falso positivo."));
                return restore.Ok ? 0 : Print(restore);
            case "delete":
                if (!cli.Has("yes")) throw new ArgumentException("La eliminación es irreversible: repita el comando con --yes");
                return Print(await backend.DeleteQuarantineAsync(long.Parse(cli.At(2) ?? throw new ArgumentException("Falta el id"))));
            case "verify":
                var v = await backend.VerifyQuarantineAsync();
                Console.WriteLine(v.Message);
                return v.Ok ? 0 : 4;
            default:
                return Unknown("quarantine " + cli.At(1));
        }
    }

    // ---------------- listas ----------------

    private static string HashArg(string? arg)
    {
        if (arg is null) throw new ArgumentException("Falta el SHA-256 o la ruta del archivo");
        if (File.Exists(arg)) return FileHasher.Compute(arg).Sha256;
        return Validation.NormalizeSha256(arg) ?? throw new ArgumentException("SHA-256 inválido");
    }

    public async Task<int> WhitelistAsync()
    {
        switch (cli.At(1))
        {
            case "add":
                return Print(await backend.WhitelistAsync(HashArg(cli.At(2)), cli.Opt("reason") ?? "añadido por el usuario", add: true));
            case "remove":
                return Print(await backend.WhitelistAsync(HashArg(cli.At(2)), "retirado por el usuario", add: false));
            default:
                foreach (var (sha, reason, at) in rt.Db.Operational.Whitelist()) Console.WriteLine($"{sha}  {at.ToLocalTime():g}  {reason}");
                return 0;
        }
    }

    public int Blacklist()
    {
        if (cli.At(1) != "add") return Unknown("blacklist " + cli.At(1));
        if (rt.ReadOnly) return StandaloneOnly("blacklist add");
        var h = HashArg(cli.At(2));
        rt.Db.Operational.AddBlacklist(h, cli.Opt("threat") ?? "Blacklisted.User", cli.Opt("reason") ?? "añadido por el usuario");
        rt.Log.Audit("BLACKLIST_ADD", h);
        Console.WriteLine($"Añadido a la lista negra: {h}");
        return 0;
    }

    // ---------------- VirusTotal ----------------

    public async Task<int> VirusTotalAsync()
    {
        switch (cli.At(1))
        {
            case "set-key":
                Console.Error.Write("API key de VirusTotal (no se mostrará): ");
                var key = ReadSecret();
                if (key.Length < 32 || key.Any(c => !char.IsLetterOrDigit(c))) throw new ArgumentException("Formato de API key no válido");
                Console.Error.WriteLine();
                var set = await backend.SetSecretAsync(SecretStore.VirusTotalKey, key);
                if (set.Ok) Console.WriteLine("Recuerde: la API pública es solo para uso personal no comercial; en el perfil comercial no se usa (docs/COMMERCIAL_FEEDS.md).");
                return Print(set);
            case "clear-key":
                return Print(await backend.SetSecretAsync(SecretStore.VirusTotalKey, null));
            case "enable" or "disable":
                return Print(await backend.UpdateSettingsAsync(new Protection.SettingsPatch { VirusTotalEnabled = cli.At(1) == "enable" }));
            case "lookup" or "submit" or "pending" when rt.ReadOnly:
                return StandaloneOnly("vt " + cli.At(1) + " (con el servicio, VirusTotal se consulta durante los análisis)");
            case "lookup":
                var sha = HashArg(cli.At(2));
                var rep = await rt.VirusTotal.LookupHashAsync(sha, ct);
                if (rep is null) { Console.WriteLine("Sin resultado (VT no configurado, sin cuota o sin red; consulta encolada si procede)."); return 1; }
                Console.WriteLine(rep.Found
                    ? $"{rep.Sha256}\n  {rep.FileName} · {rep.FileType} · {rep.Size} bytes\n  Detecciones: {rep.Malicious} maliciosos, {rep.Suspicious} sospechosos, {rep.Undetected} sin detección, {rep.Harmless} inofensivo\n  Clasificación: {rep.ThreatLabel ?? "-"}  Reputación: {rep.Reputation}\n  Último análisis: {rep.LastAnalysisDate:u}  Primera vez: {rep.FirstSubmissionDate:u}  (consultado {rep.RetrievedAt:u})"
                    : $"{sha}: desconocido para VirusTotal (esto NO implica que sea seguro).");
                foreach (var (eng, res) in rep.EngineDetections.Take(15)) Console.WriteLine($"    {eng}: {res}");
                return 0;
            case "submit":
                var path = cli.At(2) ?? throw new ArgumentException("Falta el archivo");
                var refusal = SubmissionGuard.Check(path, rt.Settings.VirusTotal.Submission, cli.Has("confirm"));
                if (refusal is not null) { Console.Error.WriteLine("Envío rechazado: " + refusal); return 1; }
                if (!rt.VirusTotal.IsConfigured) throw new InvalidOperationException("VirusTotal no está configurado");
                var id = await rt.VirusTotal.Client.UploadAsync(path, ct);
                rt.Log.Audit("VT_SUBMIT", $"path=\"{path}\" analysis={id}");
                Console.WriteLine($"Enviado. Id de análisis: {id}");
                return 0;
            case "pending":
                var n = await rt.VirusTotal.ProcessPendingAsync(cli.Int("max", 20), ct);
                Console.WriteLine($"{n} consultas pendientes resueltas; quedan {rt.VirusTotal.Status().Pending}.");
                return 0;
            default:
                var s = rt.VirusTotal.Status();
                Console.WriteLine($"VirusTotal: {(s.Enabled ? "activado" : "desactivado")} · clave {s.MaskedKey} · hoy {s.UsedToday}/{s.DailyQuota} · pendientes {s.Pending}{(s.LastError is null ? "" : " · último error: " + s.LastError)}");
                return 0;
        }
    }

    public async Task<int> AbuseChAsync()
    {
        switch (cli.At(1))
        {
            case "set-key":
                Console.Error.Write("Auth-Key de abuse.ch (no se mostrará): ");
                var key = ReadSecret();
                Console.Error.WriteLine();
                if (key.Length < 16) throw new ArgumentException("Auth-Key no válida");
                return Print(await backend.SetSecretAsync(SecretStore.AbuseChKey, key));
            case "clear-key":
                return Print(await backend.SetSecretAsync(SecretStore.AbuseChKey, null));
            default:
                Console.WriteLine($"abuse.ch: Auth-Key {(rt.Secrets.Has(SecretStore.AbuseChKey) ? "configurada" : "no configurada o no legible por este usuario")}. " +
                                  $"MalwareBazaar, ThreatFox y URLhaus: {(rt.Settings.AbuseCh.CommercialFeedsBlocked ? "no permitidas en el perfil comercial" : "se activan con la clave")}");
                return 0;
        }
    }

    private static string ReadSecret()
    {
        if (Console.IsInputRedirected) return (Console.In.ReadLine() ?? "").Trim();
        var sb = new System.Text.StringBuilder();
        while (true)
        {
            var k = Console.ReadKey(intercept: true);
            if (k.Key == ConsoleKey.Enter) break;
            if (k.Key == ConsoleKey.Backspace && sb.Length > 0) sb.Length--;
            else if (!char.IsControl(k.KeyChar)) sb.Append(k.KeyChar);
        }
        return sb.ToString().Trim();
    }

    // ---------------- ClamAV ----------------

    public async Task<int> ClamAvAsync()
    {
        switch (cli.At(1))
        {
            case "update":
                return Print(await backend.ClamAvUpdateAsync());
            case "start" when rt.ReadOnly:
                return StandaloneOnly("clamav start (clamd lo gestiona el servicio)");
            case "start":
                var started = await rt.ClamAvManager.EnsureDaemonAsync(rt.ClamAv.Client, ct);
                Console.WriteLine(started ? "clamd en ejecución." : "No se pudo iniciar clamd (ver registros).");
                return started ? 0 : 1;
            default:
                rt.ClamAv.Probe(force: true);
                Console.WriteLine($"clamd: {(rt.ClamAv.IsAvailable ? "en ejecución " + rt.ClamAv.ContentVersion : "no disponible")}");
                Console.WriteLine($"Binarios: {rt.ClamAvManager.ClamdExe ?? "no encontrados"}");
                foreach (var d in rt.ClamAvManager.ReadDatabases())
                    Console.WriteLine($"  {d.Name,-14} versión {d.Version,-7} {d.Signatures,10:N0} firmas  ({d.BuildTime:u})");
                return 0;
        }
    }

    // ---------------- Protección ----------------

    public async Task<int> ProtectAsync()
    {
        // Dos protecciones a la vez duplicarían análisis y competirían por la tubería de estado.
        if (await Protection.ProtectionIpc.SendAsync(new("status"), TimeSpan.FromSeconds(2), ct) is { Status.Running: true } running)
        {
            Console.WriteLine($"La protección ya está activa ({running.Status!.Host}). Use 'santalla service status'.");
            return 0;
        }
        await using var host = new Protection.ProtectionHost(rt, "consola");
        host.Events.Published += e =>
        {
            Console.ForegroundColor = e.Severity switch
            {
                Protection.EventSeverity.Critical => ConsoleColor.Red,
                Protection.EventSeverity.Threat => ConsoleColor.Red,
                Protection.EventSeverity.Warning => ConsoleColor.Yellow,
                _ => ConsoleColor.Gray,
            };
            Console.WriteLine($"{e.At.ToLocalTime():HH:mm:ss} [{e.Severity}] {e.Title}");
            Console.ResetColor();
            if (e.Path is not null) Console.WriteLine($"         {e.Path}");
            if (e.Detail is not null) Console.WriteLine($"         {Core.Validation.Clip(e.Detail, 300)}");
            if (e.Action is not null) Console.WriteLine($"         ⇒ {e.Action}");
        };
        await host.StartAsync(ct);
        var s = host.Status();
        Console.WriteLine($"Protección activa: {s.WatchedRoots} raíces vigiladas · procesos: {s.ProcessMonitorMode} · señuelos: {s.Canaries} · Ctrl+C para detener");
        foreach (var w in s.Warnings) Console.WriteLine("  ! " + w);
        try { await Protection.ProtectionIpc.ServeAsync(host, rt, ct); }
        catch (OperationCanceledException) { }
        var end = host.Status();
        Console.WriteLine($"Detenida. Archivos analizados: {end.FilesScanned}, amenazas: {end.Threats}");
        return 0;
    }

    public async Task<int> ServiceAsync()
    {
        var events = cli.At(1) == "events";
        var r = await Protection.ProtectionIpc.SendAsync(new Protection.ProtectionIpc.Request(events ? "events" : "status"), TimeSpan.FromSeconds(5), ct);
        if (r is null)
        {
            Console.WriteLine("El servicio SantallaAV no responde (no instalado o detenido). Use 'santalla protect' o el instalador.");
            return 1;
        }
        if (events)
        {
            foreach (var e in r.Events ?? []) Console.WriteLine($"{e.At.ToLocalTime():g} [{e.Severity}] {e.Title} {e.Path} {e.Action}");
            return 0;
        }
        var s = r.Status!;
        Console.WriteLine($"Servicio: {(s.Running ? "protección activa" : s.Starting ? "INICIÁNDOSE (aún no protege)" : "detenida")} desde {s.StartedAt?.ToLocalTime():g} · raíces {s.WatchedRoots} · procesos: {s.ProcessMonitorMode}");
        Console.WriteLine($"Persistencia {s.PersistenceMonitor} · Manipulación {s.TamperMonitor} · Ransomware {s.RansomwareGuard} ({s.Canaries} señuelos) · Red {s.NetworkMonitor}");
        Console.WriteLine($"Analizados {s.FilesScanned:N0} · amenazas {s.Threats} · cola {s.QueueLength}");
        foreach (var w in s.Warnings) Console.WriteLine("  ! " + w);
        return 0;
    }

    public int Correlate()
    {
        var report = CorrelationReport.Build(rt);
        foreach (var line in report) Console.WriteLine(line);
        return 0;
    }

    // ---------------- Fuentes ----------------

    public async Task<int> FeedsAsync()
    {
        if (cli.At(1) == "update")
        {
            if (rt.ReadOnly) return Print(await backend.RunFeedsAsync(cli.Has("force")));
            var only = cli.Opt("only")?.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
            var results = await rt.Feeds.RunDueAsync(cli.Has("force"), only, ct);
            if (results.Count == 0) Console.WriteLine("Ninguna fuente vencida (use --force para forzar).");
            foreach (var (name, r) in results) Console.WriteLine($"{(r.Ok ? "✔" : "✘")} {name,-18} {r.Message}");
            return results.All(r => r.Result.Ok) ? 0 : 1;
        }
        foreach (var f in rt.Feeds.Status())
            Console.WriteLine($"{(f.Enabled ? (f.LastOk == false ? "✘" : "✔") : "·")} {f.Name,-18} cada {f.Interval.TotalHours,4:0.##} h  última: {f.LastRun?.ToLocalTime().ToString("g") ?? "nunca",-17} {(f.Enabled ? "" : "(desactivada / sin clave)")} {Core.Validation.Clip(f.LastMessage, 140)}");
        var d = rt.Dashboard();
        Console.WriteLine();
        Console.WriteLine($"Firmas disponibles localmente: {d.TotalSignatures:N0}  (ClamAV oficiales {d.ClamAvSignatures - d.ClamAvUnofficialSignatures:N0} · ClamAV no oficiales {d.ClamAvUnofficialSignatures:N0} · hashes masivos {d.BulkHashes:N0} · hashes Santalla {d.HashSignatures:N0} · YARA {d.ActiveYaraRules:N0})");
        return 0;
    }

    // ---------------- YARA ----------------

    public async Task<int> YaraAsync()
    {
        if (rt.ReadOnly) return StandaloneOnly("yara check (las reglas las compila el servicio)");
        var compiled = await rt.Yara.EnsureCompiledAsync(ct);
        Console.WriteLine(compiled is null ? "No hay conjunto YARA compilado." : $"Conjunto YARA compilado: {rt.Yara.LoadedRuleUnits} unidades → {compiled}");
        foreach (var r in rt.Yara.RejectedUnits) Console.WriteLine("  rechazada: " + r);
        return compiled is null ? 1 : 0;
    }

    // ---------------- actualizaciones ----------------

    public async Task<int> UpdateAsync()
    {
        switch (cli.At(1))
        {
            case "trust":
                var pem = File.ReadAllText(cli.At(2) ?? throw new ArgumentException("Falta la ruta de la clave pública"));
                return Print(await backend.UpdateSettingsAsync(new Protection.SettingsPatch { UpdatePublicKeyPem = pem }));
            case "channel":
                return Print(await backend.UpdateSettingsAsync(new Protection.SettingsPatch { UpdateChannel = cli.At(2) ?? throw new ArgumentException("Falta el canal") }));
            case "check":
                return Print(await backend.CheckUpdatesAsync());
            case "apply" when cli.Has("allow-older"):
                if (rt.ReadOnly) return StandaloneOnly("update apply --allow-older");
                var a = await rt.Updater.ApplyPackageAsync(cli.At(2) ?? throw new ArgumentException("Falta el paquete"), true, ct);
                Console.WriteLine(a.Message);
                return a.Success ? 0 : 1;
            case "apply":
                return Print(await backend.ApplyPackageAsync(Path.GetFullPath(cli.At(2) ?? throw new ArgumentException("Falta el paquete"))));
            case "rollback":
                return Print(await backend.RollbackAsync());
            default:
                Console.WriteLine($"Versión de inteligencia instalada: {rt.Updater.InstalledVersion}");
                foreach (var h in rt.Db.Operational.UpdateHistory(20))
                    Console.WriteLine($"  {h.At.ToLocalTime():g}  {h.Kind,-8} {h.From} → {h.To}  {h.Result}  {h.Details}");
                return 0;
        }
    }

    /// <summary>Integridad del programa (manifest.json) y de las bases.</summary>
    public int Verify()
    {
        var m = Integrity.ReadManifest(AppContext.BaseDirectory);
        Console.WriteLine(m is null ? "Sin manifest.json (compilación de desarrollo): solo se comprueban las bases." : $"Programa {m.Product} {m.Version}: {m.Files.Count} archivos en el manifiesto");
        var problems = Integrity.Check(rt);
        foreach (var p in problems) Console.WriteLine("  ✘ " + p);
        Console.WriteLine(problems.Count == 0 ? "Integridad correcta." : $"{problems.Count} problema(s) de integridad. Repare con install.ps1 -Repair.");
        return problems.Count == 0 ? 0 : 4;
    }

    /// <summary>Efectividad observada por fuente (detecciones y falsos positivos marcados por el usuario).</summary>
    public int Stats()
    {
        var days = cli.Int("days", 90);
        var stats = rt.Db.Operational.SourceStats(days);
        Console.WriteLine($"Detecciones por motor/fuente en los últimos {days} días (uso real en este equipo, no una tasa de detección):");
        Console.WriteLine($"  {"Motor",-22} {"Detecc.",8} {"Malic.",7} {"Sosp.",6} {"FP",4}  {"% FP",6}");
        foreach (var s in stats)
            Console.WriteLine($"  {s.Engine,-22} {s.Detections,8} {s.Malicious,7} {s.Suspicious,6} {s.FalsePositives,4}  {100.0 * s.FalsePositives / Math.Max(1, s.Detections),5:F1}%");
        if (stats.Count == 0) Console.WriteLine("  (sin incidentes con motor registrado: se anotan desde la v0.3)");
        return 0;
    }

    public int History()
    {
        foreach (var h in rt.Db.Operational.ScanHistory(30))
            Console.WriteLine($"#{h.Id,-5} {h.Kind,-7} {h.Started.ToLocalTime():g}  {h.Files,7} archivos  {h.Detections,4} detecciones  {h.Errors,4} errores{(h.Cancelled ? "  (cancelado)" : "")}");
        return 0;
    }

    public async Task<int> IncidentsAsync()
    {
        if (cli.At(1) == "close")
            return Print(await backend.CloseAlertsAsync(cli.Opt("path") is { } p ? Path.GetFullPath(p) : null));
        foreach (var i in rt.Db.Operational.Incidents(50))
            Console.WriteLine($"#{i.Id,-5} {i.At.ToLocalTime():g}  {Label(i.Verdict),-11} {i.Score,3}  {i.ThreatName ?? "-",-30} {i.Action}/{i.Status}  {i.Path}");
        return 0;
    }
}
