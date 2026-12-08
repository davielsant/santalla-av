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

public sealed class Commands(SantallaRuntime rt, CliArgs cli, CancellationToken ct)
{
    public const string Help = """
        Santalla AV — antivirus para Windows (CLI)

        Uso: santalla <comando> [opciones]        (--home <dir> usa otro directorio de datos)

        Análisis
          status                               Estado de protección, motores e inteligencia
          scan [rutas…] [--quick|--full]       Analiza (por defecto: análisis rápido)
               [--no-reputation] [--quarantine] [--json] [--all]
          history | incidents                  Historial de análisis / incidentes
          yara check                           Compila el conjunto YARA activo

        Cuarentena y listas
          quarantine list [--all] | verify
          quarantine restore <id> [--to <ruta>] [--overwrite]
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

    public static int Unknown(string command)
    {
        Console.Error.WriteLine($"Comando desconocido: {command}. Use 'santalla help'.");
        return 2;
    }

    // ---------------- status ----------------

    public async Task<int> StatusAsync()
    {
        rt.ClamAv.Probe(force: true);
        await rt.Yara.EnsureCompiledAsync(ct);
        var d = rt.Dashboard();
        var vt = rt.VirusTotal.Status();
        Console.WriteLine($"Santalla AV 0.1  ·  datos: {rt.Paths.Root}");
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
        Console.WriteLine($"  Cuarentena:                {rt.Quarantine.List().Count} elementos ({rt.Quarantine.AclDescription})");
        var last = rt.Db.Operational.ScanHistory(1).FirstOrDefault();
        Console.WriteLine($"  Último análisis:           {(last is null ? "nunca" : $"#{last.Id} {last.Kind} {last.Started.ToLocalTime():g}: {last.Files} archivos, {last.Detections} detecciones")}");
        return 0;
    }

    // ---------------- scan ----------------

    public async Task<int> ScanAsync()
    {
        var paths = cli.Positional.Skip(1).ToList();
        var kind = cli.Has("full") ? ScanKind.Full : paths.Count > 0 ? ScanKind.Custom : ScanKind.Quick;
        if (paths.Count == 0) paths = (kind == ScanKind.Full ? ScanLocations.FullScan() : ScanLocations.QuickScan()).ToList();

        if (rt.Settings.ClamAv.Enabled && rt.ClamAvManager.IsInstalled)
        {
            Console.Error.WriteLine("Comprobando clamd…");
            await rt.ClamAvManager.EnsureDaemonAsync(rt.ClamAv.Client, ct);
            rt.ClamAv.Probe(force: true);
        }
        var json = cli.Has("json");
        var all = cli.Has("all");
        var results = new List<ScanResult>();
        var req = new ScanRequest
        {
            Kind = kind,
            Paths = paths,
            UseReputation = !cli.Has("no-reputation"),
            OnMaliciousOverride = cli.Has("quarantine") ? ThreatAction.Quarantine : null,
            OnResult = r =>
            {
                results.Add(r);
                if (!json && (all || r.Assessment.Verdict >= Verdict.Suspicious)) PrintResult(r);
            },
        };
        var progress = json ? null : new Progress<ScanProgress>(p => Console.Error.Write($"\r  {p.FilesScanned} archivos, {p.Detections} detecciones   "));
        var summary = await rt.Scanner.ScanAsync(req, progress, ct);
        if (!json) Console.Error.WriteLine();

        if (json)
        {
            var output = new
            {
                summary.ScanId, summary.Kind, summary.FilesScanned, summary.Errors, summary.Skipped, summary.Unknown, summary.Cancelled,
                Results = results.Where(r => all || r.Assessment.Verdict >= Verdict.Suspicious).Select(r => new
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
            Console.WriteLine($"Análisis #{summary.ScanId} ({summary.Kind}){(summary.Cancelled ? " CANCELADO" : "")}: {summary.FilesScanned} archivos en {(summary.Finished - summary.Started).TotalSeconds:F1} s");
            Console.WriteLine($"  Maliciosos: {summary.Detections.Count(r => r.Assessment.Verdict == Verdict.Malicious)}  Sospechosos: {summary.Detections.Count(r => r.Assessment.Verdict == Verdict.Suspicious)}  Desconocidos: {summary.Unknown}  Errores de lectura: {summary.Errors}  Omitidos por tamaño: {summary.Skipped}");
            if (summary.Detections.Any(r => r.Assessment.Verdict == Verdict.Malicious && r.QuarantineId is null))
                Console.WriteLine("  Para aislar las amenazas use --quarantine o la interfaz gráfica.");
        }
        return summary.Detections.Any(r => r.Assessment.Verdict == Verdict.Malicious) ? 3 : 0;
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

    public int Quarantine()
    {
        switch (cli.At(1))
        {
            case "list" or null:
                var items = rt.Db.Operational.ListQuarantine(cli.Has("all"));
                if (items.Count == 0) Console.WriteLine("La cuarentena está vacía.");
                foreach (var q in items)
                    Console.WriteLine($"{q.Id,4}  {q.State,-11} {q.QuarantinedAt.ToLocalTime():g}  {q.ThreatName ?? "-",-30} {q.OriginalPath}\n      sha256 {q.Sha256}  motivo: {q.Reason}");
                return 0;
            case "restore":
                var target = rt.Quarantine.Restore(long.Parse(cli.At(2) ?? throw new ArgumentException("Falta el id")), cli.Opt("to"), cli.Has("overwrite"));
                Console.WriteLine($"Restaurado en {target}. Considere añadirlo a la lista blanca si es un falso positivo.");
                return 0;
            case "delete":
                if (!cli.Has("yes")) throw new ArgumentException("La eliminación es irreversible: repita el comando con --yes");
                rt.Quarantine.DeletePermanently(long.Parse(cli.At(2) ?? throw new ArgumentException("Falta el id")));
                Console.WriteLine("Eliminado definitivamente.");
                return 0;
            case "verify":
                var bad = 0;
                foreach (var (id, ok, detail) in rt.Quarantine.Verify())
                {
                    Console.WriteLine($"{id,4}  {(ok ? "OK" : "ERROR")}  {detail}");
                    if (!ok) bad++;
                }
                return bad == 0 ? 0 : 4;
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

    public int Whitelist()
    {
        switch (cli.At(1))
        {
            case "add":
                var h = HashArg(cli.At(2));
                rt.Db.Operational.AddWhitelist(h, cli.Opt("reason") ?? "añadido por el usuario");
                rt.Log.Audit("WHITELIST_ADD", h);
                Console.WriteLine($"Añadido a la lista blanca: {h}");
                return 0;
            case "remove":
                var removed = rt.Db.Operational.RemoveWhitelist(HashArg(cli.At(2)));
                Console.WriteLine(removed ? "Eliminado de la lista blanca." : "No estaba en la lista blanca.");
                return 0;
            default:
                foreach (var (sha, reason, at) in rt.Db.Operational.Whitelist()) Console.WriteLine($"{sha}  {at.ToLocalTime():g}  {reason}");
                return 0;
        }
    }

    public int Blacklist()
    {
        if (cli.At(1) != "add") return Unknown("blacklist " + cli.At(1));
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
                rt.Secrets.Set(SecretStore.VirusTotalKey, key);
                rt.Log.Audit("VT_KEY_SET", SecretStore.Mask(key));
                Console.WriteLine($"\nClave guardada cifrada (DPAPI): {SecretStore.Mask(key)}. Active con 'santalla vt enable'.");
                Console.WriteLine("Recuerde: la API pública es solo para uso no comercial (docs/VIRUSTOTAL.md).");
                return 0;
            case "clear-key":
                rt.Secrets.Remove(SecretStore.VirusTotalKey);
                Console.WriteLine("Clave eliminada.");
                return 0;
            case "enable" or "disable":
                rt.Settings.VirusTotal.Enabled = cli.At(1) == "enable";
                rt.SaveSettings();
                Console.WriteLine($"VirusTotal {(rt.Settings.VirusTotal.Enabled ? "activado" : "desactivado")}.");
                return 0;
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

    public int AbuseCh()
    {
        switch (cli.At(1))
        {
            case "set-key":
                Console.Error.Write("Auth-Key de abuse.ch (no se mostrará): ");
                var key = ReadSecret();
                if (key.Length < 16) throw new ArgumentException("Auth-Key no válida");
                rt.Secrets.Set(SecretStore.AbuseChKey, key);
                Console.WriteLine($"\nAuth-Key guardada cifrada: {SecretStore.Mask(key)}");
                return 0;
            case "clear-key":
                rt.Secrets.Remove(SecretStore.AbuseChKey);
                Console.WriteLine("Auth-Key eliminada.");
                return 0;
            default:
                Console.WriteLine($"abuse.ch: Auth-Key {SecretStore.Mask(rt.Secrets.Get(SecretStore.AbuseChKey))} (MalwareBazaar, ThreatFox y URLhaus se activan con la clave)");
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
                var (ok, output) = await rt.ClamAvManager.UpdateSignaturesAsync(cli.Has("force"), ct);
                Console.WriteLine(output);
                return ok ? 0 : 1;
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
        Console.WriteLine($"Servicio: {(s.Running ? "protección activa" : "detenida")} desde {s.StartedAt?.ToLocalTime():g} · raíces {s.WatchedRoots} · procesos: {s.ProcessMonitorMode}");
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
                using (var k = System.Security.Cryptography.ECDsa.Create()) k.ImportFromPem(pem);
                rt.Settings.Updates.PublicKeyPem = pem;
                rt.SaveSettings();
                rt.Log.Audit("UPDATE_TRUST", "clave pública de actualización configurada");
                Console.WriteLine("Clave pública de firma de paquetes configurada.");
                return 0;
            case "channel":
                rt.Settings.Updates.Channel = cli.At(2) ?? throw new ArgumentException("Falta el canal");
                rt.SaveSettings();
                Console.WriteLine($"Canal de actualización: {rt.Settings.Updates.Channel}");
                return 0;
            case "check":
                var r = await rt.Updater.CheckAndApplyAsync(ct);
                Console.WriteLine(r.Message);
                return r.Success ? 0 : 1;
            case "apply":
                var a = await rt.Updater.ApplyPackageAsync(cli.At(2) ?? throw new ArgumentException("Falta el paquete"), cli.Has("allow-older"), ct);
                Console.WriteLine(a.Message);
                return a.Success ? 0 : 1;
            case "rollback":
                var rb = rt.Updater.Rollback();
                Console.WriteLine(rb.Message);
                return rb.Success ? 0 : 1;
            default:
                Console.WriteLine($"Versión de inteligencia instalada: {rt.Updater.InstalledVersion}");
                foreach (var h in rt.Db.Operational.UpdateHistory(20))
                    Console.WriteLine($"  {h.At.ToLocalTime():g}  {h.Kind,-8} {h.From} → {h.To}  {h.Result}  {h.Details}");
                return 0;
        }
    }

    public int History()
    {
        foreach (var h in rt.Db.Operational.ScanHistory(30))
            Console.WriteLine($"#{h.Id,-5} {h.Kind,-7} {h.Started.ToLocalTime():g}  {h.Files,7} archivos  {h.Detections,4} detecciones  {h.Errors,4} errores{(h.Cancelled ? "  (cancelado)" : "")}");
        return 0;
    }

    public int Incidents()
    {
        foreach (var i in rt.Db.Operational.Incidents(50))
            Console.WriteLine($"#{i.Id,-5} {i.At.ToLocalTime():g}  {Label(i.Verdict),-11} {i.Score,3}  {i.ThreatName ?? "-",-30} {i.Action}/{i.Status}  {i.Path}");
        return 0;
    }
}
