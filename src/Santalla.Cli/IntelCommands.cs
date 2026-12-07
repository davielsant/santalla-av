using Santalla.Core.Abstractions;
using Santalla.Core.Models;
using Santalla.Host;
using Santalla.Intel.AbuseCh;
using Santalla.IntelManager;
using Santalla.IntelManager.Packaging;
using Santalla.IntelManager.Pipeline;

namespace Santalla.Cli;

/// <summary>Comandos del Threat Intelligence Manager (se ejecutan en el equipo editor/laboratorio).</summary>
public sealed class IntelCommands(SantallaRuntime rt, CliArgs cli, CancellationToken ct)
{
    private ManagerSettings Settings => ManagerSettings.Load(Path.Combine(rt.Paths.Root, "manager.json"));
    private SigningKeys Keys => new(Path.Combine(rt.Paths.Root, "keys"));

    private IReadOnlyList<IIntelSource> AllSources() =>
    [
        new FeodoSource(rt.Http, rt.Secrets, rt.Settings.AbuseCh),
        new YaraifySource(rt.Http, rt.Secrets, rt.Settings.AbuseCh),
        new Intel.Rules.YaraForgeSource(rt.Http, rt.Settings.AbuseCh, Settings.YaraForgePackage),
        new MalwareBazaarSource(rt.Http, rt.Secrets, rt.Settings.AbuseCh),
        new ThreatFoxSource(rt.Http, rt.Secrets, rt.Settings.AbuseCh),
        new UrlhausSource(rt.Http, rt.Secrets, rt.Settings.AbuseCh),
    ];

    public async Task<int> RunAsync()
    {
        switch (cli.At(1))
        {
            case "fetch":
                var wanted = cli.Opt("sources")?.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
                var sources = AllSources().Where(s => wanted is null || wanted.Contains(s.Name, StringComparer.OrdinalIgnoreCase)).ToList();
                var results = await new IntelPipeline(rt.Db, Settings, rt.Log).RunAsync(sources, ct);
                foreach (var r in results)
                {
                    Console.WriteLine(r.Ok
                        ? $"✔ {r.Source,-14} {r.Indicators,6} IOC ({r.Added} nuevos, {r.Updated} actualizados), {r.YaraAdded} reglas YARA nuevas, {r.Rejected} rechazados"
                        : $"✘ {r.Source,-14} {r.Error}");
                    foreach (var w in r.Warnings.Take(6)) Console.WriteLine($"      {w}");
                }
                return results.Any(r => r.Ok) ? 0 : 1;

            case "promote":
                Console.Error.WriteLine("Calculando hashes del corpus benigno…");
                var s = Settings;
                var benign = IntelPipeline.HashCorpus(s.BenignCorpus, s.BenignCorpusMaxFiles, ct);
                var (promoted, fps) = new IntelPipeline(rt.Db, s, rt.Log).PromoteHashes(benign);
                Console.WriteLine($"Corpus benigno: {benign.Count} hashes. Firmas promovidas: {promoted}. Descartadas por falso positivo: {fps}.");
                return 0;

            case "validate-yara":
                if (rt.YaraCli is null) throw new InvalidOperationException("YARA no está disponible");
                var st = Settings;
                var benignFiles = IntelPipeline.CorpusFiles(st.BenignCorpus, st.BenignCorpusMaxFiles);
                var labFiles = IntelPipeline.CorpusFiles(st.LabCorpus, 5000);
                Console.Error.WriteLine($"Validando contra {benignFiles.Count} archivos benignos y {labFiles.Count} de laboratorio…");
                var v = await new YaraValidator(rt.YaraCli, rt.Db.Yara, rt.Paths.Temp, rt.Log)
                    .ValidateProposedAsync(benignFiles, labFiles, ct, cli.Int("limit", int.MaxValue));
                Console.WriteLine($"Revisadas {v.Checked}: {v.Validated} validadas, {v.SyntaxRejected} rechazadas (sintaxis/rendimiento), {v.FalsePositiveRejected} rechazadas (falsos positivos), {v.Deferred} aplazadas (bloqueo del entorno; vuelva a ejecutar).");
                foreach (var detail in v.Details.Take(20)) Console.WriteLine("  " + detail);
                Console.WriteLine("Las reglas validadas requieren aprobación humana: santalla intel approve <id> --by <nombre>");
                return 0;

            case "rules":
                ValidationState? state = Enum.TryParse<ValidationState>(cli.Opt("state"), true, out var parsed) ? parsed : null;
                foreach (var r in rt.Db.Yara.List(state).TakeLast(cli.Int("limit", 200)))
                    Console.WriteLine($"{r.Id,5}  {r.State,-13} v{r.Version}  {r.Source,-9} {r.License,-22} benignas={r.BenignHits} lab={r.LabHits}  {r.Name}{(r.LastError is null ? "" : "  ! " + Core.Validation.Clip(r.LastError, 100))}");
                return 0;

            case "approve":
                var by = cli.Opt("by") ?? throw new ArgumentException("Indique quién aprueba: --by <nombre>");
                var ids = cli.Has("all-validated")
                    ? rt.Db.Yara.List(ValidationState.Validated).Select(r => r.Id).ToList()
                    : cli.Positional.Skip(2).Select(long.Parse).ToList();
                var approved = ids.Count(id => rt.Db.Yara.Approve(id, by));
                rt.Log.Audit("YARA_APPROVE", $"by={by} count={approved} ids={string.Join(',', ids.Take(50))}");
                Console.WriteLine($"{approved} de {ids.Count} reglas aprobadas (solo se aprueban reglas en estado Validated).");
                return 0;

            case "reject":
                foreach (var id in cli.Positional.Skip(2).Select(long.Parse)) rt.Db.Yara.SetState(id, ValidationState.Rejected);
                Console.WriteLine("Reglas rechazadas.");
                return 0;

            case "keygen":
                var pub = Keys.Generate(cli.Has("force"));
                rt.Log.Audit("SIGNING_KEY_GENERATED", Keys.PublicFile);
                Console.WriteLine($"Clave de firma creada. Clave pública (distribuir a los clientes con 'santalla update trust'):\n{Keys.PublicFile}\n\n{pub}");
                return 0;

            case "package":
                var outDir = cli.Opt("out") ?? Path.Combine(rt.Paths.Root, "packages");
                var channel = cli.Opt("publish") ?? Settings.PublishChannel;
                var builder = new PackageBuilder(rt.Db, Keys, rt.Log, rt.YaraCli, rt.Paths.Temp) { PolicyFile = Path.Combine(rt.Paths.Root, "policy.json") };
                var pkg = builder.Build(outDir, channel);
                Console.WriteLine($"Paquete {pkg.Version}: {pkg.FullPath}");
                foreach (var (k, n) in pkg.Manifest.Counts) Console.WriteLine($"  {k}: {n}");
                if (pkg.DeltaPath is not null) Console.WriteLine($"Delta desde {pkg.DeltaBase}: {pkg.DeltaPath}");
                if (channel is not null)
                {
                    builder.Publish(pkg, channel);
                    Console.WriteLine($"Publicado en {channel}");
                }
                return 0;

            case "propose-rule":
                var dir = cli.At(2) ?? throw new ArgumentException("Indique la carpeta con muestras de una misma familia");
                var samples = Directory.GetFiles(dir, "*", SearchOption.AllDirectories);
                var gs = Settings;
                var generated = RuleGenerator.Propose(cli.Opt("name") ?? new DirectoryInfo(dir).Name, samples,
                    IntelPipeline.CorpusFiles(gs.BenignCorpus, cli.Int("max", 800)));
                if (generated is null) { Console.WriteLine("No se encontraron cadenas comunes exclusivas de las muestras."); return 1; }
                var newId = RuleGenerator.Save(rt.Db.Yara, generated);
                rt.Log.Audit("YARA_GENERATED", $"id={newId} rule={generated.Name} samples={generated.Samples}");
                Console.WriteLine($"Regla #{newId} {generated.Name} propuesta a partir de {generated.Samples} muestras ({generated.Strings.Count} cadenas):");
                foreach (var str in generated.Strings) Console.WriteLine("    " + Core.Validation.Clip(str, 80));
                Console.WriteLine("Estado: Proposed. Siguiente paso: santalla intel validate-yara  →  intel approve <id> --by <analista>");
                return 0;

            case "ioc":
                if (cli.At(2) == "fp")
                {
                    if (!Enum.TryParse<IndicatorType>(cli.At(3), true, out var fpType) || cli.At(4) is not { } fpValue) throw new ArgumentException("Uso: intel ioc fp <tipo> <valor>");
                    var ok = rt.Db.Intel.SetValidation(fpType, fpValue, ValidationState.FalsePositive);
                    if (fpType == IndicatorType.Sha256) rt.Db.Signatures.MarkFalsePositive(fpValue);
                    rt.Log.Audit("IOC_FALSE_POSITIVE", $"{fpType} {fpValue}");
                    Console.WriteLine(ok ? "Marcado como falso positivo (no se reactivará aunque el feed lo vuelva a enviar)." : "No existe ese indicador.");
                    return ok ? 0 : 1;
                }
                var term = cli.At(3) ?? cli.At(2) ?? throw new ArgumentException("Uso: intel ioc search <valor> | intel ioc fp <tipo> <valor>");
                var found = Enum.GetValues<IndicatorType>().Select(t => rt.Db.Intel.Find(t, term.Trim().ToLowerInvariant()) ?? rt.Db.Intel.Find(t, term.Trim())).OfType<Indicator>().ToList();
                if (found.Count == 0) Console.WriteLine("Sin coincidencias exactas en la base de IOC.");
                foreach (var i in found)
                {
                    Console.WriteLine($"{i.Type} {i.Value}");
                    Console.WriteLine($"  familia {i.Family} · clasificación {i.Classification} · confianza {i.Confidence:P0} · estado {i.Validation}");
                    Console.WriteLine($"  fuentes {i.Source} · visto {i.FirstSeen:u} → {i.LastSeen:u}  {i.Reference}");
                }
                if (Core.Validation.IsSha256(term) && rt.Db.Signatures.FindBySha256(term.ToLowerInvariant()) is { } sig)
                    Console.WriteLine($"Firma local: {sig.ThreatName} ({sig.Source}, confianza {sig.Confidence:P0})");
                return 0;

            case "endpoints":
                var ch = cli.Opt("channel") ?? Settings.PublishChannel;
                if (ch is not null) new PackageBuilder(rt.Db, Keys, rt.Log, rt.YaraCli, rt.Paths.Temp).CollectEndpointStatus(ch);
                foreach (var e in rt.Db.Intel.Endpoints())
                    Console.WriteLine($"{e.Machine,-20} versión {e.Version}  {e.ReportedAt.ToLocalTime():g}  {e.LastError}");
                return 0;

            default:
                var d = rt.Dashboard();
                Console.WriteLine($"Firmas de hash: {d.HashSignatures:N0} · Familias: {d.KnownThreatFamilies:N0} · IOC: {d.Indicators:N0} · YARA activas: {d.ActiveYaraRules} · pendientes de validar/aprobar: {d.ProposedYaraRules}");
                Console.WriteLine($"Firmas ClamAV: {d.ClamAvSignatures:N0} ({d.ClamAvVersion ?? "sin bases"}) · Paquete instalado: {d.SignaturePackageVersion}");
                Console.WriteLine("Fuentes:");
                foreach (var src in AllSources())
                {
                    var status = d.Sources.FirstOrDefault(x => x.Source == src.Name);
                    Console.WriteLine($"  {(src.IsConfigured ? "✔" : "·")} {src.Name,-14} último éxito: {status?.LastSuccess?.ToLocalTime().ToString("g") ?? "nunca"}  elementos: {status?.LastCount ?? 0}{(status?.LastError is null ? "" : "  error: " + status.LastError)}");
                }
                if (d.RecentErrors.Count > 0)
                {
                    Console.WriteLine("Errores recientes:");
                    foreach (var e in d.RecentErrors.Take(5)) Console.WriteLine("  " + e);
                }
                Console.WriteLine("Últimas amenazas incorporadas:");
                foreach (var i in d.LatestThreats.Take(10)) Console.WriteLine($"  {i.Type,-7} {Core.Validation.Clip(i.Value, 70),-70} {i.Family} ({i.Source})");
                return 0;
        }
    }
}
