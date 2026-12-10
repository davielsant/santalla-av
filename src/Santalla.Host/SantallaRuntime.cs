using Santalla.Core;
using Santalla.Core.Abstractions;
using Santalla.Core.Config;
using Santalla.Core.Models;
using Santalla.Data;
using Santalla.Engine;
using Santalla.Engine.ClamAv;
using Santalla.Engine.Heuristics;
using Santalla.Engine.Scoring;
using Santalla.Engine.Signatures;
using Santalla.Engine.Yara;
using Santalla.Feeds;
using Santalla.Intel.AbuseCh;
using Santalla.Intel.Http;
using Santalla.Intel.Secrets;
using Santalla.Intel.VirusTotal;
using Santalla.Quarantine;
using Santalla.Updater;

namespace Santalla.Host;

public enum RuntimeMode
{
    /// <summary>Sin servicio instalado (desarrollo, laboratorio, Manager): esta instancia lee y escribe sus datos.</summary>
    Standalone,
    /// <summary>El servicio Windows: único escritor de los datos protegidos.</summary>
    Service,
    /// <summary>GUI/CLI con el servicio instalado: lectura de las bases; los cambios se piden al servicio.</summary>
    Client,
}

/// <summary>
/// Raíz de composición del cliente: construye y conecta todos los módulos. La usan la CLI, la GUI y
/// (fase 2/4) el servicio Windows. Los módulos solo se conocen a través de las interfaces de Core.
/// </summary>
public sealed class SantallaRuntime : IDisposable
{
    public SantallaPaths Paths { get; }
    public SantallaSettings Settings { get; }
    public FileLog Log { get; }
    public SantallaDatabase Db { get; }
    public SecretStore Secrets { get; }
    public HttpClient Http { get; }
    public YaraEngine Yara { get; }
    public ClamAvEngine ClamAv { get; }
    public ClamAvManager ClamAvManager { get; }
    public VirusTotalProvider VirusTotal { get; }
    public MalwareBazaarProvider MalwareBazaar { get; }
    public QuarantineVault Quarantine { get; }
    public IRiskScorer Scorer { get; }
    public ScanOrchestrator Scanner { get; }
    public UpdateClient Updater { get; }
    public YaraCli? YaraCli { get; }
    public HashSetRegistry HashSets { get; }
    public FeedScheduler Feeds { get; }

    /// <summary>Cómo se usa esta instancia; en modo cliente es de solo lectura y los cambios los hace el servicio.</summary>
    public RuntimeMode Mode { get; }
    public bool ReadOnly => Mode == RuntimeMode.Client;

    public SantallaRuntime(SantallaPaths? paths = null, RuntimeMode mode = RuntimeMode.Standalone)
    {
        Paths = paths ?? SantallaPaths.Default();
        Mode = mode;
        if (!ReadOnly) Paths.EnsureCreated();
        Settings = ReadOnly ? SantallaSettings.LoadReadOnly(Paths.SettingsFile) : SantallaSettings.Load(Paths.SettingsFile);
        Log = new FileLog(Paths.Logs, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SantallaAV", "logs"));
        Db = new SantallaDatabase(Paths, ReadOnly);
        Secrets = new SecretStore(Paths.Secrets);
        Http = HttpHelper.CreateClient();

        if (!ReadOnly) SeedBaseline();

        YaraCli = YaraCli.Locate(Settings.Yara.BinDirectory);
        if (YaraCli is null) Log.Warn("YARA no encontrado (yara64.exe/yarac64.exe): el motor YARA queda desactivado");
        foreach (var r in ToolLocator.Rejected) Log.Error("Binario externo no confiable: " + r);
        Yara = new YaraEngine(YaraCli, Db.Yara, Paths, Settings.Yara, Log);
        ClamAv = new ClamAvEngine(Settings.ClamAv);
        ClamAvManager = new ClamAvManager(Settings.ClamAv, Paths, Log);
        VirusTotal = new VirusTotalProvider(Settings.VirusTotal, Db.Intel, Secrets, Log, Http);
        MalwareBazaar = new MalwareBazaarProvider(Http, Secrets, Settings.AbuseCh, Db.Intel, Log);
        Quarantine = new QuarantineVault(Paths, Db.Operational, Log);
        Scorer = new RiskScorer(Settings.Scoring);
        HashSets = new HashSetRegistry(Paths.HashSets);

        IReadOnlyList<IDetectionEngine> engines =
        [
            new HashSignatureEngine(Db.Signatures, Db.Operational),
            new HashSetEngine(HashSets),
            Yara,
            ClamAv,
            new PeHeuristicEngine(Db.Behavior),
            new ScriptHeuristicEngine(Db.Behavior),
            new DocumentEngine(),
            new DigitalSignatureEngine(),
        ];
        Scanner = new ScanOrchestrator(Settings, Paths, Db, engines, [MalwareBazaar, VirusTotal], Scorer, Quarantine, Log);
        Updater = new UpdateClient(Paths, Db, Settings.Updates, Log)
        {
            // Tras una actualización, el conjunto local debe compilar y el del paquete cargar; si no, rollback.
            PostApplyCheck = Yara.VerifyAsync,
        };

        // Fuentes que este equipo descarga y mantiene por sí mismo (modelo por equipo, sin servidor propio).
        IReadOnlyList<Core.Abstractions.IIntelSource> abuseCh =
        [
            new MalwareBazaarSource(Http, Secrets, Settings.AbuseCh),
            new ThreatFoxSource(Http, Secrets, Settings.AbuseCh),
            new UrlhausSource(Http, Secrets, Settings.AbuseCh),
            new FeodoSource(Http, Secrets, Settings.AbuseCh),
        ];
        Feeds = new FeedScheduler(
        [
            new FreshClamFeed(ClamAvManager, ClamAv.Client, Settings.ClamAv),
            new ClamAvUnofficialFeed(ClamAvManager, ClamAv.Client, Settings.Feeds, Settings.ClamAv, Paths, Http, Log),
            new LolDriversFeed(Settings.Feeds, Db.Signatures, Http),
            new AbuseChFeed(abuseCh, Db, Settings.Feeds, Log),
            new VirusShareFeed(Settings.Feeds, Paths, HashSets, Http, Log),
            new PackageChannelFeed(Updater, Settings.Updates),
            new VirusTotalQueueFeed(VirusTotal),
        ], Db.Operational, Log);
    }

    public void SaveSettings() => Settings.Save(Paths.SettingsFile);

    /// <summary>
    /// Carga inicial independiente de Internet: reglas heurísticas base y reglas YARA propias
    /// (rules\yara\santalla junto al ejecutable). Solo actualiza si cambian.
    /// </summary>
    private void SeedBaseline()
    {
        if (Db.Behavior.Count() == 0 || Db.Operational.GetMeta("BehaviorBaseline") != DefaultBehaviorRules.Version.ToString())
        {
            Db.Behavior.Upsert(DefaultBehaviorRules.All);
            Db.Behavior.DisableMissing("santalla", DefaultBehaviorRules.All.Select(r => r.Id).ToList());
            Db.Operational.SetMeta("BehaviorBaseline", DefaultBehaviorRules.Version.ToString());
        }

        var dir = FindRulesDirectory();
        if (dir is null) return;
        var existing = Db.Yara.List().Where(r => r.Source == "local").ToList();
        foreach (var file in Directory.EnumerateFiles(dir, "*.yar"))
        {
            var name = Path.GetFileNameWithoutExtension(file);
            var text = File.ReadAllText(file);
            var (id, isNew) = Db.Yara.Add(new YaraRuleSource(name, "local", "Santalla-Proprietary", text), ValidationState.Active);
            if (!isNew)
            {
                // Las reglas propias se validan antes de publicarse: si constan como rechazadas fue por un fallo del
                // entorno (versiones ≤ 0.3.0 rechazaban todas cuando YARA no podía arrancar). Se reactivan.
                if (existing.FirstOrDefault(r => r.Id == id)?.State == ValidationState.Rejected)
                {
                    Db.Yara.SetState(id, ValidationState.Active);
                    Log.Warn($"Regla YARA propia reactivada (estaba rechazada por un error del entorno): {name}");
                }
                continue;
            }
            foreach (var old in existing.Where(r => r.Name == name && r.Id != id && r.State is ValidationState.Active or ValidationState.Approved))
                Db.Yara.SetState(old.Id, ValidationState.Expired);
            Log.Info($"Regla YARA propia cargada: {name}");
        }
    }

    public static string? FindRulesDirectory()
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null)
        {
            var candidate = Path.Combine(d.FullName, "rules", "yara", "santalla");
            if (Directory.Exists(candidate)) return candidate;
            d = d.Parent;
        }
        return null;
    }

    /// <summary>Datos del panel de inteligencia de amenazas.</summary>
    public IntelDashboard Dashboard()
    {
        var clamDbs = ClamAvManager.ReadDatabases();
        var unofficial = ClamAvManager.UnofficialDatabases();
        var updates = Db.Operational.UpdateHistory(1);
        return new IntelDashboard
        {
            HashSignatures = Db.Signatures.CountActive(),
            BulkHashes = HashSets.TotalHashes,
            ClamAvSignatures = clamDbs.Sum(d => (long)d.Signatures) + unofficial.Sum(d => d.Signatures),
            ClamAvUnofficialSignatures = unofficial.Sum(d => d.Signatures),
            ClamAvVersion = clamDbs.Count == 0 ? null : string.Join(", ", clamDbs.Select(d => $"{d.Name}:{d.Version}")),
            KnownThreatFamilies = Db.Signatures.CountFamilies(),
            Indicators = Db.Intel.CountIndicators(),
            ActiveYaraRules = Db.Yara.Count(ValidationState.Approved, ValidationState.Active),
            ProposedYaraRules = Db.Yara.Count(ValidationState.Proposed, ValidationState.Validated),
            BehaviorRules = Db.Behavior.Count(),
            SignaturePackageVersion = Db.Signatures.PackageVersion,
            LastUpdate = updates.Count > 0 ? updates[0].At : clamDbs.Select(d => d.BuildTime).Max(),
            Sources = Db.Intel.SourceStatuses(),
            LatestThreats = Db.Intel.Query(minState: ValidationState.Validated, limit: 20, newestFirst: true),
            RecentErrors = Db.Intel.RecentErrors(15),
            Endpoints = Db.Intel.Endpoints(),
        };
    }

    public void Dispose()
    {
        HashSets.Dispose();
        Http.Dispose();
    }
}
