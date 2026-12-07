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
using Santalla.Intel.AbuseCh;
using Santalla.Intel.Http;
using Santalla.Intel.Secrets;
using Santalla.Intel.VirusTotal;
using Santalla.Quarantine;
using Santalla.Updater;

namespace Santalla.Host;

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

    public SantallaRuntime(SantallaPaths? paths = null)
    {
        Paths = paths ?? SantallaPaths.Default();
        Paths.EnsureCreated();
        Settings = SantallaSettings.Load(Paths.SettingsFile);
        Log = new FileLog(Paths.Logs);
        Db = new SantallaDatabase(Paths);
        Secrets = new SecretStore(Paths.Secrets);
        Http = HttpHelper.CreateClient();

        SeedBaseline();

        YaraCli = YaraCli.Locate(Settings.Yara.BinDirectory);
        if (YaraCli is null) Log.Warn("YARA no encontrado (yara64.exe/yarac64.exe): el motor YARA queda desactivado");
        Yara = new YaraEngine(YaraCli, Db.Yara, Paths, Settings.Yara, Log);
        ClamAv = new ClamAvEngine(Settings.ClamAv);
        ClamAvManager = new ClamAvManager(Settings.ClamAv, Paths, Log);
        VirusTotal = new VirusTotalProvider(Settings.VirusTotal, Db.Intel, Secrets, Log, Http);
        MalwareBazaar = new MalwareBazaarProvider(Http, Secrets, Settings.AbuseCh, Db.Intel, Log);
        Quarantine = new QuarantineVault(Paths, Db.Operational, Log);
        Scorer = new RiskScorer(Settings.Scoring);

        IReadOnlyList<IDetectionEngine> engines =
        [
            new HashSignatureEngine(Db.Signatures, Db.Operational),
            Yara,
            ClamAv,
            new PeHeuristicEngine(Db.Behavior),
            new ScriptHeuristicEngine(Db.Behavior),
            new DigitalSignatureEngine(),
        ];
        Scanner = new ScanOrchestrator(Settings, Paths, Db, engines, [MalwareBazaar, VirusTotal], Scorer, Quarantine, Log);
        Updater = new UpdateClient(Paths, Db, Settings.Updates, Log)
        {
            // Tras una actualización, el conjunto local debe compilar y el del paquete cargar; si no, rollback.
            PostApplyCheck = Yara.VerifyAsync,
        };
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
            if (!isNew) continue;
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
        var updates = Db.Operational.UpdateHistory(1);
        return new IntelDashboard
        {
            HashSignatures = Db.Signatures.CountActive(),
            ClamAvSignatures = clamDbs.Sum(d => (long)d.Signatures),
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

    public void Dispose() => Http.Dispose();
}
