using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using Santalla.Core.Config;
using Santalla.Core.Models;
using Santalla.Engine;
using Santalla.Engine.Hashing;
using Santalla.Host;
using Santalla.Intel.Secrets;

namespace Santalla.App;

public sealed record ScanRow(ScanResult Result)
{
    public string VerdictText => VerdictLabel(Result.Assessment.Verdict);
    public int Score => Result.Assessment.Score;
    public string? Threat => Result.Assessment.ThreatName;
    public string Path => Result.Target.LogicalPath;
    public string Action => Result.QuarantineId is not null ? "Cuarentena" : Result.FromCache ? "Caché" : "Registrado";

    public static string VerdictLabel(Verdict v) => v switch
    {
        Verdict.Malicious => "MALICIOSO",
        Verdict.Suspicious => "SOSPECHOSO",
        Verdict.Safe => "SEGURO",
        _ => "DESCONOCIDO",
    };
}

public sealed record EventRow(Protection.ProtectionEvent E)
{
    public DateTimeOffset Local => E.At.ToLocalTime();
    public Protection.EventSeverity Severity => E.Severity;
    public string Title => E.Title;
    public string? Action => E.Action;
    public string? Info => E.Path ?? E.Detail;
}

public sealed record IncidentView(DateTimeOffset At, string VerdictText, int Score, string? ThreatName, string ActionStatus, string Path);

public partial class MainWindow : Window
{
    private SantallaRuntime? _rt;
    /// <summary>Con el servicio instalado, toda modificación se pide al servicio; la GUI solo lee las bases.</summary>
    private Protection.ISantallaBackend? _backend;
    private long _scanJob;
    private readonly ObservableCollection<ScanRow> _scanRows = [];
    private CancellationTokenSource? _scanCts;
    private ScanKind _scanKind = ScanKind.Quick;
    private List<string> _customPaths = [];
    private readonly DispatcherTimer _resourceTimer = new() { Interval = TimeSpan.FromSeconds(5) };
    private TimeSpan _lastCpu;
    private DateTime _lastCpuAt;
    private System.Windows.Forms.NotifyIcon? _tray;
    private Protection.ProtectionHost? _sessionHost;
    private readonly ObservableCollection<EventRow> _rtEvents = [];
    private readonly DispatcherTimer _rtTimer = new() { Interval = TimeSpan.FromSeconds(3) };
    private long _lastEventId;
    private bool _serviceSeen;
    /// <summary>Protección en tiempo real efectivamente en marcha (no basta con que el servicio responda).</summary>
    private bool _rtRunning;
    private string _rtSummary = "Comprobando…";

    private SantallaRuntime Rt => _rt ?? throw new InvalidOperationException("El motor aún se está iniciando");
    private Protection.ISantallaBackend Backend => _backend ?? throw new InvalidOperationException("El motor aún se está iniciando");

    /// <summary>Configuración vigente: en modo cliente se relee del archivo que mantiene el servicio.</summary>
    private SantallaSettings CurrentSettings() => Rt.ReadOnly ? SantallaSettings.LoadReadOnly(Rt.Paths.SettingsFile) : Rt.Settings;

    /// <summary>Muestra el resultado de una operación; si faltan privilegios ofrece reiniciar como administrador.</summary>
    private bool Report(Protection.OpResult r, string title)
    {
        if (r.Ok) { Notify(r.Message, false); return true; }
        if (r.NeedsElevation)
        {
            if (MessageBox.Show(this, r.Message + "\n\n¿Reiniciar Santalla AV como administrador?", title, MessageBoxButton.YesNo, MessageBoxImage.Warning) == MessageBoxResult.Yes)
                RestartElevated();
            return false;
        }
        MessageBox.Show(this, r.Message, title, MessageBoxButton.OK, MessageBoxImage.Warning);
        return false;
    }

    private void RestartElevated()
    {
        try
        {
            Process.Start(new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas" });
            Close();
        }
        catch (System.ComponentModel.Win32Exception) { /* el usuario canceló el UAC */ }
    }

    public MainWindow()
    {
        InitializeComponent();
        ScanGrid.ItemsSource = _scanRows;
        SetOnMalicious.ItemsSource = Enum.GetValues<ThreatAction>();
        SetOnSuspicious.ItemsSource = Enum.GetValues<ThreatAction>();
    }

    // ================= Ciclo de vida =================

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        SideStatus.Text = "Cargando motores…";
        // Con el servicio detenido o arrancando, las bases pueden no poder abrirse en solo lectura (SQLite 14): se espera
        // al servicio en lugar de mostrar un error técnico.
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                (_rt, _backend) = await Task.Run(Protection.ClientRuntime.Create);
                break;
            }
            catch (Microsoft.Data.Sqlite.SqliteException ex) when (ex.SqliteErrorCode == 14)
            {
                if (attempt >= 20)
                {
                    MessageBox.Show("No se pueden abrir los datos de Santalla AV: el servicio no está en marcha.\n\n" +
                        "Compruebe el servicio \"Santalla AV\" (services.msc) o vuelva a ejecutar el instalador.",
                        "Santalla AV", MessageBoxButton.OK, MessageBoxImage.Warning);
                    Close();
                    return;
                }
                SideStatus.Text = "Esperando al servicio de Santalla AV…";
                await Task.Delay(3000);
            }
        }
        _rt.Log.Line += line => Dispatcher.BeginInvoke(() => AppendLog(line));
        _tray = new System.Windows.Forms.NotifyIcon
        {
            Icon = System.Drawing.SystemIcons.Shield,
            Text = "Santalla AV",
            Visible = true,
        };
        _tray.DoubleClick += (_, _) => { Show(); WindowState = WindowState.Normal; Activate(); };

        // En modo cliente los motores los mantiene el servicio (clamd, reglas compiladas): la GUI no los arranca.
        if (!_rt.ReadOnly)
            await Task.Run(async () =>
            {
                if (_rt.Settings.ClamAv.Enabled && _rt.ClamAvManager.IsInstalled)
                    await _rt.ClamAvManager.EnsureDaemonAsync(_rt.ClamAv.Client, CancellationToken.None);
                _rt.ClamAv.Probe(force: true);
                await _rt.Yara.EnsureCompiledAsync(CancellationToken.None);
            });
        _lastCpu = Process.GetCurrentProcess().TotalProcessorTime;
        _lastCpuAt = DateTime.UtcNow;
        _resourceTimer.Tick += (_, _) => UpdateResources();
        _resourceTimer.Start();
        RtEvents.ItemsSource = _rtEvents;
        _rtTimer.Tick += async (_, _) => await RefreshRealtimeAsync();
        _rtTimer.Start();
        await RefreshRealtimeAsync();
        RefreshAll();
    }

    private void OnClosing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        _scanCts?.Cancel();
        _rtTimer.Stop();
        _sessionHost?.DisposeAsync().AsTask().Wait(TimeSpan.FromSeconds(10));
        _tray?.Dispose();
        _rt?.Dispose();
    }

    private void RefreshAll()
    {
        RefreshDashboard();
        RefreshHistory();
        RefreshQuarantine();
        RefreshIntel();
        RefreshExclusions();
        RefreshUpdates();
        LoadSettings();
    }

    // ================= Navegación =================

    private void OnNav(object sender, RoutedEventArgs e)
    {
        if (sender is not RadioButton { Tag: string tag } || Pages is null) return;
        var page = tag.StartsWith("scan:") ? "scan" : tag;
        Pages.SelectedItem = Pages.Items.Cast<TabItem>().First(t => (string)t.Tag == page);
        if (page == "scan") ConfigureScan(tag[5..]);
        if (_rt is null) return;
        switch (page)
        {
            case "dashboard": RefreshDashboard(); break;
            case "history": RefreshHistory(); break;
            case "quarantine": RefreshQuarantine(); break;
            case "intel": RefreshIntel(); break;
            case "exclusions": RefreshExclusions(); break;
            case "updates": RefreshUpdates(); break;
            case "settings": LoadSettings(); break;
            case "logs": OnReloadLogs(this, new RoutedEventArgs()); break;
        }
    }

    private void Navigate(string tag)
    {
        foreach (var rb in Nav.Children.OfType<RadioButton>())
            if ((string)rb.Tag == tag) rb.IsChecked = true;
    }

    // ================= Panel principal =================

    private bool _dashboardBusy;

    /// <summary>
    /// Los datos se reúnen fuera del hilo de interfaz: consultan bases SQLite compartidas con el servicio, leen
    /// las bases de firmas y sondean clamd. Antes se hacía en el hilo de interfaz y la ventana se congelaba
    /// hasta un minuto si clamd tardaba en responder (p. ej. mientras recargaba firmas).
    /// </summary>
    private async void RefreshDashboard()
    {
        if (_rt is null || _dashboardBusy) return;
        _dashboardBusy = true;
        try
        {
            var data = await Task.Run(() =>
            {
                var engines = Rt.Scanner.Engines;
                var malicious = Rt.Db.Operational.CountIncidents(Verdict.Malicious);
                return (
                    D: Rt.Dashboard(),
                    Engines: engines,
                    Unavailable: engines.Where(x => !x.IsAvailable).Select(x => x.Name).ToList(),
                    Malicious: malicious,
                    Suspicious: Rt.Db.Operational.CountIncidents(Verdict.Suspicious) - malicious,
                    Quarantined: Backend.QuarantineListAsync().GetAwaiter().GetResult().Count,
                    Last: Rt.Db.Operational.ScanHistory(1).FirstOrDefault(),
                    Vt: Rt.VirusTotal.Status(),
                    OpenThreats: Rt.Db.Operational.Incidents(500).Where(i => i.Verdict == Verdict.Malicious && i.Status == "Open").Select(i => i.Sha256).Distinct().Count());
            });
            ShowDashboard(data.D, data.Engines.Count, data.Unavailable, data.Malicious, data.Suspicious, data.Quarantined, data.Last, data.Vt, data.OpenThreats);
        }
        finally
        {
            _dashboardBusy = false;
        }
    }

    private void ShowDashboard(IntelDashboard d, int engineCount, List<string> unavailable, long malicious, long suspicious, int quarantined,
        Data.ScanHistoryRow? last, Intel.VirusTotal.VirusTotalStatus vt, int openThreats)
    {
        var available = engineCount - unavailable.Count;
        var outdated = d.LastUpdate is { } lu && DateTimeOffset.UtcNow - lu > TimeSpan.FromDays(7);
        (StatusHero.Background, HeroTitle.Text, HeroDetail.Text) = openThreats > 0
            ? ((Brush)FindResource("Bad"), $"{openThreats} amenaza(s) pendiente(s) de acción", "Revise el historial o la última lista de resultados y ponga en cuarentena lo detectado.")
            : outdated || available < engineCount - 1
                ? ((Brush)FindResource("Warn"), "Atención requerida", outdated ? "Las firmas tienen más de 7 días: actualice." : "Algún motor de detección no está disponible.")
                : _rtRunning
                    ? ((Brush)FindResource("Good"), "Protección activa", "Servicio en tiempo real en ejecución; análisis bajo demanda con firmas, YARA, ClamAV y heurística.")
                    : ((Brush)FindResource("Warn"), "Protección parcial: solo bajo demanda", _serviceSeen
                        ? "El servicio se está iniciando o algún monitor no arrancó; la protección en tiempo real aún no está activa."
                        : "El servicio de tiempo real no responde. Instálelo o inícielo para la protección continua.");

        CardProtection.Text = _rtRunning ? "Tiempo real" : "Bajo demanda";
        CardProtectionSub.Text = _rtSummary;
        CardLastScan.Text = last is null ? "Nunca" : last.Started.ToLocalTime().ToString("g");
        CardLastScanSub.Text = last is null ? "" : $"{last.Kind}: {last.Files:N0} archivos, {last.Detections} detecciones";
        CardThreats.Text = malicious.ToString();
        CardThreatsSub.Text = $"maliciosas · {suspicious} sospechosas";
        CardQuarantine.Text = quarantined.ToString();
        CardUpdate.Text = d.LastUpdate?.ToLocalTime().ToString("g") ?? "Sin datos";
        CardUpdateSub.Text = $"{d.TotalSignatures:N0} firmas locales · paquete {d.SignaturePackageVersion}";
        CardVt.Text = !vt.KeyConfigured ? "Sin clave" : vt.Enabled ? "Conectado" : "Desactivado";
        CardVtSub.Text = $"Uso hoy {vt.UsedToday}/{vt.DailyQuota} · pendientes {vt.Pending}";
        CardEngines.Text = $"{available}/{engineCount} activos";
        CardEnginesSub.Text = string.Join(", ", unavailable.Select(n => n + " ✘"));
        SideStatus.Text = openThreats > 0 ? $"⚠ {openThreats} amenaza(s)" : _rtRunning ? "Protegido (tiempo real)" : "Protección parcial";
        UpdateResources();
    }

    private void UpdateResources()
    {
        var p = Process.GetCurrentProcess();
        var now = DateTime.UtcNow;
        var cpu = p.TotalProcessorTime;
        var pct = (cpu - _lastCpu).TotalMilliseconds / Math.Max(1, (now - _lastCpuAt).TotalMilliseconds) / Environment.ProcessorCount * 100;
        (_lastCpu, _lastCpuAt) = (cpu, now);
        var clamMb = Process.GetProcessesByName("clamd").Sum(x => { using (x) return x.WorkingSet64; }) / (1024 * 1024);
        CardResources.Text = $"{pct:F0} % CPU";
        CardResourcesSub.Text = $"Santalla {p.WorkingSet64 / (1024 * 1024)} MB · clamd {clamMb} MB";
    }

    private void OnQuickScanNow(object sender, RoutedEventArgs e)
    {
        Navigate("scan:quick");
        OnStartScan(sender, e);
    }

    private void OnCloseBanner(object sender, RoutedEventArgs e) => Banner.Visibility = Visibility.Collapsed;

    private void Notify(string message, bool alert)
    {
        BannerText.Text = message;
        Banner.Background = new SolidColorBrush(alert ? Color.FromRgb(0xFD, 0xEC, 0xEC) : Color.FromRgb(0xE8, 0xF6, 0xEE));
        Banner.BorderBrush = (Brush)FindResource(alert ? "Bad" : "Good");
        Banner.Visibility = Visibility.Visible;
        if (alert && _tray is not null)
            _tray.ShowBalloonTip(8000, "Santalla AV", message, System.Windows.Forms.ToolTipIcon.Warning);
    }

    // ================= Tiempo real =================

    /// <summary>
    /// Estado del servicio SantallaAV por la tubería local; si no está instalado, la protección puede
    /// alojarse en esta sesión de la GUI (se detiene al cerrar la aplicación).
    /// </summary>
    private async Task RefreshRealtimeAsync()
    {
        if (_rt is null) return;
        Protection.ProtectionStatus? status;
        IReadOnlyList<Protection.ProtectionEvent> events;
        var svc = await Protection.ProtectionIpc.SendAsync(new("status"), TimeSpan.FromSeconds(1.5));
        if (svc?.Status is { } s)
        {
            _serviceSeen = true;
            status = s;
            events = (await Protection.ProtectionIpc.SendAsync(new("events", _lastEventId), TimeSpan.FromSeconds(1.5)))?.Events ?? [];
        }
        else
        {
            _serviceSeen = false;
            status = _sessionHost?.Status();
            events = _sessionHost?.Events.Since(_lastEventId) ?? [];
        }

        foreach (var e in events)
        {
            _lastEventId = Math.Max(_lastEventId, e.Id);
            _rtEvents.Insert(0, new EventRow(e));
            if (e.Severity >= Protection.EventSeverity.Threat) Notify($"{e.Title}{(e.Path is null ? "" : " — " + e.Path)} ({e.Action})", true);
        }
        while (_rtEvents.Count > 1000) _rtEvents.RemoveAt(_rtEvents.Count - 1);

        _rtRunning = status is { Running: true };
        RtStart.IsEnabled = !_serviceSeen && _sessionHost is null && !Rt.ReadOnly;
        RtStop.IsEnabled = _sessionHost is not null;
        if (status is { Running: true })
        {
            RtHero.Background = (Brush)FindResource("Good");
            RtTitle.Text = _serviceSeen ? "Protección en tiempo real activa (servicio)" : "Protección en tiempo real activa (esta sesión)";
            RtDetail.Text = $"{status.WatchedRoots} unidades/carpetas vigiladas · procesos: {status.ProcessMonitorMode} · señuelos: {status.Canaries} · " +
                            $"analizados {status.FilesScanned:N0} · amenazas {status.Threats} · cola {status.QueueLength}" +
                            (status.Warnings.Count > 0 ? "\n" + string.Join("\n", status.Warnings) : "");
            _rtSummary = $"{status.FilesScanned:N0} analizados · {status.Threats} amenazas";
        }
        else if (status is { Starting: true })
        {
            RtHero.Background = (Brush)FindResource("Warn");
            RtTitle.Text = "Protección en tiempo real iniciándose…";
            RtDetail.Text = "El servicio está cargando firmas y arrancando los monitores. Aún no protege en tiempo real.";
            _rtSummary = "Iniciándose";
        }
        else
        {
            RtHero.Background = (Brush)FindResource("Warn");
            RtTitle.Text = "Protección en tiempo real DESACTIVADA";
            RtDetail.Text = "El servicio SantallaAV no está instalado o no responde. Instálelo (scripts\\install.ps1) o actívela en esta sesión.";
            _rtSummary = "Tiempo real desactivado";
        }
        if (Pages.SelectedItem is TabItem { Tag: "realtime" }) FeedGrid.ItemsSource = Rt.Feeds.Status().Select(f => f with { LastRun = f.LastRun?.ToLocalTime() }).ToList();
    }

    private async void OnRtStart(object sender, RoutedEventArgs e)
    {
        if (_sessionHost is not null) return;
        RtStart.IsEnabled = false;
        _sessionHost = new Protection.ProtectionHost(Rt, "gui");
        await Task.Run(() => _sessionHost.StartAsync());
        await RefreshRealtimeAsync();
    }

    private async void OnRtStop(object sender, RoutedEventArgs e)
    {
        if (_sessionHost is null) return;
        var host = _sessionHost;
        _sessionHost = null;
        await host.DisposeAsync();
        await RefreshRealtimeAsync();
    }

    private async void OnFeedsNow(object sender, RoutedEventArgs e)
    {
        Notify("Actualizando fuentes de firmas en segundo plano (VirusShare puede tardar varios minutos)…", false);
        var r = await Backend.RunFeedsAsync(force: false);
        Notify(r.Message, !r.Ok);
        await RefreshRealtimeAsync();
        RefreshIntel();
    }

    // ================= Análisis =================

    private void ConfigureScan(string mode)
    {
        _scanKind = mode switch { "full" => ScanKind.Full, "custom" => ScanKind.Custom, _ => ScanKind.Quick };
        ScanTitle.Text = _scanKind switch { ScanKind.Full => "Análisis completo", ScanKind.Custom => "Análisis personalizado", _ => "Análisis rápido" };
        ScanHint.Text = _scanKind switch
        {
            ScanKind.Full => "Analiza todas las unidades fijas. Puede tardar horas; el equipo sigue siendo utilizable (prioridad baja).",
            ScanKind.Custom => "Elija carpetas o archivos concretos.",
            _ => "Descargas, escritorio, temporales, carpetas de inicio, entradas Run del registro y procesos en ejecución.",
        };
        var custom = _scanKind == ScanKind.Custom;
        ScanPick.Visibility = custom ? Visibility.Visible : Visibility.Collapsed;
        ScanPickFile.Visibility = ScanPick.Visibility;
        ScanTargets.Text = custom ? (_customPaths.Count == 0 ? "Ninguna ruta seleccionada." : string.Join("; ", _customPaths)) : "";
    }

    private void OnPickFolders(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog { Multiselect = true, Title = "Carpetas a analizar" };
        if (dlg.ShowDialog(this) == true) { _customPaths = dlg.FolderNames.ToList(); ConfigureScan("custom"); }
    }

    private void OnPickFiles(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Multiselect = true, Title = "Archivos a analizar" };
        if (dlg.ShowDialog(this) == true) { _customPaths = dlg.FileNames.ToList(); ConfigureScan("custom"); }
    }

    private async void OnStartScan(object sender, RoutedEventArgs e)
    {
        if (_scanCts is not null) return;
        if (_scanKind == ScanKind.Custom && _customPaths.Count == 0) { Notify("Seleccione al menos una carpeta o archivo.", false); return; }

        _scanRows.Clear();
        ScanDetail.Text = "";
        _scanCts = new CancellationTokenSource();
        ScanStart.IsEnabled = false;
        ScanCancel.IsEnabled = true;
        ScanProgressBar.IsIndeterminate = true;
        try
        {
            // Con servicio, el análisis lo hace el servicio con los motores ya cargados y solo sobre archivos que este
            // usuario puede leer; sin servicio, esta misma instancia.
            _scanJob = await Backend.StartScanAsync(_scanKind, _scanKind == ScanKind.Custom ? _customPaths : null, ScanUseReputation.IsChecked == true);
            var index = 0;
            while (true)
            {
                var s = await Backend.PollScanAsync(_scanJob, index);
                if (s is null) { Notify("El análisis dejó de responder.", true); break; }
                foreach (var r in s.Results) _scanRows.Add(new ScanRow(r));
                index = s.NextIndex;
                ScanProgressText.Text = $"{s.FilesScanned:N0} archivos · {s.Detections} detecciones · {s.CurrentFile}";
                if (s.Done)
                {
                    if (s.Error is not null) { Notify("El análisis falló: " + s.Error, true); break; }
                    var sum = s.Summary!;
                    ScanProgressText.Text = $"{(sum.Cancelled ? "Cancelado" : "Terminado")}: {sum.Files:N0} archivos en {sum.Seconds:F0} s · {sum.Malicious} maliciosos · {sum.Suspicious} sospechosos · {sum.Unknown} desconocidos · {sum.Errors} sin acceso";
                    Notify(sum.Malicious + sum.Suspicious > 0
                        ? $"Análisis terminado: {sum.Malicious} amenaza(s) maliciosa(s) y {sum.Suspicious} sospechosa(s). Revise la lista y decida la acción."
                        : "Análisis terminado sin amenazas detectadas.", sum.Malicious > 0);
                    break;
                }
                if (s.Results.Count == 0) await Task.Delay(500);
            }
        }
        catch (InvalidOperationException ex)
        {
            Notify(ex.Message, true);
        }
        finally
        {
            _scanCts.Dispose();
            _scanCts = null;
            _scanJob = 0;
            ScanStart.IsEnabled = true;
            ScanCancel.IsEnabled = false;
            ScanProgressBar.IsIndeterminate = false;
            RefreshDashboard();
        }
    }

    private async void OnCancelScan(object sender, RoutedEventArgs e)
    {
        if (_scanJob != 0) await Backend.CancelScanAsync(_scanJob);
    }

    private void OnScanSelection(object sender, SelectionChangedEventArgs e)
    {
        var rows = ScanGrid.SelectedItems.Cast<ScanRow>().ToList();
        ScanQuarantineSel.IsEnabled = rows.Any(r => r.Result.QuarantineId is null && r.Result.Target.ContainerPath is null);
        ScanWhitelistSel.IsEnabled = rows.Count > 0;
        if (rows.Count != 1) return;
        var r = rows[0].Result;
        var a = r.Assessment;
        ScanDetail.Text = $"{r.Target.LogicalPath}\nSHA-256: {r.Target.Hashes.Sha256}   Tamaño: {r.Target.Hashes.Size:N0} bytes\n" +
                          $"Veredicto: {ScanRow.VerdictLabel(a.Verdict)} ({a.Score}/100) · Gravedad: {a.Severity} · Evaluado: {a.AssessedAt.ToLocalTime():g}\n" +
                          $"Acción recomendada: {a.RecommendedAction}\n\n" +
                          string.Join("\n", a.Explanation.Select(x => "· " + x)) + "\n\n" +
                          string.Join("\n", a.Findings.Select(f => $"  [{f.Engine}] {f.RuleId} peso={f.Weight} conf={f.Confidence:F2} {f.Description} {f.Evidence}")) +
                          (r.Reputation is { Found: true } rep ? $"\n\n{rep.Source}: {rep.Malicious}/{rep.EnginesTotal} detecciones, etiqueta {rep.ThreatLabel}" : "");
    }

    private async void OnQuarantineSelected(object sender, RoutedEventArgs e)
    {
        var ok = 0;
        foreach (var row in ScanGrid.SelectedItems.Cast<ScanRow>().Where(r => r.Result.QuarantineId is null && r.Result.Target.ContainerPath is null).ToList())
        {
            var r = await Backend.QuarantineAsync(row.Result.Target.PhysicalPath, row.Result.Target.Hashes.Sha256,
                $"{row.VerdictText} ({row.Score})", row.Threat);
            if (r.Ok) { row.Result.QuarantineId = -1; ok++; }
            else MessageBox.Show(this, $"{row.Path}\n\n{r.Message}", "No se pudo aislar", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        ScanGrid.Items.Refresh();
        Notify($"{ok} archivo(s) puestos en cuarentena.", false);
        RefreshDashboard();
    }

    private async void OnWhitelistSelected(object sender, RoutedEventArgs e)
    {
        var rows = ScanGrid.SelectedItems.Cast<ScanRow>().ToList();
        if (MessageBox.Show(this, $"¿Marcar {rows.Count} archivo(s) como falso positivo? Sus hashes no volverán a detectarse.",
                "Lista blanca", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        foreach (var r in rows)
            if (!Report(await Backend.WhitelistAsync(r.Result.Target.Hashes.Sha256, $"Falso positivo marcado por el usuario: {r.Threat} ({r.Path})", add: true), "Lista blanca"))
                return;
        Notify($"{rows.Count} archivo(s) añadidos a la lista blanca.", false);
    }

    // ================= Historial =================

    private void RefreshHistory()
    {
        if (_rt is null) return;
        IncidentGrid.ItemsSource = Rt.Db.Operational.Incidents(500)
            .Select(i => new IncidentView(i.At.ToLocalTime(), ScanRow.VerdictLabel(i.Verdict), i.Score, i.ThreatName, $"{i.Action} / {i.Status}", i.Path)).ToList();
        ScanHistoryGrid.ItemsSource = Rt.Db.Operational.ScanHistory(100).Select(h => h with { Started = h.Started.ToLocalTime() }).ToList();
    }

    private async void OnCloseAlerts(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show(this, "¿Marcar todas las alertas abiertas como revisadas? El historial se conserva.", "Historial",
                MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        Report(await Backend.CloseAlertsAsync(), "Historial");
        RefreshHistory();
        RefreshDashboard();
    }

    // ================= Cuarentena =================

    private async void RefreshQuarantine()
    {
        if (_rt is null) return;
        var list = await Backend.QuarantineListAsync();
        QuarantineGrid.ItemsSource = list.Select(q => q with { QuarantinedAt = q.QuarantinedAt.ToLocalTime() }).ToList();
        QuarantineHint.Text = $"Archivos aislados y cifrados (AES-256-GCM) en {Rt.Paths.Quarantine}, accesibles solo para SYSTEM y Administradores. " +
                              "No pueden ejecutarse desde la cuarentena. Restaurar o eliminar requiere un administrador.";
    }

    private QuarantineEntry? SelectedQuarantine() => QuarantineGrid.SelectedItem as QuarantineEntry;

    private void OnRestore(object sender, RoutedEventArgs e) => Restore(null);

    private void OnRestoreAs(object sender, RoutedEventArgs e)
    {
        if (SelectedQuarantine() is not { } q) return;
        var dlg = new SaveFileDialog { FileName = Path.GetFileName(q.OriginalPath), Title = "Restaurar como…" };
        if (dlg.ShowDialog(this) == true) Restore(dlg.FileName);
    }

    private async void Restore(string? alternate)
    {
        if (SelectedQuarantine() is not { } q) return;
        if (MessageBox.Show(this, $"Va a restaurar un archivo detectado como {q.ThreatName ?? "amenaza"}:\n{q.OriginalPath}\n\nRestaure solo si está seguro de que es un falso positivo. ¿Continuar?",
                "Restaurar", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        var wl = MessageBox.Show(this, "¿Añadirlo también a la lista blanca para que no vuelva a detectarse?", "Restaurar",
            MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes;
        var r = await Backend.RestoreAsync(q.Id, alternate, wl);
        if (Report(r, "Restaurar")) Notify("Restaurado en " + r.Message, false);
        RefreshQuarantine();
    }

    private async void OnDeleteQuarantine(object sender, RoutedEventArgs e)
    {
        if (SelectedQuarantine() is not { } q) return;
        if (MessageBox.Show(this, $"Se eliminará DEFINITIVAMENTE:\n{q.OriginalPath}\n\nEsta acción no se puede deshacer. ¿Continuar?",
                "Eliminación definitiva", MessageBoxButton.YesNo, MessageBoxImage.Stop, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        Report(await Backend.DeleteQuarantineAsync(q.Id), "Eliminación definitiva");
        RefreshQuarantine();
    }

    private async void OnVerifyQuarantine(object sender, RoutedEventArgs e)
    {
        var r = await Backend.VerifyQuarantineAsync();
        MessageBox.Show(this, r.Message, "Integridad de la cuarentena", MessageBoxButton.OK, r.Ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    // ================= Inteligencia =================

    private void RefreshIntel()
    {
        if (_rt is null) return;
        var d = Rt.Dashboard();
        IntelSignatures.Text = d.TotalSignatures.ToString("N0");
        IntelSignaturesSub.Text = $"ClamAV {d.ClamAvSignatures - d.ClamAvUnofficialSignatures:N0} + no oficiales {d.ClamAvUnofficialSignatures:N0} · VirusShare {d.BulkHashes:N0} · hashes {d.HashSignatures:N0} · YARA {d.ActiveYaraRules:N0}";
        IntelLastUpdate.Text = d.LastUpdate?.ToLocalTime().ToString("g") ?? "—";
        IntelFamilies.Text = d.KnownThreatFamilies.ToString("N0");
        IntelIocs.Text = d.Indicators.ToString("N0");
        IntelYara.Text = d.ActiveYaraRules.ToString("N0");
        IntelYaraSub.Text = $"{Rt.Yara.LoadedRuleUnits} compiladas · {d.ProposedYaraRules} pendientes de validación";
        IntelBehavior.Text = d.BehaviorRules.ToString();
        IntelPackage.Text = d.SignaturePackageVersion == 0 ? "Sin paquete" : d.SignaturePackageVersion.ToString();
        IntelEndpoints.Text = d.Endpoints.Count == 0 ? "Este equipo" : d.Endpoints.Count.ToString();
        SourcesGrid.ItemsSource = d.Sources;
        LatestGrid.ItemsSource = d.LatestThreats;
        EndpointGrid.ItemsSource = d.Endpoints;
        IntelErrors.Text = d.RecentErrors.Count == 0 ? "Sin errores recientes." : string.Join("\n", d.RecentErrors);
    }

    private void OnRefreshIntel(object sender, RoutedEventArgs e) => RefreshIntel();

    private async void OnClamUpdate(object sender, RoutedEventArgs e)
    {
        var r = await Backend.ClamAvUpdateAsync();
        MessageBox.Show(this, r.Message, r.Ok ? "FreshClam" : "FreshClam — error", MessageBoxButton.OK, r.Ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
        RefreshIntel();
    }

    // ================= Exclusiones =================

    private void RefreshExclusions()
    {
        if (_rt is null) return;
        ExclusionList.ItemsSource = CurrentSettings().Exclusions.ToList();
        WhitelistGrid.ItemsSource = Rt.Db.Operational.Whitelist().Select(w => new { w.Sha256, w.Reason, At = w.At.ToLocalTime() }).ToList();
    }

    private async void OnAddExclusion(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog { Title = "Carpeta a excluir del análisis" };
        if (dlg.ShowDialog(this) != true) return;
        Report(await Backend.ExclusionAsync(dlg.FolderName, add: true), "Exclusiones");
        RefreshExclusions();
    }

    private async void OnRemoveExclusion(object sender, RoutedEventArgs e)
    {
        if (ExclusionList.SelectedItem is not string path) return;
        Report(await Backend.ExclusionAsync(path, add: false), "Exclusiones");
        RefreshExclusions();
    }

    private async void OnRemoveWhitelist(object sender, RoutedEventArgs e)
    {
        if (WhitelistGrid.SelectedItem is null) return;
        var sha = (string)WhitelistGrid.SelectedItem.GetType().GetProperty("Sha256")!.GetValue(WhitelistGrid.SelectedItem)!;
        Report(await Backend.WhitelistAsync(sha, "retirada por el usuario", add: false), "Lista blanca");
        RefreshExclusions();
    }

    // ================= Actualizaciones =================

    private void RefreshUpdates()
    {
        if (_rt is null) return;
        var s = CurrentSettings().Updates;
        UpdateInfo.Text = $"Versión de inteligencia instalada: {Rt.Updater.InstalledVersion}\nCanal: {s.Channel ?? "(no configurado)"}\nClave pública de verificación: {(string.IsNullOrEmpty(s.PublicKeyPem) ? "(no configurada — no se aceptará ningún paquete)" : "configurada")}";
        UpdateGrid.ItemsSource = Rt.Db.Operational.UpdateHistory(100).Select(h => h with { At = h.At.ToLocalTime() }).ToList();
    }

    private async void OnCheckUpdates(object sender, RoutedEventArgs e)
    {
        var r = await Backend.CheckUpdatesAsync();
        Notify(r.Message, !r.Ok);
        RefreshUpdates();
        RefreshIntel();
    }

    private async void OnApplyLocalPackage(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Filter = "Paquete Santalla (*.zip)|*.zip", Title = "Paquete de inteligencia firmado" };
        if (dlg.ShowDialog(this) != true) return;
        Report(await Backend.ApplyPackageAsync(dlg.FileName), "Paquete de inteligencia");
        RefreshUpdates();
    }

    private async void OnSetChannel(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog { Title = "Carpeta del canal de actualización (local o de red)" };
        if (dlg.ShowDialog(this) != true) return;
        Report(await Backend.UpdateSettingsAsync(new Protection.SettingsPatch { UpdateChannel = dlg.FolderName }), "Canal de actualización");
        RefreshUpdates();
    }

    private async void OnTrustKey(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Filter = "Clave pública PEM (*.pem)|*.pem", Title = "Clave pública de firma de paquetes" };
        if (dlg.ShowDialog(this) != true) return;
        Report(await Backend.UpdateSettingsAsync(new Protection.SettingsPatch { UpdatePublicKeyPem = File.ReadAllText(dlg.FileName) }), "Clave de verificación");
        RefreshUpdates();
    }

    private async void OnRollback(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show(this, "¿Revertir la inteligencia a la copia anterior a la última actualización?", "Revertir",
                MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        Report(await Backend.RollbackAsync(), "Revertir");
        RefreshUpdates();
    }

    // ================= Configuración =================

    private void LoadSettings()
    {
        if (_rt is null) return;
        var s = CurrentSettings();
        SetOnMalicious.SelectedItem = s.Actions.OnMalicious;
        SetOnSuspicious.SelectedItem = s.Actions.OnSuspicious;
        SetMalThreshold.Text = s.Scoring.MaliciousThreshold.ToString();
        SetSusThreshold.Text = s.Scoring.SuspiciousThreshold.ToString();
        SetVtEngines.Text = s.Scoring.VirusTotalMaliciousEngines.ToString();
        SetVtEnabled.IsChecked = s.VirusTotal.Enabled;
        SetClamEnabled.IsChecked = s.ClamAv.Enabled;
        SetVtKeyInfo.Text = (Rt.Secrets.Has(SecretStore.VirusTotalKey) ? "Clave configurada" : "Sin clave") +
                            " (deje el campo vacío para conservarla)" +
                            (s.VirusTotal.LicenseBlocked ? " · La API pública de VirusTotal no está permitida en el perfil comercial." : "");
    }

    private async void OnSaveSettings(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(SetMalThreshold.Text, out var mal) || !int.TryParse(SetSusThreshold.Text, out var sus) || !int.TryParse(SetVtEngines.Text, out var vte))
        {
            MessageBox.Show(this, "Valores no válidos: los umbrales deben ser números.", "Configuración");
            return;
        }
        var patch = new Protection.SettingsPatch
        {
            OnMalicious = (ThreatAction)SetOnMalicious.SelectedItem,
            OnSuspicious = (ThreatAction)SetOnSuspicious.SelectedItem,
            MaliciousThreshold = mal,
            SuspiciousThreshold = sus,
            VirusTotalMaliciousEngines = vte,
            VirusTotalEnabled = SetVtEnabled.IsChecked == true,
            ClamAvEnabled = SetClamEnabled.IsChecked == true,
        };
        if (!Report(await Backend.UpdateSettingsAsync(patch), "Configuración")) return;
        if (SetVtKey.Password.Length > 0)
        {
            var ok = Report(await Backend.SetSecretAsync(SecretStore.VirusTotalKey, SetVtKey.Password), "Clave de VirusTotal");
            SetVtKey.Clear();
            if (!ok) return;
        }
        LoadSettings();
        Notify("Configuración guardada. Algunos cambios (umbrales, motores) se aplican al reiniciar el servicio.", false);
    }

    // ================= Registros =================

    private void OnReloadLogs(object sender, RoutedEventArgs e)
    {
        if (_rt is null) return;
        var file = Directory.GetFiles(Rt.Paths.Logs, "santalla-*.log").OrderDescending().FirstOrDefault();
        if (file is null) { LogBox.Text = "Sin registros."; return; }
        using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var sr = new StreamReader(fs);
        var lines = sr.ReadToEnd().Split('\n');
        LogBox.Text = string.Join("\n", lines.TakeLast(1500));
        LogBox.ScrollToEnd();
    }

    private void AppendLog(string line)
    {
        if (LogBox.Text.Length > 400_000) LogBox.Text = LogBox.Text[^200_000..];
        LogBox.AppendText(line + "\n");
    }

    private void OnOpenLogs(object sender, RoutedEventArgs e) =>
        Process.Start(new ProcessStartInfo("explorer.exe", Rt.Paths.Logs) { UseShellExecute = true });
}
