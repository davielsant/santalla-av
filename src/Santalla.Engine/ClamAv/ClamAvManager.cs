using System.Diagnostics;
using System.Text;
using Santalla.Core.Abstractions;
using Santalla.Core.Config;

namespace Santalla.Engine.ClamAv;

public sealed record ClamAvDatabaseInfo(string Name, int Version, int Signatures, DateTimeOffset? BuildTime);

/// <summary>
/// Gestiona los procesos oficiales de ClamAV: arranque de clamd y actualización con freshclam.
/// Las bases CVD/CLD se descargan en cada equipo desde el CDN oficial; Santalla no las redistribuye.
/// </summary>
public sealed class ClamAvManager(ClamAvSettings settings, SantallaPaths paths, ISantallaLog log)
{
    /// <summary>El CDN de ClamAV bloquea IPs que comprueban más de una vez por hora.</summary>
    public static readonly TimeSpan MinUpdateInterval = TimeSpan.FromHours(1);

    public string DatabaseDirectory => Path.Combine(paths.Root, "clamav", "db");
    /// <summary>Carpeta que carga clamd cuando el perfil de uso no permite todas las bases presentes: solo las permitidas.</summary>
    private string LoadDirectory => Path.Combine(paths.Root, "clamav", "db-active");
    private string ConfigDirectory => Path.Combine(paths.Root, "clamav", "etc");
    private string StampFile => Path.Combine(paths.Root, "clamav", "last-freshclam.txt");
    /// <summary>Conjunto de bases con el que se arrancó el clamd actual (para reiniciarlo si el perfil lo cambia).</summary>
    private string LoadedStamp => Path.Combine(paths.Root, "clamav", "loaded.txt");

    private static bool IsDatabaseFile(string f) =>
        f.EndsWith(".cvd", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".cld", StringComparison.OrdinalIgnoreCase)
        || UnofficialExtensions.Contains(Path.GetExtension(f).ToLowerInvariant());

    /// <summary>Bases presentes en el disco que el perfil de uso no permite cargar.</summary>
    public IReadOnlyList<string> BlockedDatabases() =>
        !Directory.Exists(DatabaseDirectory) ? [] :
        Directory.EnumerateFiles(DatabaseDirectory).Where(IsDatabaseFile).Select(Path.GetFileName)
            .Where(n => !settings.DatabaseAllowed(n!)).Select(n => n!).Order().ToList();

    private List<string> AllowedDatabaseFiles() =>
        !Directory.Exists(DatabaseDirectory) ? [] :
        Directory.EnumerateFiles(DatabaseDirectory).Where(IsDatabaseFile).Where(f => settings.DatabaseAllowed(Path.GetFileName(f))).Order().ToList();

    /// <summary>
    /// Carpeta que debe cargar clamd: la de las bases si todas están permitidas; si no, una carpeta aparte con enlaces
    /// (o copias) solo de las permitidas. clamd carga todo lo que hay en su DatabaseDirectory.
    /// </summary>
    private string PrepareLoadDirectory(List<string> allowed)
    {
        if (BlockedDatabases().Count == 0)
        {
            if (Directory.Exists(LoadDirectory)) Directory.Delete(LoadDirectory, recursive: true);
            return DatabaseDirectory;
        }
        if (Directory.Exists(LoadDirectory)) Directory.Delete(LoadDirectory, recursive: true);
        Directory.CreateDirectory(LoadDirectory);
        foreach (var f in allowed)
        {
            var link = Path.Combine(LoadDirectory, Path.GetFileName(f));
            if (!CreateHardLinkW(link, f, IntPtr.Zero)) File.Copy(f, link);
        }
        return LoadDirectory;
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateHardLinkW(string newLink, string existing, IntPtr security);

    private static string Fingerprint(IEnumerable<string> files) =>
        string.Join("\n", files.Select(f => $"{Path.GetFileName(f)}:{new FileInfo(f).Length}"));

    /// <summary>Detiene los clamd de esta instalación (solo los que se ejecutan desde nuestro clamd.exe).</summary>
    private void StopOwnDaemons()
    {
        foreach (var p in Process.GetProcessesByName("clamd"))
        {
            using (p)
            {
                try
                {
                    if (!string.Equals(p.MainModule?.FileName, ClamdExe, StringComparison.OrdinalIgnoreCase)) continue;
                    p.Kill();
                    p.WaitForExit(15000);
                }
                catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception) { }
            }
        }
    }

    public string? ClamdExe => ToolLocator.Find(settings.BinDirectory, "clamav", "clamd.exe");
    public string? FreshclamExe => ToolLocator.Find(settings.BinDirectory, "clamav", "freshclam.exe");
    public string? ClamscanExe => ToolLocator.Find(settings.BinDirectory, "clamav", "clamscan.exe");
    public bool IsInstalled => ClamdExe is not null && FreshclamExe is not null;

    public static readonly string[] UnofficialExtensions = [".ndb", ".hdb", ".hsb", ".ldb", ".cdb", ".ftm", ".ign2", ".fp", ".sfp", ".mdb", ".msb"];

    /// <summary>
    /// Comprueba que una base de firmas carga en ClamAV antes de instalarla (una base corrupta impediría
    /// arrancar clamd). Devuelve null si es válida.
    /// </summary>
    public async Task<string?> ValidateDatabaseAsync(string databaseFile, CancellationToken ct)
    {
        if (ClamscanExe is null) return "clamscan.exe no encontrado";
        var probeDir = Path.Combine(paths.Temp, "clamprobe");
        Directory.CreateDirectory(probeDir);
        var probe = Path.Combine(probeDir, "empty.txt");
        if (!File.Exists(probe)) await File.WriteAllTextAsync(probe, "santalla", ct);
        var r = await ToolLocator.RunAsync(ClamscanExe, [$"--database={databaseFile}", "--no-summary", "--stdout", probe], TimeSpan.FromMinutes(5), ct);
        // 0 = limpio, 1 = detectado; 2 = error (base inválida).
        return r.ExitCode is 0 or 1 ? null : Core.Validation.Clip((r.StdOut + r.StdErr).Trim(), 500);
    }

    /// <summary>Bases no oficiales instaladas (nombre, número de firmas = líneas no vacías ni comentarios).</summary>
    public IReadOnlyList<(string Name, long Signatures)> UnofficialDatabases()
    {
        var list = new List<(string, long)>();
        if (!Directory.Exists(DatabaseDirectory)) return list;
        foreach (var f in Directory.EnumerateFiles(DatabaseDirectory).Where(f => UnofficialExtensions.Contains(Path.GetExtension(f).ToLowerInvariant()))
                     .Where(f => settings.DatabaseAllowed(Path.GetFileName(f))))
        {
            long n = 0;
            foreach (var line in File.ReadLines(f)) if (line.Length > 0 && line[0] != '#') n++;
            list.Add((Path.GetFileName(f), n));
        }
        return list;
    }

    public void WriteConfigs(string? clamdDatabaseDirectory = null)
    {
        Directory.CreateDirectory(DatabaseDirectory);
        Directory.CreateDirectory(ConfigDirectory);
        var logs = Path.Combine(paths.Logs);
        File.WriteAllText(Path.Combine(ConfigDirectory, "freshclam.conf"), $"""
            DatabaseDirectory {DatabaseDirectory}
            UpdateLogFile {Path.Combine(logs, "freshclam.log")}
            DatabaseMirror database.clamav.net
            ScriptedUpdates yes
            Checks 1
            """, Encoding.ASCII);
        File.WriteAllText(Path.Combine(ConfigDirectory, "clamd.conf"), $"""
            DatabaseDirectory {clamdDatabaseDirectory ?? DatabaseDirectory}
            TCPSocket {settings.Port}
            TCPAddr {settings.Host}
            LogFile {Path.Combine(logs, "clamd.log")}
            LogTime yes
            MaxScanSize 400M
            MaxFileSize 200M
            StreamMaxLength {Math.Max(1, settings.MaxStreamBytes / (1024 * 1024))}M
            MaxThreads 4
            """, Encoding.ASCII);
    }

    /// <summary>Ejecuta freshclam respetando el intervalo mínimo. Devuelve (ok, salida).</summary>
    public async Task<(bool Ok, string Output)> UpdateSignaturesAsync(bool force, CancellationToken ct)
    {
        if (FreshclamExe is null) return (false, "freshclam.exe no encontrado");
        if (!force && File.Exists(StampFile) && DateTime.UtcNow - File.GetLastWriteTimeUtc(StampFile) < MinUpdateInterval)
            return (true, "Omitido: la última comprobación fue hace menos de 1 hora (límite del CDN de ClamAV).");
        WriteConfigs();
        var r = await ToolLocator.RunAsync(FreshclamExe,
            [$"--config-file={Path.Combine(ConfigDirectory, "freshclam.conf")}", "--stdout"], TimeSpan.FromMinutes(20), ct);
        await File.WriteAllTextAsync(StampFile, DateTimeOffset.UtcNow.ToString("O"), ct);
        var ok = r.ExitCode == 0;
        (ok ? (Action<string>)log.Info : log.Warn)($"freshclam terminó con código {r.ExitCode}");
        return (ok, (r.StdOut + r.StdErr).Trim());
    }

    /// <summary>Arranca clamd si no está respondiendo. Requiere que existan firmas descargadas.</summary>
    public async Task<bool> EnsureDaemonAsync(ClamdClient client, CancellationToken ct)
    {
        if (ClamdExe is null) return await client.PingAsync(ct);
        // Si el perfil de uso cambió el conjunto de bases permitido, el clamd en marcha (que sobrevive a los reinicios
        // del servicio) se detiene para que no siga usando bases que ya no están permitidas.
        var allowed = AllowedDatabaseFiles();
        var expected = Fingerprint(allowed);
        var loaded = File.Exists(LoadedStamp) ? await File.ReadAllTextAsync(LoadedStamp, ct) : null;
        if (await client.PingAsync(ct))
        {
            if (loaded is null || loaded == expected) return true;
            log.Info("clamd: el conjunto de bases permitido por el perfil de uso cambió; se reinicia");
            StopOwnDaemons();
        }
        if (allowed.Count == 0)
        {
            var blocked = BlockedDatabases();
            if (blocked.Count > 0) log.Warn($"clamd no arrancado: las bases presentes no están permitidas por el perfil de uso ({string.Join(", ", blocked)}).");
            StopOwnDaemons();
            return false;
        }
        // Un clamd que aún está cargando firmas no responde al ping durante 20-60 s: se espera a ese proceso
        // en lugar de lanzar otro (varios clamd compiten por el puerto, la RAM y la CPU).
        var loading = Process.GetProcessesByName("clamd");
        if (loading.Length > 0)
        {
            foreach (var existing in loading) existing.Dispose();
            for (var i = 0; i < 120; i++)
            {
                await Task.Delay(1000, ct);
                if (await client.PingAsync(ct)) return true;
                if (Process.GetProcessesByName("clamd").Length == 0) break;
            }
            if (await client.PingAsync(ct)) return true;
            if (Process.GetProcessesByName("clamd").Length > 0)
            {
                log.Error("Hay un clamd en ejecución que no responde; no se inicia otro");
                return false;
            }
        }
        if (ReadDatabases().Count == 0 && UnofficialDatabases().Count == 0)
        {
            log.Warn("clamd no arrancado: no hay bases de firmas (ejecute 'santalla clamav update').");
            return false;
        }
        WriteConfigs(PrepareLoadDirectory(allowed));
        await File.WriteAllTextAsync(LoadedStamp, expected, ct);
        var psi = new ProcessStartInfo(ClamdExe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(ClamdExe)!,
        };
        psi.ArgumentList.Add($"--config-file={Path.Combine(ConfigDirectory, "clamd.conf")}");
        psi.ArgumentList.Add("--foreground");
        var p = Process.Start(psi);
        if (p is null) return false;
        log.Info($"clamd iniciado (pid {p.Id}); cargando firmas…");
        // Cargar ~8 M de firmas tarda entre 10 s y 60 s en un equipo actual, pero más de 2 min con 2 núcleos lentos
        // (medido en una VM con Windows 11 y 2 vCPU).
        for (var i = 0; i < 300 && !p.HasExited; i++)
        {
            await Task.Delay(1000, ct);
            if (await client.PingAsync(ct)) return true;
        }
        log.Error(p.HasExited ? $"clamd terminó durante la carga de firmas (código {p.ExitCode})" : "clamd no respondió tras 300 s");
        return false;
    }

    /// <summary>Lee la cabecera de 512 bytes de cada .cvd/.cld: "ClamAV-VDB:fecha:versión:nºfirmas:…".</summary>
    public IReadOnlyList<ClamAvDatabaseInfo> ReadDatabases()
    {
        var list = new List<ClamAvDatabaseInfo>();
        if (!Directory.Exists(DatabaseDirectory)) return list;
        foreach (var f in Directory.EnumerateFiles(DatabaseDirectory).Where(f => f.EndsWith(".cvd") || f.EndsWith(".cld"))
                     .Where(f => settings.DatabaseAllowed(Path.GetFileName(f))))
        {
            var info = ParseHeader(f);
            if (info is not null) list.Add(info);
        }
        return list;
    }

    public static ClamAvDatabaseInfo? ParseHeader(string file)
    {
        try
        {
            using var fs = File.OpenRead(file);
            var buf = new byte[512];
            if (fs.Read(buf, 0, 512) < 512) return null;
            var header = Encoding.ASCII.GetString(buf).TrimEnd('\0', ' ');
            var parts = header.Split(':');
            if (parts.Length < 4 || parts[0] != "ClamAV-VDB") return null;
            DateTimeOffset? built = ParseCvdDate(parts[1]);
            return new ClamAvDatabaseInfo(Path.GetFileName(file), int.Parse(parts[2]), int.Parse(parts[3]), built);
        }
        catch (Exception ex) when (ex is IOException or FormatException)
        {
            return null;
        }
    }

    /// <summary>Formato de la cabecera CVD: "07 Dec 2026 09-21 +0000".</summary>
    public static DateTimeOffset? ParseCvdDate(string s)
    {
        var p = s.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (p.Length != 5 || p[4].Length != 5) return null;
        var normalized = $"{p[0]} {p[1]} {p[2]} {p[3].Replace('-', ':')} {p[4][..3]}:{p[4][3..]}";
        return DateTimeOffset.TryParseExact(normalized, "dd MMM yyyy HH:mm zzz", System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.None, out var d) ? d : null;
    }
}
