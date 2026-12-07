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
    private string ConfigDirectory => Path.Combine(paths.Root, "clamav", "etc");
    private string StampFile => Path.Combine(paths.Root, "clamav", "last-freshclam.txt");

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
        foreach (var f in Directory.EnumerateFiles(DatabaseDirectory).Where(f => UnofficialExtensions.Contains(Path.GetExtension(f).ToLowerInvariant())))
        {
            long n = 0;
            foreach (var line in File.ReadLines(f)) if (line.Length > 0 && line[0] != '#') n++;
            list.Add((Path.GetFileName(f), n));
        }
        return list;
    }

    public void WriteConfigs()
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
            DatabaseDirectory {DatabaseDirectory}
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
        if (await client.PingAsync(ct)) return true;
        if (ClamdExe is null) return false;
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
        if (ReadDatabases().Count == 0)
        {
            log.Warn("clamd no arrancado: no hay bases de firmas (ejecute 'santalla clamav update').");
            return false;
        }
        WriteConfigs();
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
        // Cargar ~8 M de firmas tarda entre 10 s y 60 s según el equipo.
        for (var i = 0; i < 120 && !p.HasExited; i++)
        {
            await Task.Delay(1000, ct);
            if (await client.PingAsync(ct)) return true;
        }
        log.Error("clamd no respondió tras 120 s");
        return false;
    }

    /// <summary>Lee la cabecera de 512 bytes de cada .cvd/.cld: "ClamAV-VDB:fecha:versión:nºfirmas:…".</summary>
    public IReadOnlyList<ClamAvDatabaseInfo> ReadDatabases()
    {
        var list = new List<ClamAvDatabaseInfo>();
        if (!Directory.Exists(DatabaseDirectory)) return list;
        foreach (var f in Directory.EnumerateFiles(DatabaseDirectory).Where(f => f.EndsWith(".cvd") || f.EndsWith(".cld")))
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
