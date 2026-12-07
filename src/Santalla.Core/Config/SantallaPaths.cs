namespace Santalla.Core.Config;

/// <summary>Ubicaciones de datos en tiempo de ejecución.</summary>
public sealed class SantallaPaths
{
    public string Root { get; }
    public string Db => Path.Combine(Root, "db");
    public string Rules => Path.Combine(Root, "rules");
    public string ActiveRules => Path.Combine(Rules, "active");
    public string Updates => Path.Combine(Root, "updates");
    public string Backups => Path.Combine(Updates, "backup");
    public string Quarantine => Path.Combine(Root, "quarantine");
    public string Secrets => Path.Combine(Root, "secrets");
    public string Logs => Path.Combine(Root, "logs");
    public string Temp => Path.Combine(Root, "tmp");
    public string HashSets => Path.Combine(Root, "hashsets");
    public string Feeds => Path.Combine(Root, "feeds");
    public string SettingsFile => Path.Combine(Root, "settings.json");

    public string SignaturesDb => Path.Combine(Db, "signatures.db");
    public string IntelDb => Path.Combine(Db, "intel.db");
    public string BehaviorDb => Path.Combine(Db, "behavior.db");
    public string YaraDb => Path.Combine(Db, "yara.db");
    public string OperationalDb => Path.Combine(Db, "santalla.db");

    public SantallaPaths(string root)
    {
        Root = Path.GetFullPath(root);
    }

    /// <summary>
    /// %SANTALLA_HOME% si está definido; si no, %ProgramData%\SantallaAV cuando es escribible
    /// (servicio/administrador) y en otro caso %LOCALAPPDATA%\SantallaAV.
    /// </summary>
    public static SantallaPaths Default()
    {
        var env = Environment.GetEnvironmentVariable("SANTALLA_HOME");
        if (!string.IsNullOrWhiteSpace(env)) return new SantallaPaths(env);

        var programData = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SantallaAV");
        if (IsWritable(programData)) return new SantallaPaths(programData);
        return new SantallaPaths(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SantallaAV"));
    }

    /// <summary>
    /// Directorios propios de Santalla en este equipo (datos y programa). Nunca se analizan: contienen reglas
    /// compiladas y bases de firmas que, por definición, incluyen fragmentos de malware.
    /// </summary>
    public IReadOnlyList<string> SelfRoots() =>
    [
        Root,
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SantallaAV"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SantallaAV"),
        AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar),
    ];

    public void EnsureCreated()
    {
        foreach (var d in new[] { Root, Db, Rules, ActiveRules, Updates, Backups, Quarantine, Secrets, Logs, Temp, HashSets, Feeds })
            Directory.CreateDirectory(d);
    }

    private static bool IsWritable(string dir)
    {
        try
        {
            Directory.CreateDirectory(dir);
            var probe = Path.Combine(dir, $".probe-{Guid.NewGuid():N}");
            File.WriteAllText(probe, "");
            File.Delete(probe);
            return true;
        }
        catch
        {
            return false;
        }
    }
}
