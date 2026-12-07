using System.Text;
using Santalla.Core.Config;
using Santalla.Core.Models;
using Santalla.Host;

namespace Santalla.Tests;

/// <summary>Entorno aislado: directorio de datos temporal propio y sin Internet ni ClamAV.</summary>
public sealed class TestEnv : IDisposable
{
    public string Root { get; } = Path.Combine(Path.GetTempPath(), "santalla-tests", Guid.NewGuid().ToString("N")[..10]);
    public string Work => Path.Combine(Root, "work");
    public SantallaPaths Paths { get; }

    public TestEnv(Action<SantallaSettings>? configure = null)
    {
        Directory.CreateDirectory(Work);
        Paths = new SantallaPaths(Path.Combine(Root, "data"));
        Paths.EnsureCreated();
        var s = new SantallaSettings();
        s.ClamAv.Enabled = false;
        // Las pruebas nunca descargan fuentes ni tocan carpetas/registro reales del usuario.
        (s.Feeds.VirusShareEnabled, s.Feeds.LolDriversEnabled, s.Feeds.ClamAvUnofficialEnabled) = (false, false, false);
        (s.AbuseCh.FeodoEnabled, s.AbuseCh.YaraifyEnabled) = (false, false);
        (s.RealTime.WatchAllFixedDrives, s.RealTime.WatchDefaultUserFolders) = (false, false);
        (s.RealTime.ProcessMonitor, s.RealTime.PersistenceMonitor, s.RealTime.TamperMonitor, s.RealTime.RansomwareCanaries, s.RealTime.NetworkMonitor)
            = (false, false, false, false, false);
        configure?.Invoke(s);
        s.Save(Paths.SettingsFile);
    }

    public SantallaRuntime Runtime() => new(Paths);

    public string File(string name, string content) => File(name, Encoding.UTF8.GetBytes(content));

    public string File(string name, byte[] content)
    {
        var p = Path.Combine(Work, name);
        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
        System.IO.File.WriteAllBytes(p, content);
        return p;
    }

    /// <summary>Marcador inofensivo que detecta la regla Santalla_Lab_Simulated_Malware (literal invertido en el fuente).</summary>
    public static string LabMarker => new string("a9c3f7-ERAWLAM-DETALUMIS-BAL-ALLATNAS".Reverse().ToArray());

    public static ScanTarget Target(string path, string? logical = null) => new()
    {
        PhysicalPath = path,
        LogicalPath = logical ?? path,
        Hashes = Engine.Hashing.FileHasher.Compute(path),
    };

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try { Directory.Delete(Root, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}
