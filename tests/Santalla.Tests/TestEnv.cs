using System.Text;
using Santalla.Core.Config;
using Santalla.Core.Models;
using Santalla.Host;

namespace Santalla.Tests;

/// <summary>Entorno aislado: directorio de datos temporal propio y sin Internet ni ClamAV.</summary>
public sealed class TestEnv : IDisposable
{
    /// <summary>
    /// Raíz de las pruebas: .lab	est-runs del repositorio, fuera de %TEMP%. Si Santalla AV está instalado como
    /// servicio, %TEMP% se analiza para cualquier tipo de archivo y las muestras simuladas acababan en su cuarentena.
    /// </summary>
    public static string BaseDir { get; } = FindBaseDir();

    private static string FindBaseDir()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (System.IO.File.Exists(Path.Combine(d.FullName, "Santalla.sln"))) return Path.Combine(d.FullName, ".lab", "test-runs");
        return Path.Combine(Path.GetTempPath(), "santalla-tests");
    }

    public static string NewDir(string prefix)
    {
        var dir = Path.Combine(BaseDir, prefix + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(dir);
        return dir;
    }

    public string Root { get; } = Path.Combine(BaseDir, Guid.NewGuid().ToString("N")[..10]);
    public string Work => Path.Combine(Root, "work");
    public SantallaPaths Paths { get; }

    public TestEnv(Action<SantallaSettings>? configure = null)
    {
        Directory.CreateDirectory(Work);
        Paths = new SantallaPaths(Path.Combine(Root, "data"));
        Paths.EnsureCreated();
        var s = new SantallaSettings();
        s.ClamAv.Enabled = false;
        // Las pruebas de conectores cubren todas las fuentes; el perfil comercial tiene sus propias pruebas.
        s.Licensing.Profile = UsageProfile.PersonalResearch;
        // Las pruebas nunca descargan fuentes ni tocan carpetas/registro reales del usuario.
        (s.Feeds.VirusShareEnabled, s.Feeds.LolDriversEnabled, s.Feeds.ClamAvUnofficialEnabled) = (false, false, false);
        (s.AbuseCh.FeodoEnabled, s.AbuseCh.YaraifyEnabled) = (false, false);
        (s.RealTime.WatchAllFixedDrives, s.RealTime.WatchDefaultUserFolders) = (false, false);
        (s.RealTime.ProcessMonitor, s.RealTime.PersistenceMonitor, s.RealTime.TamperMonitor, s.RealTime.RansomwareCanaries, s.RealTime.NetworkMonitor)
            = (false, false, false, false, false);
        configure?.Invoke(s);
        s.Save(Paths.SettingsFile);
    }

    /// <summary>
    /// Regla YARA exclusiva de las pruebas (no se distribuye): su marcador no coincide con ninguna regla del producto,
    /// así que el servicio instalado no interfiere con las muestras de la suite.
    /// </summary>
    private const string TestRule = """
        rule Santalla_UnitTest_Marker
        {
            meta:
                threat_name = "Santalla.Test.Marker"
                severity = 100
                confidence = "1.0"
            strings:
                $m = "SANTALLA-UNITTEST-MARKER-41d2e8"
            condition:
                $m
        }
        """;

    public SantallaRuntime Runtime()
    {
        var rt = new SantallaRuntime(Paths);
        rt.Db.Yara.Add(new Core.Models.YaraRuleSource("santalla_unittest", "local", "Santalla-Proprietary", TestRule), Core.Models.ValidationState.Active);
        return rt;
    }

    public string File(string name, string content) => File(name, Encoding.UTF8.GetBytes(content));

    public string File(string name, byte[] content)
    {
        var p = Path.Combine(Work, name);
        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
        System.IO.File.WriteAllBytes(p, content);
        return p;
    }

    /// <summary>Marcador inofensivo que detecta la regla de prueba Santalla_UnitTest_Marker.</summary>
    public static string LabMarker => "SANTALLA-UNITTEST-MARKER-41d2e8";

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
