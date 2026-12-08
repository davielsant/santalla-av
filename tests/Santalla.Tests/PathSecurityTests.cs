using System.Diagnostics;
using Santalla.Core;

namespace Santalla.Tests;

/// <summary>Fase A: un proceso privilegiado solo confía en rutas que un usuario sin privilegios no puede alterar.</summary>
public class PathSecurityTests : IDisposable
{
    private readonly string _dir = TestEnv.NewDir("pathsec-");

    [Fact]
    public void System_binaries_are_trusted_and_user_files_are_not()
    {
        Assert.Null(PathSecurity.Explain(Path.Combine(Environment.SystemDirectory, "notepad.exe")));
        var mine = Path.Combine(_dir, "yara64.exe");
        File.WriteAllText(mine, "no es yara");
        Assert.NotNull(PathSecurity.Explain(mine));
        Assert.False(PathSecurity.IsAdminOnlyWritable(_dir));
    }

    [Fact]
    public void Junctions_are_detected_in_any_path_component()
    {
        var target = Directory.CreateDirectory(Path.Combine(_dir, "real")).FullName;
        var link = Path.Combine(_dir, "enlace");
        using (var p = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"") { CreateNoWindow = true, UseShellExecute = false })!)
            p.WaitForExit();
        Assert.True(Directory.Exists(link));
        Assert.True(PathSecurity.HasReparsePoint(Path.Combine(link, "archivo.exe")));
        Assert.False(PathSecurity.HasReparsePoint(Path.Combine(target, "archivo.exe")));
        Assert.NotNull(PathSecurity.ValidateWriteTarget(Path.Combine(link, "restaurado.exe")));
        Assert.Null(PathSecurity.ValidateWriteTarget(Path.Combine(target, "restaurado.exe")));
    }

    [Theory]
    [InlineData(@"relativo\a.exe")]
    [InlineData(@"\\servidor\recurso\a.exe")]
    [InlineData(@"\\?\C:\Windows\a.exe")]
    [InlineData(@"C:\Users\..\Windows\a.exe")]
    public void Unsafe_write_targets_are_rejected(string path) => Assert.NotNull(PathSecurity.ValidateWriteTarget(path));

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}
