using System.Security.Cryptography;
using System.Text;
using Santalla.Host;

namespace Santalla.Tests;

/// <summary>Fase A: el programa se compara con su manifiesto y las bases se comprueban al arrancar.</summary>
public class IntegrityTests : IDisposable
{
    private readonly string _dir = TestEnv.NewDir("integrity-");

    [Fact]
    public void Modified_missing_and_escaping_files_are_reported()
    {
        File.WriteAllText(Path.Combine(_dir, "a.dll"), "original");
        File.WriteAllText(Path.Combine(_dir, "b.dll"), "original");
        string Sha(string s) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(s)));
        File.WriteAllText(Path.Combine(_dir, "manifest.json"), $$"""
            { "product": "Santalla AV", "version": "0.2.0", "files": [
              { "path": "a.dll", "sha256": "{{Sha("original")}}", "size": 8 },
              { "path": "b.dll", "sha256": "{{Sha("original")}}", "size": 8 },
              { "path": "c.dll", "sha256": "{{Sha("x")}}", "size": 1 },
              { "path": "../fuera.dll", "sha256": "{{Sha("x")}}", "size": 1 } ] }
            """);
        Assert.Equal(2, Integrity.VerifyProgram(_dir).Count);
        File.WriteAllText(Path.Combine(_dir, "b.dll"), "sustituido");
        var problems = Integrity.VerifyProgram(_dir);
        Assert.True(problems.Contains("modificado b.dll"), string.Join(" | ", problems));
        Assert.Contains("falta c.dll", problems);
        Assert.Contains("ruta no válida en el manifiesto: ../fuera.dll", problems);
        Assert.DoesNotContain(problems, p => p.EndsWith(" a.dll"));
    }

    [Fact]
    public void Fresh_databases_pass_quick_check()
    {
        using var env = new TestEnv();
        using var rt = env.Runtime();
        Assert.Empty(Integrity.CheckDatabases(rt.Db));
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }
}
