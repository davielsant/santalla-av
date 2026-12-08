using System.Security.Cryptography;
using System.Text.Json;
using Santalla.Data;

namespace Santalla.Host;

/// <summary>
/// Comprobaciones de integridad locales: archivos del programa frente a manifest.json (generado por publish.ps1) y
/// estructura de las bases SQLite. Detectan daños y sustituciones; no sustituyen a una firma de editor reconocida
/// por Windows (los ejecutables no llevan Authenticode).
/// </summary>
public static class Integrity
{
    public sealed record ManifestFile(string Path, string Sha256, long Size);
    public sealed record Manifest(string Product, string Version, IReadOnlyList<ManifestFile> Files);

    private static readonly JsonSerializerOptions Json = new() { PropertyNameCaseInsensitive = true };

    public static Manifest? ReadManifest(string dir)
    {
        var file = Path.Combine(dir, "manifest.json");
        return File.Exists(file) ? JsonSerializer.Deserialize<Manifest>(File.ReadAllText(file), Json) : null;
    }

    /// <summary>Archivos que faltan o cuyo SHA-256 no coincide. Vacío si no hay manifiesto (desarrollo).</summary>
    public static IReadOnlyList<string> VerifyProgram(string dir)
    {
        var manifest = ReadManifest(dir);
        if (manifest is null) return [];
        var problems = new List<string>();
        foreach (var f in manifest.Files)
        {
            var full = Path.GetFullPath(Path.Combine(dir, f.Path));
            if (!full.StartsWith(Path.GetFullPath(dir), StringComparison.OrdinalIgnoreCase)) { problems.Add($"ruta no válida en el manifiesto: {f.Path}"); continue; }
            if (!File.Exists(full)) { problems.Add($"falta {f.Path}"); continue; }
            using var s = File.OpenRead(full);
            if (!Convert.ToHexStringLower(SHA256.HashData(s)).Equals(f.Sha256, StringComparison.OrdinalIgnoreCase)) problems.Add($"modificado {f.Path}");
        }
        return problems;
    }

    /// <summary>PRAGMA quick_check de cada base (detecta corrupción sin bloquear las escrituras mucho tiempo).</summary>
    public static IReadOnlyList<string> CheckDatabases(SantallaDatabase db)
    {
        var problems = new List<string>();
        foreach (var d in new[] { db.Signatures.Db, db.Intel.Db, db.Behavior.Db, db.Yara.Db, db.Operational.Db })
        {
            try
            {
                using var c = d.Open();
                using var cmd = SqliteDb.Cmd(c, "PRAGMA quick_check;");
                var r = cmd.ExecuteScalar() as string;
                if (r != "ok") problems.Add($"{Path.GetFileName(d.Path)}: {r}");
            }
            catch (Microsoft.Data.Sqlite.SqliteException ex)
            {
                problems.Add($"{Path.GetFileName(d.Path)}: {ex.Message}");
            }
        }
        return problems;
    }

    public static IReadOnlyList<string> Check(SantallaRuntime rt) =>
        [.. VerifyProgram(AppContext.BaseDirectory), .. CheckDatabases(rt.Db)];
}
