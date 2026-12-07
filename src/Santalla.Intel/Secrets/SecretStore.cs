using System.Security.Cryptography;
using System.Text;

namespace Santalla.Intel.Secrets;

/// <summary>
/// Almacén de credenciales (API keys) cifradas con DPAPI de usuario. Las claves nunca se escriben
/// en texto plano, en settings.json ni en los registros.
/// </summary>
public sealed class SecretStore
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("Santalla.Secrets.v1");
    private readonly string _dir;

    public SecretStore(string dir)
    {
        _dir = dir;
        Directory.CreateDirectory(dir);
    }

    private string FileFor(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Any(c => !char.IsLetterOrDigit(c) && c != '-' && c != '_'))
            throw new ArgumentException("Nombre de secreto inválido", nameof(name));
        return Path.Combine(_dir, name + ".bin");
    }

    public void Set(string name, string value)
    {
        if (string.IsNullOrWhiteSpace(value)) throw new ArgumentException("Valor vacío", nameof(value));
        var blob = ProtectedData.Protect(Encoding.UTF8.GetBytes(value.Trim()), Entropy, DataProtectionScope.CurrentUser);
        File.WriteAllBytes(FileFor(name), blob);
    }

    public string? Get(string name)
    {
        var f = FileFor(name);
        if (!File.Exists(f)) return null;
        try
        {
            return Encoding.UTF8.GetString(ProtectedData.Unprotect(File.ReadAllBytes(f), Entropy, DataProtectionScope.CurrentUser));
        }
        catch (CryptographicException)
        {
            // Creado por otro usuario/equipo: inutilizable.
            return null;
        }
    }

    public bool Has(string name) => Get(name) is not null;

    public void Remove(string name)
    {
        var f = FileFor(name);
        if (File.Exists(f)) File.Delete(f);
    }

    /// <summary>Representación segura para mostrar (últimos 4 caracteres).</summary>
    public static string Mask(string? secret) =>
        string.IsNullOrEmpty(secret) ? "(no configurada)" : new string('•', 8) + secret[^Math.Min(4, secret.Length)..];

    public const string VirusTotalKey = "virustotal";
    public const string AbuseChKey = "abusech";
}
