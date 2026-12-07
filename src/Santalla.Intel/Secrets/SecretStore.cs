using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace Santalla.Intel.Secrets;

/// <summary>
/// Almacén de credenciales (API keys) cifradas con DPAPI. Se usa el ámbito de equipo para que el servicio
/// (SYSTEM) pueda leer las claves que el usuario introduce en la GUI; la confidencialidad frente a otros
/// usuarios la da la ACL del directorio (SYSTEM, Administradores y el usuario que la creó). Las claves nunca
/// se escriben en texto plano, en settings.json ni en los registros.
/// </summary>
public sealed class SecretStore
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("Santalla.Secrets.v1");
    private const byte MachineScopeTag = 0x4D; // 'M'
    private readonly string _dir;

    public SecretStore(string dir)
    {
        _dir = dir;
        Directory.CreateDirectory(dir);
        RestrictAcl(dir);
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
        var blob = ProtectedData.Protect(Encoding.UTF8.GetBytes(value.Trim()), Entropy, DataProtectionScope.LocalMachine);
        File.WriteAllBytes(FileFor(name), [MachineScopeTag, .. blob]);
    }

    public string? Get(string name)
    {
        var f = FileFor(name);
        if (!File.Exists(f)) return null;
        try
        {
            var data = File.ReadAllBytes(f);
            // Formato actual: etiqueta de ámbito + blob. Formato anterior (sin etiqueta): ámbito de usuario.
            return data.Length > 0 && data[0] == MachineScopeTag
                ? Encoding.UTF8.GetString(ProtectedData.Unprotect(data[1..], Entropy, DataProtectionScope.LocalMachine))
                : Encoding.UTF8.GetString(ProtectedData.Unprotect(data, Entropy, DataProtectionScope.CurrentUser));
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException)
        {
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

    private static void RestrictAcl(string dir)
    {
        try
        {
            var sec = new DirectorySecurity();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            foreach (var sid in new[] { new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null) })
                sec.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            using var me = WindowsIdentity.GetCurrent();
            sec.AddAccessRule(new FileSystemAccessRule(me.User!, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            new DirectoryInfo(dir).SetAccessControl(sec);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PrivilegeNotHeldException)
        {
            // Sin permisos para cambiar la ACL (directorio creado por otro usuario/instalador): se conserva la existente.
        }
    }

    public const string VirusTotalKey = "virustotal";
    public const string AbuseChKey = "abusech";
}
