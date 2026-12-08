using System.Security.Principal;
using Microsoft.Win32;

namespace Santalla.Core;

/// <summary>Carpetas de un perfil de usuario (rutas absolutas; pueden no existir).</summary>
public sealed record UserProfileFolders(string Sid, string Profile, string Desktop, string Documents, string Downloads, string Pictures, string Startup, string Temp);

/// <summary>
/// Resuelve las carpetas de usuario a vigilar. Un proceso normal usa su propio perfil; el servicio se ejecuta
/// como SYSTEM, cuyo "perfil" es C:\Windows\System32\config\systemprofile, así que en ese caso se enumeran
/// los perfiles reales del equipo (ProfileList) y su redirección de carpetas (p. ej. OneDrive).
/// </summary>
public static class UserFolders
{
    private const string ProfileListKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    private const string ShellFoldersKey = @"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";

    public static bool IsLocalSystem()
    {
        using var id = WindowsIdentity.GetCurrent();
        return id.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) == true;
    }

    public static IReadOnlyList<UserProfileFolders> All() => IsLocalSystem() ? Enumerate() : [Current()];

    /// <summary>Carpeta que contiene los perfiles (C:\Users): el servicio la vigila para cubrir también perfiles nuevos.</summary>
    public static string? ProfilesDirectory()
    {
        using var key = Registry.LocalMachine.OpenSubKey(ProfileListKey);
        return key?.GetValue("ProfilesDirectory") is string s ? Environment.ExpandEnvironmentVariables(s) : null;
    }

    public static UserProfileFolders Current()
    {
        using var id = WindowsIdentity.GetCurrent();
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return new UserProfileFolders(id.User?.Value ?? "", profile,
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            Path.Combine(profile, "Downloads"),
            Environment.GetFolderPath(Environment.SpecialFolder.MyPictures),
            Environment.GetFolderPath(Environment.SpecialFolder.Startup),
            Path.GetTempPath().TrimEnd('\\'));
    }

    private static List<UserProfileFolders> Enumerate()
    {
        var list = new List<UserProfileFolders>();
        using var key = Registry.LocalMachine.OpenSubKey(ProfileListKey);
        if (key is null) return list;
        foreach (var sid in key.GetSubKeyNames())
        {
            // Solo cuentas de usuario locales o de dominio (S-1-5-21-…); se ignoran SYSTEM, LocalService, NetworkService.
            if (!sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) || sid.EndsWith(".bak", StringComparison.OrdinalIgnoreCase)) continue;
            using var sub = key.OpenSubKey(sid);
            if (sub?.GetValue("ProfileImagePath") is not string raw) continue;
            var profile = Environment.ExpandEnvironmentVariables(raw);
            if (!Directory.Exists(profile)) continue;
            list.Add(ForProfile(sid, profile));
        }
        return list;
    }

    /// <summary>
    /// Carpetas de otro perfil. La redirección solo se puede leer si su hive está cargado (usuario con sesión
    /// iniciada); si no, se usan las rutas por defecto dentro del perfil.
    /// </summary>
    internal static UserProfileFolders ForProfile(string sid, string profile, Func<string, string?>? shellFolder = null)
    {
        shellFolder ??= name => ReadShellFolder(sid, name);
        string Resolve(string valueName, string fallback)
        {
            var v = shellFolder(valueName);
            if (string.IsNullOrWhiteSpace(v)) return Path.Combine(profile, fallback);
            // %USERPROFILE% en el hive del usuario se refiere a SU perfil, no al de SYSTEM.
            v = v.Replace("%USERPROFILE%", profile, StringComparison.OrdinalIgnoreCase);
            return Environment.ExpandEnvironmentVariables(v);
        }
        return new UserProfileFolders(sid, profile,
            Resolve("Desktop", "Desktop"),
            Resolve("Personal", "Documents"),
            Resolve("{374DE290-123F-4565-9164-39C4925E467B}", "Downloads"),
            Resolve("My Pictures", "Pictures"),
            Resolve("Startup", @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"),
            Path.Combine(profile, @"AppData\Local\Temp"));
    }

    private static string? ReadShellFolder(string sid, string name)
    {
        try
        {
            using var key = Registry.Users.OpenSubKey(sid + "\\" + ShellFoldersKey);
            return key?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            return null;
        }
    }
}
