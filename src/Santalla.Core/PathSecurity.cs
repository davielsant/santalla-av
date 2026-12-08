using System.Security.AccessControl;
using System.Security.Principal;

namespace Santalla.Core;

/// <summary>
/// Comprobaciones de confianza sobre rutas. Un proceso privilegiado (servicio como SYSTEM o administrador elevado)
/// solo debe ejecutar binarios y leer configuración que un usuario sin privilegios no pueda sustituir.
/// </summary>
public static class PathSecurity
{
    /// <summary>SID que pueden escribir en una ubicación de confianza: SYSTEM, Administradores y TrustedInstaller.</summary>
    private static readonly HashSet<string> TrustedSids = new(StringComparer.OrdinalIgnoreCase)
    {
        "S-1-5-18",
        "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    };

    /// <summary>Derechos que permiten sustituir o alterar un archivo o directorio.</summary>
    private const FileSystemRights TamperRights =
        FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete |
        FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership | FileSystemRights.WriteAttributes |
        FileSystemRights.WriteExtendedAttributes;

    /// <summary>Derechos sobre un directorio padre que permiten renombrar o sustituir sus hijos.</summary>
    private const FileSystemRights ParentTamperRights =
        FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

    /// <summary>True si el proceso actual es SYSTEM o un administrador con token elevado.</summary>
    public static bool IsPrivilegedProcess()
    {
        using var id = WindowsIdentity.GetCurrent();
        if (id.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) == true) return true;
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    /// <summary>
    /// True si solo SYSTEM, Administradores o TrustedInstaller pueden modificar <paramref name="path"/> (archivo o
    /// directorio) y ninguno de sus directorios ascendentes permite a otros renombrarlo o sustituirlo. Ningún
    /// componente de la ruta puede ser un enlace simbólico o junction. Ante cualquier duda devuelve false.
    /// </summary>
    public static bool IsAdminOnlyWritable(string path) => Explain(path) is null;

    /// <summary>Null si la ruta es de confianza; si no, el motivo.</summary>
    public static string? Explain(string path)
    {
        try
        {
            var full = Path.GetFullPath(path);
            if (HasReparsePoint(full)) return $"{full} contiene un enlace simbólico o junction";
            FileSystemSecurity sec = File.Exists(full)
                ? new FileInfo(full).GetAccessControl()
                : Directory.Exists(full) ? new DirectoryInfo(full).GetAccessControl() : throw new FileNotFoundException(full);
            if (UntrustedGrant(sec, TamperRights) is { } who) return $"{full} es modificable por {who}";
            for (var d = Directory.GetParent(full); d is not null; d = d.Parent)
                if (UntrustedGrant(d.GetAccessControl(), ParentTamperRights) is { } w)
                    return $"{d.FullName} permite a {w} sustituir su contenido";
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or ArgumentException or NotSupportedException)
        {
            return $"{path}: no se pudo verificar ({ex.Message})";
        }
    }

    /// <summary>True si algún componente existente de la ruta (incluido el último) es un punto de reanálisis.</summary>
    public static bool HasReparsePoint(string path)
    {
        var full = Path.GetFullPath(path);
        for (var p = full; !string.IsNullOrEmpty(p); p = Path.GetDirectoryName(p))
        {
            if (!File.Exists(p) && !Directory.Exists(p)) continue;
            if ((File.GetAttributes(p) & FileAttributes.ReparsePoint) != 0) return true;
        }
        return false;
    }

    /// <summary>
    /// Valida una ruta destino de escritura de un proceso privilegiado: absoluta, sin componentes "..", sin
    /// enlaces en la parte existente y local (no UNC ni dispositivo).
    /// </summary>
    public static string? ValidateWriteTarget(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path)) return "la ruta debe ser absoluta";
        if (path.StartsWith(@"\\", StringComparison.Ordinal)) return "no se admiten rutas UNC ni de dispositivo";
        if (path.Split('\\', '/').Any(s => s == "..")) return "la ruta no puede contener '..'";
        return HasReparsePoint(path) ? "la ruta atraviesa un enlace simbólico o junction" : null;
    }

    private static string? UntrustedGrant(FileSystemSecurity sec, FileSystemRights rights)
    {
        // El propietario puede cambiar la ACL aunque ninguna ACE se lo conceda.
        if (sec.GetOwner(typeof(SecurityIdentifier))?.Value is { } owner && !TrustedSids.Contains(owner)) return owner + " (propietario)";
        foreach (FileSystemAccessRule rule in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow) continue;
            // Las ACE solo heredables no se aplican al propio objeto.
            if (rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly)) continue;
            if ((rule.FileSystemRights & rights) == 0) continue;
            var sid = rule.IdentityReference.Value;
            if (TrustedSids.Contains(sid)) continue;
            return sid;
        }
        return null;
    }
}
