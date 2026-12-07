using Santalla.Core.Config;

namespace Santalla.Intel.VirusTotal;

/// <summary>
/// Política de envío de archivos a VirusTotal. Un archivo subido queda accesible para clientes de
/// pago de VT, por eso: (1) la política debe permitirlo, (2) el usuario confirma cada archivo,
/// (3) solo tipos ejecutables/script, (4) nunca documentos, correo, credenciales o datos personales.
/// </summary>
public static class SubmissionGuard
{
    private static readonly string[] SensitiveExtensions =
    [
        ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pdf", ".rtf", ".odt", ".ods", ".txt", ".csv",
        ".msg", ".eml", ".pst", ".ost", ".kdbx", ".key", ".pem", ".pfx", ".p12", ".cer", ".crt", ".ovpn", ".rdp", ".sql", ".db",
        ".sqlite", ".bak", ".json", ".xml", ".config", ".ini", ".env", ".jpg", ".jpeg", ".png", ".heic", ".mp4", ".zip", ".7z", ".rar",
    ];

    /// <summary>Devuelve null si se permite el envío, o el motivo del rechazo.</summary>
    public static string? Check(string path, SubmissionPolicy policy, bool userConfirmed)
    {
        if (!policy.Allowed) return "El envío de archivos está deshabilitado por la política (virusTotal.submission.allowed = false).";
        if (!userConfirmed) return "Se requiere confirmación explícita del usuario para cada archivo.";
        var info = new FileInfo(path);
        if (!info.Exists) return "El archivo no existe.";
        if (info.Length > policy.MaxBytes) return $"Tamaño {info.Length} supera el máximo permitido ({policy.MaxBytes}).";
        var ext = info.Extension.ToLowerInvariant();
        if (SensitiveExtensions.Contains(ext)) return $"Tipo de archivo potencialmente confidencial ({ext}); nunca se envía.";
        if (!policy.AllowedExtensions.Contains(ext, StringComparer.OrdinalIgnoreCase)) return $"Extensión {ext} no permitida por la política.";
        // Los .msi usan el contenedor OLE igual que Office 97-2003: se exceptúan de esa comprobación.
        if (ext != ".msi" && LooksLikeDocument(path)) return "El contenido parece un documento (Office/PDF) aunque la extensión no lo indique.";

        var docs = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            Environment.GetFolderPath(Environment.SpecialFolder.MyPictures),
            Environment.GetFolderPath(Environment.SpecialFolder.MyVideos),
            Environment.GetFolderPath(Environment.SpecialFolder.MyMusic),
        }.Where(d => !string.IsNullOrEmpty(d));
        if (docs.Any(d => info.FullName.StartsWith(d, StringComparison.OrdinalIgnoreCase)))
            return "El archivo está en una carpeta personal del usuario; no se envía.";
        return null;
    }

    private static bool LooksLikeDocument(string path)
    {
        Span<byte> h = stackalloc byte[8];
        using var fs = File.OpenRead(path);
        var n = fs.Read(h);
        if (n >= 4 && h[0] == '%' && h[1] == 'P' && h[2] == 'D' && h[3] == 'F') return true;
        if (n >= 8 && h[0] == 0xD0 && h[1] == 0xCF && h[2] == 0x11 && h[3] == 0xE0) return true; // OLE (Office 97-2003)
        return false;
    }
}
