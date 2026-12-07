using System.Net;

namespace Santalla.Core;

/// <summary>Validación de entradas externas (feeds, API, manifiestos).</summary>
public static class Validation
{
    public static bool IsHex(string? s, int length)
    {
        if (s is null || s.Length != length) return false;
        foreach (var c in s)
            if (!Uri.IsHexDigit(c)) return false;
        return true;
    }

    public static bool IsSha256(string? s) => IsHex(s, 64);
    public static bool IsSha1(string? s) => IsHex(s, 40);
    public static bool IsMd5(string? s) => IsHex(s, 32);

    public static string? NormalizeSha256(string? s)
    {
        s = s?.Trim().ToLowerInvariant();
        return IsSha256(s) ? s : null;
    }

    public static bool IsHttpUrl(string? s) =>
        s is { Length: > 0 and < 4096 } &&
        Uri.TryCreate(s, UriKind.Absolute, out var u) &&
        (u.Scheme == Uri.UriSchemeHttp || u.Scheme == Uri.UriSchemeHttps);

    public static string? NormalizeIp(string? s) =>
        IPAddress.TryParse(s?.Trim(), out var ip) ? ip.ToString() : null;

    public static bool IsDomain(string? s) =>
        s is { Length: > 3 and < 254 } && Uri.CheckHostName(s) == UriHostNameType.Dns && s.Contains('.');

    /// <summary>Recorta texto libre de feeds para que no se almacene contenido arbitrariamente grande.</summary>
    public static string? Clip(string? s, int max = 512) =>
        s is null ? null : (s.Length <= max ? s : s[..max]);

    /// <summary>Una entrada de ZIP es segura si no es absoluta ni escapa del directorio destino.</summary>
    public static bool IsSafeRelativePath(string entry)
    {
        if (string.IsNullOrWhiteSpace(entry) || Path.IsPathRooted(entry)) return false;
        var parts = entry.Replace('\\', '/').Split('/');
        return parts.All(p => p != ".." && !p.Contains(':'));
    }
}
