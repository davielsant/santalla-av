namespace Santalla.Core;

/// <summary>Decide si la licencia declarada por una regla de terceros permite incluirla en los paquetes.</summary>
public static class LicensePolicy
{
    private static readonly string[] NonCommercialMarkers = ["-NC", " NC", "NonCommercial", "Non-Commercial", "-ND", " ND", "NoDerivatives"];

    public static bool IsNonCommercial(string license) =>
        NonCommercialMarkers.Any(m => license.Contains(m, StringComparison.OrdinalIgnoreCase));

    public static bool IsAccepted(string? license, IReadOnlyCollection<string> accepted, bool acceptNonCommercial)
    {
        license = license?.Trim();
        if (string.IsNullOrEmpty(license) || license.Equals("unknown", StringComparison.OrdinalIgnoreCase)) return false;
        if (accepted.Any(l => license.Equals(l, StringComparison.OrdinalIgnoreCase))) return true;
        // Con el modo amplio se aceptan además las licencias NC/ND y cualquier otra declarada explícitamente.
        return acceptNonCommercial;
    }
}
