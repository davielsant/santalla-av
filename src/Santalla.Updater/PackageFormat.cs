using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Santalla.Core.Models;
using Santalla.Data;

namespace Santalla.Updater;

/// <summary>
/// Formato de paquete de inteligencia (ZIP):
/// <list type="bullet">
/// <item><c>manifest.json</c>: versión, base (delta), lista de archivos con SHA-256.</item>
/// <item><c>manifest.sig</c>: firma ECDSA P-256/SHA-256 (IEEE P1363, base64) de los bytes de manifest.json.</item>
/// <item><c>signatures.tsv</c>, <c>revoked.txt</c>, <c>yara.json</c>, <c>behavior.json</c>, <c>ioc.tsv</c>.</item>
/// </list>
/// </summary>
public sealed record PackageManifest
{
    public int Format { get; init; } = 1;
    public required long Version { get; init; }
    /// <summary>Versión sobre la que se aplica un delta; null = paquete completo.</summary>
    public long? BaseVersion { get; init; }
    public required string Kind { get; init; }
    public required DateTimeOffset Created { get; init; }
    public required string Publisher { get; init; }
    public required List<PackageFile> Files { get; init; }
    public Dictionary<string, long> Counts { get; init; } = [];

    [JsonIgnore] public bool IsDelta => Kind == "delta";
}

public sealed record PackageFile(string Path, string Sha256, long Size);

public sealed record ChannelIndex
{
    public required long Version { get; init; }
    public required string Full { get; init; }
    public string? FullSha256 { get; init; }
    public List<ChannelDelta> Deltas { get; init; } = [];
}

public sealed record ChannelDelta(long BaseVersion, string File, string Sha256);

public static class PackageFormat
{
    public const string Manifest = "manifest.json";
    public const string Signature = "manifest.sig";
    public const string Signatures = "signatures.tsv";
    public const string Revoked = "revoked.txt";
    public const string Yara = "yara.json";
    /// <summary>Reglas de terceros compiladas por el Manager (los clientes no guardan su texto).</summary>
    public const string YaraCompiled = "yara.yarc";
    public const string Behavior = "behavior.json";
    public const string Ioc = "ioc.tsv";
    /// <summary>Política opcional del administrador (fragmento de settings.json que se fusiona en los clientes).</summary>
    public const string Policy = "policy.json";
    public const long MaxEntryBytes = 512L * 1024 * 1024;

    public static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() },
    };

    public static byte[] Sign(byte[] manifest, ECDsa key) =>
        key.SignData(manifest, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

    public static bool Verify(byte[] manifest, byte[] signature, string publicKeyPem)
    {
        using var key = ECDsa.Create();
        key.ImportFromPem(publicKeyPem);
        if (key.KeySize != 256) return false;
        return key.VerifyData(manifest, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    public static string Sha256Hex(byte[] data) => Convert.ToHexStringLower(SHA256.HashData(data));

    // ---- Serialización de contenidos ----

    public static string WriteSignatures(IEnumerable<HashSignature> sigs)
    {
        var sb = new StringBuilder("#sha256\tthreat\tfamily\tsource\tconfidence\tseverity\n");
        foreach (var s in sigs)
            sb.Append(s.Sha256).Append('\t').Append(Clean(s.ThreatName)).Append('\t').Append(Clean(s.Family)).Append('\t')
              .Append(Clean(s.Source)).Append('\t').Append(s.Confidence.ToString("0.###", System.Globalization.CultureInfo.InvariantCulture))
              .Append('\t').Append(s.Severity).Append('\n');
        return sb.ToString();
    }

    public static IEnumerable<Indicator> ReadSignatures(string tsv)
    {
        foreach (var line in tsv.Split('\n'))
        {
            if (line.Length == 0 || line.StartsWith('#')) continue;
            var f = line.Split('\t');
            if (f.Length < 6) throw new InvalidDataException("signatures.tsv: línea con columnas insuficientes");
            var sha = Core.Validation.NormalizeSha256(f[0]) ?? throw new InvalidDataException($"signatures.tsv: hash inválido '{Core.Validation.Clip(f[0], 80)}'");
            var family = f[2].Length == 0 ? null : f[2];
            yield return new Indicator
            {
                Type = IndicatorType.Sha256,
                Value = sha,
                Family = family,
                Source = f[3].Length == 0 ? "package" : f[3],
                Confidence = double.Parse(f[4], System.Globalization.CultureInfo.InvariantCulture),
                Classification = "malware",
                Validation = ValidationState.Active,
            };
        }
    }

    public static string WriteIocs(IEnumerable<Indicator> iocs)
    {
        var sb = new StringBuilder("#type\tvalue\tfamily\tclassification\tconfidence\n");
        foreach (var i in iocs)
            sb.Append(i.Type).Append('\t').Append(Clean(i.Value)).Append('\t').Append(Clean(i.Family)).Append('\t').Append(Clean(i.Classification))
              .Append('\t').Append(i.Confidence.ToString("0.###", System.Globalization.CultureInfo.InvariantCulture)).Append('\n');
        return sb.ToString();
    }

    public static IEnumerable<Indicator> ReadIocs(string tsv)
    {
        foreach (var line in tsv.Split('\n'))
        {
            if (line.Length == 0 || line.StartsWith('#')) continue;
            var f = line.Split('\t');
            if (f.Length < 5 || !Enum.TryParse<IndicatorType>(f[0], out var type)) throw new InvalidDataException("ioc.tsv: línea inválida");
            yield return new Indicator
            {
                Type = type,
                Value = Core.Validation.Clip(f[1], 4096)!,
                Family = f[2].Length == 0 ? null : f[2],
                Classification = f[3].Length == 0 ? null : f[3],
                Confidence = double.Parse(f[4], System.Globalization.CultureInfo.InvariantCulture),
                Source = "package",
                Validation = ValidationState.Active,
            };
        }
    }

    private static string Clean(string? s) => (s ?? "").Replace('\t', ' ').Replace('\n', ' ').Replace('\r', ' ');
}
