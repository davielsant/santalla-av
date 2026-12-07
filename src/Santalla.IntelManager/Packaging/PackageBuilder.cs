using System.IO.Compression;
using System.Text;
using System.Text.Json;
using Santalla.Core.Abstractions;
using Santalla.Core.Models;
using Santalla.Data;
using Santalla.Engine.Yara;
using Santalla.Updater;

namespace Santalla.IntelManager.Packaging;

public sealed record BuiltPackage(long Version, string FullPath, string? DeltaPath, long? DeltaBase, PackageManifest Manifest);

/// <summary>
/// Genera paquetes firmados a partir de la base del Manager: completo siempre y delta respecto al
/// último completo publicado. Solo incluye contenido Approved/Active: reglas YARA aprobadas por una
/// persona, hashes promovidos e IOC de red validados. Nunca incluye muestras de malware.
/// </summary>
public sealed class PackageBuilder(SantallaDatabase db, SigningKeys keys, ISantallaLog log, YaraCli? yara = null, string? tempDir = null)
{
    private const string Publisher = "Santalla AV Threat Intelligence Manager";

    /// <summary>Política opcional que se distribuye firmada (null = ninguna).</summary>
    public string? PolicyFile { get; init; }

    public BuiltPackage Build(string outputDir, string? channelDir = null)
    {
        Directory.CreateDirectory(outputDir);
        var version = long.Parse(DateTime.UtcNow.ToString("yyyyMMddHHmmss"));
        var signatures = db.Signatures.ExportActive().ToList();
        var revoked = db.Signatures.ExportRevoked().ToList();

        // Reglas de terceros aprobadas: se distribuyen compiladas + metadatos (sin texto). Las propias
        // ("local") viajan con la aplicación y el cliente las compila él mismo.
        var ruleInfo = db.Yara.List().ToDictionary(r => r.Id);
        var units = db.Yara.Texts(ValidationState.Approved, ValidationState.Active).Where(t => ruleInfo[t.Id].Source != "local").ToList();
        var yaraMeta = units.Select(t => new YaraRuleSource(t.Name, ruleInfo[t.Id].Source, ruleInfo[t.Id].License, "", null, ruleInfo[t.Id].Sha256)).ToList();
        byte[]? compiled = units.Count == 0 ? null : CompileRules(units, version);
        var behavior = db.Behavior.All().Where(r => r.Validation is ValidationState.Approved or ValidationState.Active).ToList();
        var iocs = db.Intel.Query(minState: ValidationState.Validated, minConfidence: 0.7)
            .Where(i => i.Type is IndicatorType.Url or IndicatorType.Domain or IndicatorType.Ip or IndicatorType.IpPort)
            .ToList();

        var full = new Dictionary<string, byte[]>
        {
            [PackageFormat.Signatures] = Encoding.UTF8.GetBytes(PackageFormat.WriteSignatures(signatures)),
            [PackageFormat.Revoked] = Encoding.UTF8.GetBytes(string.Join('\n', revoked)),
            [PackageFormat.Yara] = JsonSerializer.SerializeToUtf8Bytes(yaraMeta, PackageFormat.Json),
            [PackageFormat.Behavior] = JsonSerializer.SerializeToUtf8Bytes(behavior, PackageFormat.Json),
            [PackageFormat.Ioc] = Encoding.UTF8.GetBytes(PackageFormat.WriteIocs(iocs)),
        };
        if (compiled is not null) full[PackageFormat.YaraCompiled] = compiled;
        // Administración centralizada opcional: policy.json en el directorio del Manager.
        if (PolicyFile is { } pf && File.Exists(pf))
        {
            var policy = File.ReadAllBytes(pf);
            if (System.Text.Json.Nodes.JsonNode.Parse(policy) is not System.Text.Json.Nodes.JsonObject p)
                throw new InvalidOperationException("policy.json debe ser un objeto JSON");
            if (p.ToJsonString().Contains("apikey", StringComparison.OrdinalIgnoreCase) || p.ToJsonString().Contains("authkey", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("policy.json no puede contener claves de API");
            full[PackageFormat.Policy] = policy;
        }
        var counts = new Dictionary<string, long>
        {
            ["signatures"] = signatures.Count,
            ["revoked"] = revoked.Count,
            ["yara"] = yaraMeta.Count,
            ["behavior"] = behavior.Count,
            ["ioc"] = iocs.Count,
        };
        var fullPath = Path.Combine(outputDir, $"santalla-intel-{version}-full.zip");
        var manifest = Write(fullPath, version, null, "full", full, counts);

        // Delta: firmas nuevas respecto al último paquete completo (reglas y comportamiento siempre completos: son pequeños).
        string? deltaPath = null;
        long? deltaBase = null;
        var previous = channelDir is null ? null : LatestFull(channelDir);
        if (previous is not null)
        {
            var (prevVersion, prevSigs) = previous.Value;
            var current = signatures.Select(s => s.Sha256).ToHashSet();
            var added = signatures.Where(s => !prevSigs.Contains(s.Sha256)).ToList();
            var removed = prevSigs.Where(s => !current.Contains(s)).Concat(revoked).Distinct().ToList();
            var delta = new Dictionary<string, byte[]>(full)
            {
                [PackageFormat.Signatures] = Encoding.UTF8.GetBytes(PackageFormat.WriteSignatures(added)),
                [PackageFormat.Revoked] = Encoding.UTF8.GetBytes(string.Join('\n', removed)),
            };
            deltaBase = prevVersion;
            deltaPath = Path.Combine(outputDir, $"santalla-intel-{version}-delta-{prevVersion}.zip");
            Write(deltaPath, version, prevVersion, "delta", delta, new Dictionary<string, long>(counts) { ["signatures"] = added.Count, ["revoked"] = removed.Count });
        }

        log.Audit("PACKAGE_BUILT", $"version={version} signatures={signatures.Count} yara={yaraMeta.Count} ioc={iocs.Count} delta={(deltaBase?.ToString() ?? "-")}");
        return new BuiltPackage(version, fullPath, deltaPath, deltaBase, manifest);
    }

    private byte[] CompileRules(IReadOnlyList<(long Id, string Name, string Text)> units, long version)
    {
        if (yara is null || tempDir is null) throw new InvalidOperationException("Se necesita YARA para compilar las reglas del paquete");
        var output = Path.Combine(tempDir, $"package-{version}.yarc");
        var error = yara.CompileUnitsAsync(units, tempDir, output, CancellationToken.None).GetAwaiter().GetResult();
        if (error is not null)
            throw new InvalidOperationException("Las reglas aprobadas no compilan juntas; revise o rechace la regla indicada: " + Core.Validation.Clip(error, 500));
        try { return File.ReadAllBytes(output); }
        finally { File.Delete(output); }
    }

    /// <summary>Copia los paquetes al canal y reescribe latest.json (atómicamente).</summary>
    public void Publish(BuiltPackage pkg, string channelDir)
    {
        Directory.CreateDirectory(channelDir);
        var fullName = Path.GetFileName(pkg.FullPath);
        File.Copy(pkg.FullPath, Path.Combine(channelDir, fullName), overwrite: true);
        var index = new ChannelIndex
        {
            Version = pkg.Version,
            Full = fullName,
            FullSha256 = PackageFormat.Sha256Hex(File.ReadAllBytes(pkg.FullPath)),
        };
        if (pkg.DeltaPath is not null)
        {
            var deltaName = Path.GetFileName(pkg.DeltaPath);
            File.Copy(pkg.DeltaPath, Path.Combine(channelDir, deltaName), overwrite: true);
            index.Deltas.Add(new ChannelDelta(pkg.DeltaBase!.Value, deltaName, PackageFormat.Sha256Hex(File.ReadAllBytes(pkg.DeltaPath))));
        }
        var tmp = Path.Combine(channelDir, "latest.json.tmp");
        File.WriteAllText(tmp, JsonSerializer.Serialize(index, PackageFormat.Json));
        File.Move(tmp, Path.Combine(channelDir, "latest.json"), overwrite: true);
        log.Audit("PACKAGE_PUBLISHED", $"version={pkg.Version} channel=\"{channelDir}\"");
    }

    /// <summary>Lee estados de equipos (status/*.json) escritos por los clientes en el canal.</summary>
    public int CollectEndpointStatus(string channelDir)
    {
        var dir = Path.Combine(channelDir, "status");
        if (!Directory.Exists(dir)) return 0;
        var n = 0;
        foreach (var f in Directory.EnumerateFiles(dir, "*.json"))
        {
            try
            {
                var s = JsonSerializer.Deserialize<EndpointStatus>(File.ReadAllText(f), PackageFormat.Json);
                if (s is null || string.IsNullOrWhiteSpace(s.Machine)) continue;
                db.Intel.ReportEndpoint(Core.Validation.Clip(s.Machine, 64)!, s.Version, Core.Validation.Clip(s.LastError, 500));
                n++;
            }
            catch (JsonException) { }
        }
        return n;
    }

    private (long Version, HashSet<string> Signatures)? LatestFull(string channelDir)
    {
        var latest = Path.Combine(channelDir, "latest.json");
        if (!File.Exists(latest)) return null;
        var index = JsonSerializer.Deserialize<ChannelIndex>(File.ReadAllText(latest), PackageFormat.Json);
        if (index is null) return null;
        var path = Path.Combine(channelDir, index.Full);
        if (!File.Exists(path)) return null;
        var (m, files) = UpdateClient.ReadVerified(path, keys.PublicPem);
        var set = PackageFormat.ReadSignatures(Encoding.UTF8.GetString(files.GetValueOrDefault(PackageFormat.Signatures) ?? []))
            .Select(i => i.Value).ToHashSet();
        return (m.Version, set);
    }

    private PackageManifest Write(string path, long version, long? baseVersion, string kind, Dictionary<string, byte[]> files, Dictionary<string, long> counts)
    {
        var manifest = new PackageManifest
        {
            Version = version,
            BaseVersion = baseVersion,
            Kind = kind,
            Created = DateTimeOffset.UtcNow,
            Publisher = Publisher,
            Files = files.Select(kv => new PackageFile(kv.Key, PackageFormat.Sha256Hex(kv.Value), kv.Value.Length)).ToList(),
            Counts = counts,
        };
        var manifestBytes = JsonSerializer.SerializeToUtf8Bytes(manifest, PackageFormat.Json);
        using var key = keys.LoadPrivate();
        var sig = PackageFormat.Sign(manifestBytes, key);

        if (File.Exists(path)) File.Delete(path);
        using var zip = ZipFile.Open(path, ZipArchiveMode.Create);
        void Add(string name, byte[] data)
        {
            using var s = zip.CreateEntry(name, CompressionLevel.Optimal).Open();
            s.Write(data);
        }
        Add(PackageFormat.Manifest, manifestBytes);
        Add(PackageFormat.Signature, Encoding.ASCII.GetBytes(Convert.ToBase64String(sig)));
        foreach (var (name, data) in files) Add(name, data);
        return manifest;
    }
}
