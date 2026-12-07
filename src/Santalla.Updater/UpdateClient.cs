using System.IO.Compression;
using System.Text;
using System.Text.Json;
using Santalla.Core.Abstractions;
using Santalla.Core.Config;
using Santalla.Core.Models;
using Santalla.Data;

namespace Santalla.Updater;

public sealed record UpdateResult(bool Success, long FromVersion, long ToVersion, string Message);

/// <summary>
/// Cliente de actualización de inteligencia. Garantías:
/// firma verificada antes de tocar nada → hashes de cada archivo → versión monótona (o delta sobre la
/// versión instalada) → copia de seguridad → aplicación → comprobación posterior → rollback automático.
/// La base operacional (historial, cuarentena) nunca se modifica.
/// </summary>
public sealed class UpdateClient(SantallaPaths paths, SantallaDatabase db, UpdateSettings settings, ISantallaLog log)
{
    public const string Component = "intel";

    /// <summary>Comprobación posterior opcional (p. ej. que el conjunto YARA compile). false → rollback.</summary>
    public Func<CancellationToken, Task<bool>>? PostApplyCheck { get; set; }

    public long InstalledVersion => db.Signatures.PackageVersion;

    /// <summary>Lee latest.json del canal y aplica el delta adecuado o el paquete completo.</summary>
    public async Task<UpdateResult> CheckAndApplyAsync(CancellationToken ct)
    {
        var channel = settings.Channel ?? throw new InvalidOperationException("No hay canal de actualización configurado (updates.channel)");
        var index = JsonSerializer.Deserialize<ChannelIndex>(await ReadChannelTextAsync(channel, "latest.json", ct), PackageFormat.Json)
                    ?? throw new InvalidDataException("latest.json vacío");
        var current = InstalledVersion;
        if (index.Version <= current) return new UpdateResult(true, current, current, $"Ya actualizado (versión {current})");

        var delta = index.Deltas.FirstOrDefault(d => d.BaseVersion == current);
        var (file, sha) = delta is not null ? (delta.File, delta.Sha256) : (index.Full, index.FullSha256);
        var local = Path.Combine(paths.Updates, Path.GetFileName(file));
        await DownloadAsync(channel, file, local, ct);
        if (sha is not null && !PackageFormat.Sha256Hex(await File.ReadAllBytesAsync(local, ct)).Equals(sha, StringComparison.OrdinalIgnoreCase))
            return Fail(current, index.Version, "El paquete descargado no coincide con el hash anunciado en latest.json");
        var result = await ApplyPackageAsync(local, allowSameOrOlder: false, ct);
        ReportStatus(channel, result);
        return result;
    }

    public async Task<UpdateResult> ApplyPackageAsync(string packagePath, bool allowSameOrOlder, CancellationToken ct)
    {
        var current = InstalledVersion;
        if (string.IsNullOrWhiteSpace(settings.PublicKeyPem))
            return Fail(current, 0, "No hay clave pública configurada para verificar paquetes (updates.publicKeyPem)");

        PackageManifest manifest;
        Dictionary<string, byte[]> files;
        try
        {
            (manifest, files) = ReadVerified(packagePath, settings.PublicKeyPem);
        }
        catch (Exception ex) when (ex is InvalidDataException or CryptographicFailure or IOException or JsonException)
        {
            return Fail(current, 0, "Paquete rechazado: " + ex.Message);
        }

        if (manifest.IsDelta && manifest.BaseVersion != current)
            return Fail(current, manifest.Version, $"Delta para la versión {manifest.BaseVersion}, pero la instalada es {current}");
        if (!allowSameOrOlder && manifest.Version <= current)
            return Fail(current, manifest.Version, $"Versión {manifest.Version} no es posterior a la instalada ({current})");

        var backup = Backup(current);
        try
        {
            Apply(manifest, files);
            db.Signatures.PackageVersion = manifest.Version;
            if (PostApplyCheck is not null && !await PostApplyCheck(ct))
                throw new InvalidDataException("la comprobación posterior a la actualización falló");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            RestoreBackup(backup);
            db.Operational.AddUpdateHistory(Component, current, manifest.Version, manifest.Kind, "RolledBack", ex.Message);
            log.Error($"Actualización {manifest.Version} revertida", ex);
            return new UpdateResult(false, current, manifest.Version, "Actualización revertida: " + ex.Message);
        }

        PruneBackups();
        var counts = string.Join(", ", manifest.Counts.Select(kv => $"{kv.Key}={kv.Value}"));
        db.Operational.AddUpdateHistory(Component, current, manifest.Version, manifest.Kind, "Success", counts);
        log.Audit("UPDATE", $"{current} -> {manifest.Version} ({manifest.Kind}) {counts}");
        return new UpdateResult(true, current, manifest.Version, $"Actualizado a {manifest.Version} ({manifest.Kind}): {counts}");
    }

    /// <summary>Vuelve a la copia de seguridad más reciente (anterior a la última actualización).</summary>
    public UpdateResult Rollback()
    {
        var current = InstalledVersion;
        var latest = Directory.Exists(paths.Backups)
            ? Directory.GetDirectories(paths.Backups).OrderByDescending(d => Directory.GetCreationTimeUtc(d)).FirstOrDefault()
            : null;
        if (latest is null) return Fail(current, current, "No hay copias de seguridad para revertir");
        RestoreBackup(latest);
        var restored = InstalledVersion;
        Directory.Delete(latest, true);
        db.Operational.AddUpdateHistory(Component, current, restored, "rollback", "Success", Path.GetFileName(latest));
        log.Audit("ROLLBACK", $"{current} -> {restored}");
        return new UpdateResult(true, current, restored, $"Revertido de {current} a {restored}");
    }

    /// <summary>Verifica firma y contenido. Lanza si algo no cuadra; no modifica nada.</summary>
    public static (PackageManifest, Dictionary<string, byte[]>) ReadVerified(string packagePath, string publicKeyPem)
    {
        using var zip = ZipFile.OpenRead(packagePath);
        byte[] Read(string name)
        {
            var e = zip.GetEntry(name) ?? throw new InvalidDataException($"falta {name}");
            if (e.Length > PackageFormat.MaxEntryBytes) throw new InvalidDataException($"{name} demasiado grande");
            using var s = e.Open();
            using var ms = new MemoryStream();
            s.CopyTo(ms);
            return ms.ToArray();
        }

        var manifestBytes = Read(PackageFormat.Manifest);
        var sig = Convert.FromBase64String(Encoding.ASCII.GetString(Read(PackageFormat.Signature)).Trim());
        if (!PackageFormat.Verify(manifestBytes, sig, publicKeyPem))
            throw new CryptographicFailure("firma digital del manifiesto inválida");

        var manifest = JsonSerializer.Deserialize<PackageManifest>(manifestBytes, PackageFormat.Json)
                       ?? throw new InvalidDataException("manifiesto vacío");
        if (manifest.Format != 1) throw new InvalidDataException($"formato {manifest.Format} no soportado");
        var allowed = new[] { PackageFormat.Signatures, PackageFormat.Revoked, PackageFormat.Yara, PackageFormat.YaraCompiled, PackageFormat.Behavior, PackageFormat.Ioc, PackageFormat.Policy };
        var files = new Dictionary<string, byte[]>();
        foreach (var f in manifest.Files)
        {
            if (!allowed.Contains(f.Path)) throw new InvalidDataException($"archivo no permitido en el paquete: {f.Path}");
            var data = Read(f.Path);
            if (data.Length != f.Size || !PackageFormat.Sha256Hex(data).Equals(f.Sha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException($"{f.Path} no coincide con el manifiesto");
            files[f.Path] = data;
        }
        // Cualquier entrada no listada en el manifiesto firmado invalida el paquete.
        var extra = zip.Entries.Select(e => e.FullName).Except([PackageFormat.Manifest, PackageFormat.Signature, .. manifest.Files.Select(f => f.Path)]).ToList();
        if (extra.Count > 0) throw new InvalidDataException("entradas no firmadas en el paquete: " + string.Join(", ", extra));
        return (manifest, files);
    }

    private void Apply(PackageManifest m, Dictionary<string, byte[]> files)
    {
        string Text(string name) => files.TryGetValue(name, out var b) ? Encoding.UTF8.GetString(b) : "";

        if (!m.IsDelta) ClearPackageSignatures();
        if (files.ContainsKey(PackageFormat.Signatures))
            db.Signatures.Upsert(PackageFormat.ReadSignatures(Text(PackageFormat.Signatures)).ToList());
        foreach (var sha in Text(PackageFormat.Revoked).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            if (Core.Validation.IsSha256(sha)) db.Signatures.MarkFalsePositive(sha);

        if (files.ContainsKey(PackageFormat.Yara))
        {
            var rules = JsonSerializer.Deserialize<List<YaraRuleSource>>(files[PackageFormat.Yara], PackageFormat.Json) ?? [];
            db.Yara.ReplaceActiveSet(rules);
            // El conjunto compilado se guarda con la versión en el nombre: un rollback de yara.db apunta al anterior.
            if (files.TryGetValue(PackageFormat.YaraCompiled, out var compiled))
            {
                Directory.CreateDirectory(paths.ActiveRules);
                var target = Path.Combine(paths.ActiveRules, $"package-{m.Version}.yarc");
                File.WriteAllBytes(target + ".tmp", compiled);
                File.Move(target + ".tmp", target, overwrite: true);
                db.Yara.PackageCompiledRules = target;
            }
            else
            {
                db.Yara.PackageCompiledRules = null;
            }
        }
        if (files.ContainsKey(PackageFormat.Behavior))
        {
            var rules = JsonSerializer.Deserialize<List<BehaviorRule>>(files[PackageFormat.Behavior], PackageFormat.Json) ?? [];
            db.Behavior.Upsert(rules);
        }
        if (files.TryGetValue(PackageFormat.Policy, out var policy)) ApplyPolicy(policy);
        if (files.ContainsKey(PackageFormat.Ioc))
            db.Intel.UpsertIndicators(PackageFormat.ReadIocs(Text(PackageFormat.Ioc)).ToList());
    }

    /// <summary>
    /// Fusiona la política firmada del administrador en settings.json (las claves de la política prevalecen;
    /// el resto de la configuración local se conserva). Algunas opciones se aplican al reiniciar.
    /// Nunca puede contener secretos: las claves de API viven en el almacén DPAPI de cada equipo.
    /// </summary>
    private void ApplyPolicy(byte[] json)
    {
        var policy = System.Text.Json.Nodes.JsonNode.Parse(json) as System.Text.Json.Nodes.JsonObject
                     ?? throw new InvalidDataException("policy.json no es un objeto JSON");
        var current = File.Exists(paths.SettingsFile)
            ? System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(paths.SettingsFile)) as System.Text.Json.Nodes.JsonObject ?? []
            : [];
        Merge(current, policy);
        // Se valida que el resultado sigue siendo una configuración legible antes de escribirla.
        _ = JsonSerializer.Deserialize<SantallaSettings>(current.ToJsonString(), SantallaSettings.JsonOptions)
            ?? throw new InvalidDataException("la política produce una configuración inválida");
        var tmp = paths.SettingsFile + ".tmp";
        File.WriteAllText(tmp, current.ToJsonString(SantallaSettings.JsonOptions));
        File.Move(tmp, paths.SettingsFile, overwrite: true);
        log.Audit("POLICY_APPLIED", string.Join(",", policy.Select(kv => kv.Key)));
    }

    public static void Merge(System.Text.Json.Nodes.JsonObject target, System.Text.Json.Nodes.JsonObject source)
    {
        foreach (var (key, value) in source)
        {
            var existingKey = target.Select(kv => kv.Key).FirstOrDefault(k => k.Equals(key, StringComparison.OrdinalIgnoreCase)) ?? key;
            if (value is System.Text.Json.Nodes.JsonObject obj && target[existingKey] is System.Text.Json.Nodes.JsonObject sub) Merge(sub, obj);
            else target[existingKey] = value?.DeepClone();
        }
    }

    /// <summary>Un paquete completo sustituye las firmas distribuidas, conservando las locales del usuario.</summary>
    private void ClearPackageSignatures()
    {
        using var c = db.Signatures.Db.Open();
        SqliteDb.Exec(c, "DELETE FROM Hashes WHERE Source <> 'local'; DELETE FROM Threats WHERE Id NOT IN (SELECT ThreatId FROM Hashes WHERE ThreatId IS NOT NULL);");
    }

    private string Backup(long version)
    {
        var dir = Path.Combine(paths.Backups, $"{version}-{DateTime.UtcNow:yyyyMMddHHmmss}");
        Directory.CreateDirectory(dir);
        foreach (var d in db.UpdatableDatabases)
        {
            d.ReleaseFile();
            File.Copy(d.Path, Path.Combine(dir, Path.GetFileName(d.Path)), overwrite: true);
        }
        if (File.Exists(paths.SettingsFile)) File.Copy(paths.SettingsFile, Path.Combine(dir, "settings.json"), overwrite: true);
        return dir;
    }

    private void RestoreBackup(string dir)
    {
        foreach (var d in db.UpdatableDatabases)
        {
            var src = Path.Combine(dir, Path.GetFileName(d.Path));
            if (!File.Exists(src)) continue;
            d.ReleaseFile();
            foreach (var suffix in new[] { "-wal", "-shm" })
                if (File.Exists(d.Path + suffix)) File.Delete(d.Path + suffix);
            File.Copy(src, d.Path, overwrite: true);
        }
        var settings = Path.Combine(dir, "settings.json");
        if (File.Exists(settings)) File.Copy(settings, paths.SettingsFile, overwrite: true);
    }

    private void PruneBackups()
    {
        if (Directory.Exists(paths.Backups))
            foreach (var old in Directory.GetDirectories(paths.Backups).OrderByDescending(Directory.GetCreationTimeUtc).Skip(settings.KeepBackups))
                Directory.Delete(old, true);
        // Conjuntos YARA compilados: se conservan tantos como copias de seguridad (+ el actual) para poder revertir.
        if (Directory.Exists(paths.ActiveRules))
            foreach (var old in Directory.GetFiles(paths.ActiveRules, "package-*.yarc").OrderByDescending(f => f).Skip(settings.KeepBackups + 1))
                if (!old.Equals(db.Yara.PackageCompiledRules, StringComparison.OrdinalIgnoreCase)) File.Delete(old);
    }

    private UpdateResult Fail(long from, long to, string message)
    {
        db.Operational.AddUpdateHistory(Component, from, to, "check", "Failed", message);
        log.Warn("Actualización: " + message);
        return new UpdateResult(false, from, to, message);
    }

    private static bool IsHttp(string channel) => channel.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || channel.StartsWith("http://", StringComparison.OrdinalIgnoreCase);

    private static async Task<string> ReadChannelTextAsync(string channel, string name, CancellationToken ct)
    {
        if (IsHttp(channel))
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
            return await http.GetStringAsync(new Uri(new Uri(channel.TrimEnd('/') + "/"), name), ct);
        }
        return await File.ReadAllTextAsync(Path.Combine(channel, name), ct);
    }

    private static async Task DownloadAsync(string channel, string file, string dest, CancellationToken ct)
    {
        if (!Core.Validation.IsSafeRelativePath(file)) throw new InvalidDataException("nombre de paquete inseguro en latest.json");
        Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
        if (IsHttp(channel))
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(10) };
            await using var s = await http.GetStreamAsync(new Uri(new Uri(channel.TrimEnd('/') + "/"), file), ct);
            await using var f = File.Create(dest);
            await s.CopyToAsync(f, ct);
        }
        else
        {
            File.Copy(Path.Combine(channel, file), dest, overwrite: true);
        }
    }

    /// <summary>Informa la versión instalada al canal (carpeta compartida) para el panel de sincronización.</summary>
    private void ReportStatus(string channel, UpdateResult result)
    {
        if (IsHttp(channel)) return;
        try
        {
            var dir = Path.Combine(channel, "status");
            Directory.CreateDirectory(dir);
            var status = new EndpointStatus(Environment.MachineName, InstalledVersion, DateTimeOffset.UtcNow, result.Success ? null : result.Message);
            File.WriteAllText(Path.Combine(dir, Environment.MachineName + ".json"), JsonSerializer.Serialize(status, PackageFormat.Json));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            log.Warn("No se pudo informar el estado al canal: " + ex.Message);
        }
    }
}

public sealed class CryptographicFailure(string message) : Exception(message);
