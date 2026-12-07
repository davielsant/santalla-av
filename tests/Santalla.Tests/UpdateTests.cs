using Santalla.Core.Config;
using System.IO.Compression;
using Santalla.Core.Models;
using Santalla.IntelManager.Packaging;
using Santalla.Updater;

namespace Santalla.Tests;

/// <summary>Ciclo completo Manager → paquete firmado → cliente, con delta, manipulación y rollback.</summary>
public class UpdateTests : IDisposable
{
    private readonly TestEnv _manager = new();
    private readonly TestEnv _client = new();
    private readonly string _channel = Path.Combine(Path.GetTempPath(), "santalla-tests", "channel-" + Guid.NewGuid().ToString("N")[..8]);

    private static Indicator Sig(char c, string family) => new()
    {
        Type = IndicatorType.Sha256, Value = new string(c, 64), Source = "MalwareBazaar", Family = family,
        Confidence = 0.9, Validation = ValidationState.Validated,
    };

    [Fact]
    public async Task Signed_full_and_delta_packages_apply_and_roll_back()
    {
        var keys = new SigningKeys(Path.Combine(_manager.Root, "keys"));
        var pub = keys.Generate();
        using var mgr = _manager.Runtime();
        mgr.Db.Signatures.Upsert([Sig('a', "Emotet"), Sig('b', "Lumma")]);
        var builder = new PackageBuilder(mgr.Db, keys, Core.NullLog.Instance);
        var p1 = builder.Build(Path.Combine(_manager.Root, "out1"), _channel);
        builder.Publish(p1, _channel);

        using var client = _client.Runtime();
        client.Settings.Updates.PublicKeyPem = pub;
        client.Settings.Updates.Channel = _channel;
        var r1 = await client.Updater.CheckAndApplyAsync(CancellationToken.None);
        Assert.True(r1.Success, r1.Message);
        Assert.Equal(p1.Version, client.Updater.InstalledVersion);
        Assert.Equal(2, client.Db.Signatures.CountActive());
        Assert.Equal("Malware.Emotet", client.Db.Signatures.FindBySha256(new string('a', 64))!.ThreatName);
        Assert.True(client.Db.Yara.Count(ValidationState.Active) >= 4);

        // Nueva versión: una firma nueva y otra revocada por falso positivo → delta.
        await Task.Delay(1100);
        mgr.Db.Signatures.Upsert([Sig('c', "Remcos")]);
        mgr.Db.Signatures.MarkFalsePositive(new string('b', 64));
        var p2 = builder.Build(Path.Combine(_manager.Root, "out2"), _channel);
        Assert.NotNull(p2.DeltaPath);
        builder.Publish(p2, _channel);
        var r2 = await client.Updater.CheckAndApplyAsync(CancellationToken.None);
        Assert.True(r2.Success, r2.Message);
        Assert.Contains("delta", r2.Message);
        Assert.NotNull(client.Db.Signatures.FindBySha256(new string('c', 64)));
        Assert.Null(client.Db.Signatures.FindBySha256(new string('b', 64)));
        Assert.True(File.Exists(Path.Combine(_channel, "status", Environment.MachineName + ".json")));

        // Rollback a la versión anterior.
        var rb = client.Updater.Rollback();
        Assert.True(rb.Success, rb.Message);
        Assert.Equal(p1.Version, client.Updater.InstalledVersion);
        Assert.NotNull(client.Db.Signatures.FindBySha256(new string('b', 64)));
    }

    [Fact]
    public async Task Third_party_rules_travel_compiled_and_detect_without_text_on_client()
    {
        var keys = new SigningKeys(Path.Combine(_manager.Root, "keys"));
        var pub = keys.Generate();
        using var mgr = _manager.Runtime();
        var hex = string.Join(' ', System.Text.Encoding.ASCII.GetBytes("THIRD-PARTY-TEST-PATTERN").Select(b => b.ToString("X2")));
        var (id, _) = mgr.Db.Yara.Add(new YaraRuleSource("tp_rule", "YARAify", "CC0 1.0",
            $"rule Third_Party_Test {{ meta: severity = 90 threat_name = \"TP.Test\" strings: $a = {{ {hex} }} condition: $a }}"), ValidationState.Validated);
        Assert.True(mgr.Db.Yara.Approve(id, "test"));
        var pkg = new PackageBuilder(mgr.Db, keys, Core.NullLog.Instance, mgr.YaraCli, mgr.Paths.Temp).Build(Path.Combine(_manager.Root, "out"));
        Assert.Equal(1, pkg.Manifest.Counts["yara"]);

        using var client = _client.Runtime();
        client.Settings.Updates.PublicKeyPem = pub;
        var r = await client.Updater.ApplyPackageAsync(pkg.FullPath, false, CancellationToken.None);
        Assert.True(r.Success, r.Message);
        Assert.NotNull(client.Yara.PackageRules);
        // El cliente guarda los metadatos (fuente, licencia, hash) pero no el texto de la regla.
        var meta = Assert.Single(client.Db.Yara.List(ValidationState.Active), x => x.Name == "tp_rule");
        Assert.Equal("", client.Db.Yara.GetText(meta.Id));

        var sample = _client.File("tp.bin", "xx THIRD-PARTY-TEST-PATTERN xx");
        var results = new List<ScanResult>();
        await client.Scanner.ScanAsync(new Engine.ScanRequest { Kind = ScanKind.Custom, Paths = [sample], UseReputation = false, OnResult = results.Add }, null, CancellationToken.None);
        Assert.Equal(Verdict.Malicious, results[0].Assessment.Verdict);
        Assert.Equal("TP.Test", results[0].Assessment.ThreatName);
    }

    [Fact]
    public async Task Signed_policy_is_merged_into_client_settings_and_rolled_back()
    {
        var keys = new SigningKeys(Path.Combine(_manager.Root, "keys"));
        var pub = keys.Generate();
        using var mgr = _manager.Runtime();
        var policyFile = Path.Combine(_manager.Root, "policy.json");
        File.WriteAllText(policyFile, """{ "realTime": { "onMalicious": "Log" }, "exclusions": ["D:\\Datos\\Compilaciones"] }""");
        var pkg = new PackageBuilder(mgr.Db, keys, Core.NullLog.Instance) { PolicyFile = policyFile }.Build(Path.Combine(_manager.Root, "out"));

        using (var client = _client.Runtime())
        {
            client.Settings.Updates.PublicKeyPem = pub;
            client.SaveSettings();
            Assert.True((await client.Updater.ApplyPackageAsync(pkg.FullPath, false, CancellationToken.None)).Success);
        }
        var s = SantallaSettings.Load(_client.Paths.SettingsFile);
        Assert.Equal(ThreatAction.Log, s.RealTime.OnMalicious);
        Assert.Contains(@"D:\Datos\Compilaciones", s.Exclusions);
        Assert.True(s.RealTime.ProcessMonitor == false); // lo no incluido en la política se conserva

        using (var client = _client.Runtime()) Assert.True(client.Updater.Rollback().Success);
        Assert.Equal(ThreatAction.Quarantine, SantallaSettings.Load(_client.Paths.SettingsFile).RealTime.OnMalicious);

        File.WriteAllText(policyFile, """{ "virusTotal": { "apiKey": "x" } }""");
        Assert.Throws<InvalidOperationException>(() => new PackageBuilder(mgr.Db, keys, Core.NullLog.Instance) { PolicyFile = policyFile }.Build(Path.Combine(_manager.Root, "out2")));
    }

    [Fact]
    public async Task Tampered_or_unsigned_packages_are_rejected_without_changes()
    {
        var keys = new SigningKeys(Path.Combine(_manager.Root, "keys"));
        var pub = keys.Generate();
        using var mgr = _manager.Runtime();
        mgr.Db.Signatures.Upsert([Sig('a', "Emotet")]);
        var pkg = new PackageBuilder(mgr.Db, keys, Core.NullLog.Instance).Build(Path.Combine(_manager.Root, "out"));

        using var client = _client.Runtime();
        client.Settings.Updates.PublicKeyPem = pub;

        // 1. Contenido modificado tras la firma.
        var tampered = Path.Combine(_manager.Root, "tampered.zip");
        File.Copy(pkg.FullPath, tampered);
        using (var z = ZipFile.Open(tampered, ZipArchiveMode.Update))
        {
            z.GetEntry(PackageFormat.Signatures)!.Delete();
            using var s = z.CreateEntry(PackageFormat.Signatures).Open();
            s.Write(System.Text.Encoding.UTF8.GetBytes($"{new string('f', 64)}\tEvil\t\tx\t1\t100\n"));
        }
        var r1 = await client.Updater.ApplyPackageAsync(tampered, false, CancellationToken.None);
        Assert.False(r1.Success);
        Assert.Contains("no coincide", r1.Message);

        // 2. Firmado con otra clave.
        var otherKeys = new SigningKeys(Path.Combine(_manager.Root, "other"));
        otherKeys.Generate();
        var foreign = new PackageBuilder(mgr.Db, otherKeys, Core.NullLog.Instance).Build(Path.Combine(_manager.Root, "out-foreign"));
        var r2 = await client.Updater.ApplyPackageAsync(foreign.FullPath, false, CancellationToken.None);
        Assert.False(r2.Success);
        Assert.Contains("firma", r2.Message);

        Assert.Equal(0, client.Updater.InstalledVersion);
        Assert.Equal(0, client.Db.Signatures.CountActive());

        // 3. Versión antigua (downgrade) rechazada salvo petición explícita.
        Assert.True((await client.Updater.ApplyPackageAsync(pkg.FullPath, false, CancellationToken.None)).Success);
        Assert.False((await client.Updater.ApplyPackageAsync(pkg.FullPath, false, CancellationToken.None)).Success);
    }

    [Fact]
    public async Task Failed_post_check_rolls_back_automatically()
    {
        var keys = new SigningKeys(Path.Combine(_manager.Root, "keys"));
        var pub = keys.Generate();
        using var mgr = _manager.Runtime();
        mgr.Db.Signatures.Upsert([Sig('a', "Emotet")]);
        var pkg = new PackageBuilder(mgr.Db, keys, Core.NullLog.Instance).Build(Path.Combine(_manager.Root, "out"));

        using var client = _client.Runtime();
        client.Settings.Updates.PublicKeyPem = pub;
        client.Updater.PostApplyCheck = _ => Task.FromResult(false);
        var r = await client.Updater.ApplyPackageAsync(pkg.FullPath, false, CancellationToken.None);
        Assert.False(r.Success);
        Assert.Equal(0, client.Updater.InstalledVersion);
        Assert.Equal(0, client.Db.Signatures.CountActive());
        Assert.Contains(client.Db.Operational.UpdateHistory(), h => h.Result == "RolledBack");
    }

    public void Dispose()
    {
        _manager.Dispose();
        _client.Dispose();
        try { Directory.Delete(_channel, true); } catch (IOException) { }
    }
}
