using System.Security.Cryptography;
using Santalla.Core.Abstractions;
using Santalla.Core.Config;
using Santalla.Engine.ClamAv;
using Santalla.Intel.Http;

namespace Santalla.Feeds;

/// <summary>Firmas oficiales de ClamAV con freshclam (el CDN limita a 1 comprobación por hora).</summary>
public sealed class FreshClamFeed(ClamAvManager manager, ClamdClient clamd, ClamAvSettings settings) : IFeed
{
    public string Name => "ClamAV";
    public bool Enabled => settings.Enabled && !settings.OfficialLicenseBlocked && manager.FreshclamExe is not null;
    public TimeSpan Interval => ClamAvManager.MinUpdateInterval;

    public async Task<FeedResult> RunAsync(CancellationToken ct)
    {
        var (ok, output) = await manager.UpdateSignaturesAsync(force: false, ct);
        var dbs = manager.ReadDatabases();
        if (ok && await clamd.PingAsync(ct)) await clamd.ReloadAsync(ct);
        var last = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).LastOrDefault() ?? "";
        return new FeedResult(ok, $"{string.Join(", ", dbs.Select(d => $"{d.Name} v{d.Version}"))} — {last}", dbs.Sum(d => (long)d.Signatures));
    }
}

/// <summary>
/// Firmas no oficiales de ClamAV: SaneSecurity (malware, macros, JS, hashes; con su lista blanca) y
/// R-fx Linux Malware Detect. Cada base se valida con clamscan antes de instalarse; clamd se recarga después.
/// </summary>
public sealed class ClamAvUnofficialFeed(ClamAvManager manager, ClamdClient clamd, FeedSettings settings, ClamAvSettings clamSettings, SantallaPaths paths, HttpClient http, ISantallaLog log) : IFeed
{
    /// <summary>Bases orientadas a malware (perfil por defecto).</summary>
    public static readonly string[] SaneSecurityMalware =
    [
        "sigwhitelist.ign2", "sanesecurity.ftm", "badmacro.ndb", "blurl.ndb", "bofhland_malware_attach.hdb", "bofhland_malware_URL.ndb",
        "foxhole_generic.cdb", "foxhole_filename.cdb", "foxhole_js.cdb", "foxhole_js.ndb", "hackingteam.hsb",
        "malwarehash.hsb", "porcupine.hsb", "porcupine.ndb", "rogue.hdb", "shelter.ldb", "winnow_malware_links.ndb",
    ];

    /// <summary>
    /// Bases retiradas (auditoría 2026-12-08): solo contienen una firma de prueba (EICAR / "winnow test"), un aviso de
    /// base discontinuada ("Doppelstern.is.dead", "CRDF.No.Longer.Distributed") o publicidad ("buy subscription
    /// from malware.expert"). No detectan nada real; se borran de las instalaciones existentes.
    /// </summary>
    public static readonly string[] Retired =
    [
        "crdfam.clamav.hdb", "doppelstern.hdb", "doppelstern.ndb", "doppelstern-phishtank.ndb",
        "malware.expert.fp", "malware.expert.hdb", "malware.expert.ldb", "malware.expert.ndb",
        "winnow_malware.hdb", "winnow_extended_malware.hdb", "winnow_extended_malware_links.ndb",
        "winnow.attachments.hdb", "winnow_bad_cw.hdb",
    ];

    /// <summary>
    /// Bases adicionales (perfil "all"): phishing/spam orientadas a correo y MiscreantPunch, que multiplica
    /// por ~12 el tiempo de análisis de ClamAV (medido: 25 s frente a 2 s en 40 drivers grandes).
    /// </summary>
    public static readonly string[] SaneSecurityMail =
    [
        "MiscreantPunch099-Low.ldb",
        "phish.ndb", "phishtank.ndb", "scam.ndb", "junk.ndb", "jurlbl.ndb", "jurlbla.ndb", "lott.ndb", "spam.ldb", "spamattach.hdb", "spamimg.hdb",
        "spear.ndb", "spearl.ndb", "scamnailer.ndb", "bofhland_phishing_URL.ndb", "bofhland_cracked_URL.ndb",
        "winnow_phish_complete.ndb", "winnow_phish_complete_url.ndb", "winnow_spam_complete.ndb", "winnow.complex.patterns.ldb", "foxhole_links.ldb",
        "foxhole_mail.cdb",
    ];

    public static readonly (string Name, string Url)[] Rfxn =
    [
        ("rfxn.hdb", "https://www.rfxn.com/downloads/rfxn.hdb"),
        ("rfxn.ndb", "https://www.rfxn.com/downloads/rfxn.ndb"),
    ];

    /// <summary>Bases producidas por terceros (bofhland, Porcupine, OITC winnow, MiscreantPunch) que SaneSecurity solo distribuye.</summary>
    public static bool IsThirdParty(string name) =>
        name.StartsWith("bofhland", StringComparison.OrdinalIgnoreCase) || name.StartsWith("porcupine", StringComparison.OrdinalIgnoreCase)
        || name.StartsWith("winnow", StringComparison.OrdinalIgnoreCase) || name.StartsWith("MiscreantPunch", StringComparison.OrdinalIgnoreCase);

    public string Name => "ClamAV-NoOficial";
    public bool Enabled => settings.ClamAvUnofficialEnabled && clamSettings.Enabled && manager.ClamscanExe is not null
        && (!settings.SaneSecurityBlocked || !settings.SaneSecurityThirdPartyBlocked || !settings.RfxnBlocked);
    public TimeSpan Interval => TimeSpan.FromHours(Math.Max(1, settings.ClamAvUnofficialIntervalHours));

    public async Task<FeedResult> RunAsync(CancellationToken ct)
    {
        var mirror = settings.SaneSecurityMirror.TrimEnd('/') + "/";
        // Solo las bases que permite el perfil de uso; las que deje de permitir se retiran abajo.
        var names = SaneSecurityMalware.AsEnumerable();
        if (settings.ClamAvUnofficialProfile.Equals("all", StringComparison.OrdinalIgnoreCase)) names = names.Concat(SaneSecurityMail);
        var wanted = names.Where(n => IsThirdParty(n) ? !settings.SaneSecurityThirdPartyBlocked : !settings.SaneSecurityBlocked)
            .Select(n => (n, mirror + n)).ToList();
        if (!settings.RfxnBlocked) wanted.AddRange(Rfxn);

        Directory.CreateDirectory(manager.DatabaseDirectory);
        var staging = Path.Combine(paths.Feeds, "clamav-staging");
        Directory.CreateDirectory(staging);
        int installed = 0, unchanged = 0, failed = 0;
        var errors = new List<string>();
        foreach (var (name, url) in wanted)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using var resp = await HttpHelper.SendWithRetryAsync(http, () => new HttpRequestMessage(HttpMethod.Get, url), ct);
                if (!resp.IsSuccessStatusCode) throw new ApiException($"HTTP {(int)resp.StatusCode}");
                var bytes = await HttpHelper.ReadLimitedBytesAsync(resp, ct, 256L * 1024 * 1024);
                var target = Path.Combine(manager.DatabaseDirectory, name);
                if (File.Exists(target) && SHA256.HashData(await File.ReadAllBytesAsync(target, ct)).AsSpan().SequenceEqual(SHA256.HashData(bytes)))
                {
                    unchanged++;
                    continue;
                }
                var tmp = Path.Combine(staging, name);
                await File.WriteAllBytesAsync(tmp, bytes, ct);
                // Las listas blancas (.ign2/.fp/.sfp) no se pueden probar aisladas; el resto debe cargar en clamscan.
                var error = name.EndsWith(".ign2") || name.EndsWith(".fp") || name.EndsWith(".sfp") || name.EndsWith(".ftm") ? null : await manager.ValidateDatabaseAsync(tmp, ct);
                if (error is not null)
                {
                    failed++;
                    errors.Add($"{name}: inválida ({error})");
                    File.Delete(tmp);
                    continue;
                }
                File.Move(tmp, target, overwrite: true);
                installed++;
            }
            catch (Exception ex) when (ex is ApiException or IOException or HttpRequestException)
            {
                failed++;
                errors.Add($"{name}: {ex.Message}");
            }
        }

        // Retira bases gestionadas por esta fuente que ya no están en el perfil elegido.
        var managed = SaneSecurityMalware.Concat(SaneSecurityMail).Concat(Retired).Concat(Rfxn.Select(r => r.Name)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var wantedNames = wanted.Select(w => w.Item1).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var removed = 0;
        foreach (var f in Directory.EnumerateFiles(manager.DatabaseDirectory))
        {
            var n = Path.GetFileName(f);
            if (managed.Contains(n) && !wantedNames.Contains(n)) { File.Delete(f); removed++; }
        }
        if ((installed > 0 || removed > 0) && await clamd.PingAsync(ct))
            log.Info("clamd: " + await clamd.ReloadAsync(ct));
        var total = manager.UnofficialDatabases().Sum(d => d.Signatures);
        var msg = $"{installed} bases actualizadas, {unchanged} sin cambios, {removed} retiradas, {failed} con error; {total:N0} firmas no oficiales instaladas";
        if (errors.Count > 0) msg += " · " + string.Join("; ", errors.Take(5));
        // Se considera correcto si al menos parte de las bases se pudo instalar o ya estaba al día.
        return new FeedResult(installed + unchanged > 0, msg, total);
    }
}
