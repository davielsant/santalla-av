using Santalla.Core.Config;

namespace Santalla.Tests;

/// <summary>Perfil comercial: solo se activan fuentes cuyos términos permiten claramente el uso comercial.</summary>
public class LicensingTests : IDisposable
{
    private readonly string _dir = TestEnv.NewDir("lic-");

    [Fact]
    public void Commercial_profile_enables_only_approved_sources()
    {
        var s = new SantallaSettings().ApplyLicensing();
        Assert.Equal(UsageProfile.Commercial, s.Licensing.Profile);
        Assert.False(s.Feeds.LolDriversBlocked);
        Assert.False(s.AbuseCh.FeodoBlocked);
        Assert.False(s.AbuseCh.YaraifyBlocked);
        Assert.True(s.VirusTotal.LicenseBlocked);
        Assert.True(s.AbuseCh.CommercialFeedsBlocked);
        Assert.True(s.Feeds.VirusShareBlocked);
        Assert.True(s.Feeds.RfxnBlocked);
        Assert.True(s.Feeds.SaneSecurityBlocked);
        Assert.True(s.ClamAv.OfficialLicenseBlocked);
        Assert.DoesNotContain("GPL-3.0", s.AbuseCh.EffectiveRuleLicenses);
        Assert.Contains("CC0", s.AbuseCh.EffectiveRuleLicenses);
    }

    [Fact]
    public void User_opt_in_unlocks_direct_download_and_pending_but_never_rejected()
    {
        var s = new SantallaSettings();
        s.Licensing.UserOptIn = [FeedLicensing.SaneSecurity, FeedLicensing.ClamAvOfficial, FeedLicensing.VirusTotalPublic, FeedLicensing.VirusShare];
        s.ApplyLicensing();
        Assert.False(s.Feeds.SaneSecurityBlocked);
        Assert.False(s.ClamAv.OfficialLicenseBlocked);
        Assert.True(s.VirusTotal.LicenseBlocked);
        Assert.True(s.Feeds.VirusShareBlocked);
        s.AbuseCh.AcceptNonCommercialRuleLicenses = true;
        Assert.False(s.AbuseCh.EffectiveAcceptNonCommercial);
    }

    [Fact]
    public void ClamAv_databases_already_on_disk_are_loaded_only_if_the_profile_allows_them()
    {
        // Hallazgo del laboratorio: en Commercial sin activación, unas bases oficiales copiadas a mano se cargaban.
        Assert.Equal(FeedLicensing.ClamAvOfficial, FeedLicensing.ClamAvDatabaseFeed("daily.cld"));
        Assert.Equal(FeedLicensing.Rfxn, FeedLicensing.ClamAvDatabaseFeed("rfxn.hdb"));
        Assert.Equal(FeedLicensing.SaneSecurityThirdParty, FeedLicensing.ClamAvDatabaseFeed("porcupine.ndb"));
        Assert.Equal(FeedLicensing.SaneSecurity, FeedLicensing.ClamAvDatabaseFeed("junk.ndb"));

        using var env = new TestEnv();
        var db = Path.Combine(env.Paths.Root, "clamav", "db");
        Directory.CreateDirectory(db);
        var header = System.Text.Encoding.ASCII.GetBytes("ClamAV-VDB:07 Dec 2026 09-21 +0000:28207:100:90:x:x:x".PadRight(512));
        File.WriteAllBytes(Path.Combine(db, "main.cvd"), header);
        File.WriteAllText(Path.Combine(db, "rfxn.ndb"), "a:0:*:41424344\n");

        var commercial = new SantallaSettings().ApplyLicensing();
        var m = new Santalla.Engine.ClamAv.ClamAvManager(commercial.ClamAv, env.Paths, Santalla.Core.NullLog.Instance);
        Assert.Empty(m.ReadDatabases());
        Assert.Empty(m.UnofficialDatabases());
        Assert.Equal(["main.cvd", "rfxn.ndb"], m.BlockedDatabases());

        var optIn = new SantallaSettings();
        optIn.Licensing.UserOptIn = [FeedLicensing.ClamAvOfficial];
        m = new Santalla.Engine.ClamAv.ClamAvManager(optIn.ApplyLicensing().ClamAv, env.Paths, Santalla.Core.NullLog.Instance);
        Assert.Single(m.ReadDatabases());
        Assert.Equal(["rfxn.ndb"], m.BlockedDatabases());

        var personal = new SantallaSettings();
        personal.Licensing.Profile = UsageProfile.PersonalResearch;
        m = new Santalla.Engine.ClamAv.ClamAvManager(personal.ApplyLicensing().ClamAv, env.Paths, Santalla.Core.NullLog.Instance);
        Assert.Empty(m.BlockedDatabases());
        Assert.Single(m.UnofficialDatabases());
    }

    [Fact]
    public void Existing_installations_keep_their_sources_as_personal_use()
    {
        var path = Path.Combine(_dir, "settings.json");
        File.WriteAllText(path, """{ "feeds": { "virusShareEnabled": true } }""");
        var s = SantallaSettings.Load(path);
        Assert.Equal(UsageProfile.PersonalResearch, s.Licensing.Profile);
        Assert.False(s.Feeds.VirusShareBlocked);
        Assert.Contains("\"licensing\"", File.ReadAllText(path));

        var fresh = SantallaSettings.Load(Path.Combine(_dir, "nuevo.json"));
        Assert.Equal(UsageProfile.Commercial, fresh.Licensing.Profile);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }
}
