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
