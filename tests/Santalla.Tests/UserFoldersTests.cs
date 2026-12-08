using Santalla.Core;

namespace Santalla.Tests;

public class UserFoldersTests
{
    [Fact]
    public void ForProfile_UsesDefaultsWhenHiveIsNotLoaded()
    {
        var f = UserFolders.ForProfile("S-1-5-21-1-2-3-1001", @"C:\Users\ana", _ => null);
        Assert.Equal(@"C:\Users\ana\Desktop", f.Desktop);
        Assert.Equal(@"C:\Users\ana\Documents", f.Documents);
        Assert.Equal(@"C:\Users\ana\Downloads", f.Downloads);
        Assert.Equal(@"C:\Users\ana\AppData\Local\Temp", f.Temp);
    }

    [Fact]
    public void ForProfile_ExpandsRedirectionAgainstThatUsersProfile()
    {
        // Con OneDrive el hive guarda "%USERPROFILE%\OneDrive\Desktop": debe resolverse al perfil del usuario, no al de SYSTEM.
        var f = UserFolders.ForProfile("S-1-5-21-1-2-3-1001", @"C:\Users\ana",
            name => name == "Desktop" ? @"%USERPROFILE%\OneDrive\Desktop" : name == "Personal" ? @"D:\Docs\ana" : null);
        Assert.Equal(@"C:\Users\ana\OneDrive\Desktop", f.Desktop);
        Assert.Equal(@"D:\Docs\ana", f.Documents);
        Assert.Equal(@"C:\Users\ana\Pictures", f.Pictures);
    }

    [Fact]
    public void All_ReturnsCurrentUserWhenNotRunningAsSystem()
    {
        Assert.False(UserFolders.IsLocalSystem());
        var all = UserFolders.All();
        Assert.Single(all);
        Assert.Equal(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), all[0].Profile);
    }
}
