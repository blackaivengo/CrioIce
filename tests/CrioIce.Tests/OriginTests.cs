using CrioIce.Core;

namespace CrioIce.Tests;

public sealed class OriginTests
{
    private static readonly KnownFolders Folders = new(
        @"C:\Windows", @"C:\Program Files", @"C:\Program Files (x86)", @"C:\ProgramData", @"C:\Users");

    private readonly LocationClassifier _locations = new(Folders, path =>
        path.StartsWith(@"E:\", StringComparison.OrdinalIgnoreCase) ? DriveType.Removable
        : path.StartsWith(@"Z:\", StringComparison.OrdinalIgnoreCase) ? DriveType.Network
        : DriveType.Fixed);

    [Theory]
    [InlineData(@"C:\Windows\System32\svchost.exe", LocationClass.Windows)]
    [InlineData(@"c:\windows\explorer.exe", LocationClass.Windows)]
    [InlineData(@"C:\Windows\Temp\x.exe", LocationClass.Temp)]
    [InlineData(@"C:\Program Files\App\app.exe", LocationClass.ProgramFiles)]
    [InlineData(@"C:\Program Files (x86)\App\app.exe", LocationClass.ProgramFiles)]
    [InlineData(@"C:\Program Files\WindowsApps\Pkg_1.0_x64__id\app.exe", LocationClass.StoreApp)]
    [InlineData(@"C:\ProgramData\Vendor\agent.exe", LocationClass.ProgramData)]
    [InlineData(@"C:\Users\ann\AppData\Local\Programs\tool\tool.exe", LocationClass.UserProfile)]
    [InlineData(@"C:\Users\ann\AppData\Local\Temp\7z123\setup.exe", LocationClass.Temp)]
    [InlineData(@"C:\Users\ann\Downloads\setup.exe", LocationClass.Downloads)]
    [InlineData(@"D:\Games\game.exe", LocationClass.Other)]
    [InlineData(@"E:\autorun.exe", LocationClass.Removable)]
    [InlineData(@"Z:\share\tool.exe", LocationClass.Network)]
    [InlineData(@"\\server\share\tool.exe", LocationClass.Network)]
    [InlineData("", LocationClass.Unknown)]
    [InlineData(null, LocationClass.Unknown)]
    public void PathsAreSortedIntoPlaces(string? path, LocationClass expected)
    {
        Assert.Equal(expected, _locations.Classify(path));
    }

    [Fact]
    public void AFolderWhoseNameOnlyStartsLikeWindowsIsNotWindows()
    {
        Assert.Equal(LocationClass.Other, _locations.Classify(@"C:\WindowsFake\svchost.exe"));
        Assert.Equal(LocationClass.Other, _locations.Classify(@"C:\Program Files Evil\app.exe"));
    }

    [Fact]
    public void OnlyWindowsProgramFilesAndStorePackagesAreProtected()
    {
        Assert.True(LocationClassifier.IsProtected(LocationClass.Windows));
        Assert.True(LocationClassifier.IsProtected(LocationClass.ProgramFiles));
        Assert.True(LocationClassifier.IsProtected(LocationClass.StoreApp));
        Assert.False(LocationClassifier.IsProtected(LocationClass.ProgramData));
        Assert.False(LocationClassifier.IsProtected(LocationClass.Temp));
        Assert.False(LocationClassifier.IsProtected(LocationClass.Downloads));
    }

    [Fact]
    public void TheMarkOfTheWebIsParsed()
    {
        var zone = ZoneInfo.Parse("[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.com/\r\nHostUrl=https://example.com/setup.exe\r\n");

        Assert.NotNull(zone);
        Assert.Equal(3, zone.ZoneId);
        Assert.True(zone.FromInternet);
        Assert.Equal("https://example.com/setup.exe", zone.HostUrl);
        Assert.Equal("https://example.com/", zone.ReferrerUrl);
    }

    [Fact]
    public void ALocalZoneIsNotFromTheInternet()
    {
        var zone = ZoneInfo.Parse("[ZoneTransfer]\nZoneId=1\n");

        Assert.NotNull(zone);
        Assert.False(zone.FromInternet);
        Assert.Null(zone.HostUrl);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("[ZoneTransfer]\r\n")]
    [InlineData("ZoneId=abc")]
    [InlineData("garbage without any structure")]
    public void TextWithoutAZoneGivesNothing(string? text)
    {
        Assert.Null(ZoneInfo.Parse(text));
    }

    [Fact]
    public void AnOverlongUrlIsCut()
    {
        var zone = ZoneInfo.Parse("ZoneId=3\nHostUrl=https://example.com/" + new string('a', 5000));

        Assert.NotNull(zone);
        Assert.Equal(2048, zone.HostUrl!.Length);
    }

    [Theory]
    [InlineData(0x0000, IntegrityLevel.Untrusted)]
    [InlineData(0x1000, IntegrityLevel.Low)]
    [InlineData(0x2000, IntegrityLevel.Medium)]
    [InlineData(0x2100, IntegrityLevel.MediumPlus)]
    [InlineData(0x3000, IntegrityLevel.High)]
    [InlineData(0x4000, IntegrityLevel.System)]
    [InlineData(0x5000, IntegrityLevel.Protected)]
    public void IntegrityLevelsFollowTheWindowsValues(int rid, IntegrityLevel expected)
    {
        Assert.Equal(expected, WindowsProcessSource.IntegrityOf(rid));
    }

    [Theory]
    [InlineData(0, SignatureState.Valid)]
    [InlineData(unchecked((int)0x800B0100), SignatureState.NotSigned)]
    [InlineData(unchecked((int)0x80096010), SignatureState.Tampered)]
    [InlineData(unchecked((int)0x800B0101), SignatureState.Expired)]
    [InlineData(unchecked((int)0x800B010C), SignatureState.Revoked)]
    [InlineData(unchecked((int)0x800B0109), SignatureState.UntrustedRoot)]
    [InlineData(unchecked((int)0x800B0111), SignatureState.Distrusted)]
    [InlineData(unchecked((int)0x80004005), SignatureState.Invalid)]
    public void TrustResultsMapToStates(int result, SignatureState expected)
    {
        Assert.Equal(expected, SignatureInfo.StateOf(result));
    }
}
