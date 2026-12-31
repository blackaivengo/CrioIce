using System.Security.Cryptography;
using System.Text;
using CrioIce.Core;

namespace CrioIce.Tests;

public sealed class DriverTests
{
    private const string Windows = @"C:\Windows";

    [Theory]
    [InlineData("ACPI", @"\SystemRoot\System32\drivers\ACPI.sys", @"C:\Windows\System32\drivers\ACPI.sys")]
    [InlineData("disk", @"System32\drivers\disk.sys", @"C:\Windows\System32\drivers\disk.sys")]
    [InlineData("disk", @"system32\DRIVERS\disk.sys", @"C:\Windows\system32\DRIVERS\disk.sys")]
    [InlineData("tool", @"\??\C:\Program Files\Tool\tool.sys", @"C:\Program Files\Tool\tool.sys")]
    [InlineData("tool", @"C:\Program Files\Tool\tool.sys", @"C:\Program Files\Tool\tool.sys")]
    [InlineData("tool", "\"C:\\Program Files\\Tool\\tool.sys\"", @"C:\Program Files\Tool\tool.sys")]
    [InlineData("tool", @"%SystemRoot%\System32\drivers\tool.sys", @"C:\Windows\System32\drivers\tool.sys")]
    [InlineData("tool", @"\Windows\System32\drivers\tool.sys", @"C:\Windows\System32\drivers\tool.sys")]
    [InlineData("Beep", null, @"C:\Windows\System32\drivers\Beep.sys")]
    [InlineData("Beep", "  ", @"C:\Windows\System32\drivers\Beep.sys")]
    public void DriverPathsBecomeOrdinaryPaths(string name, string? imagePath, string expected)
    {
        Assert.Equal(expected, DriverPaths.Normalize(name, imagePath, Windows));
    }

    private sealed class FakeDrivers(params RawDriver[] drivers) : IDriverSource
    {
        public IReadOnlyList<RawDriver> Running() => drivers;
    }

    private sealed class FakeFiles(Dictionary<string, FileReport> reports) : IFileInspector
    {
        public FileReport Inspect(string path) =>
            reports.TryGetValue(path, out var report) ? report : new FileReport(FileFacts.Missing(path), SignatureInfo.NotSigned, null);
    }

    private static FileReport File(string path, string hash, bool signed = true) => new(
        new FileFacts(path, true, 10, Sha256: hash),
        signed ? new SignatureInfo(SignatureState.Valid, SignatureKind.Catalog, Signer: "Microsoft Windows") : SignatureInfo.NotSigned,
        null);

    [Fact]
    public void DriversAreJudgedByTheThreatDataAndTheirSignature()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var builder = new ThreatDataBuilder();
        builder.AddVulnerableDriver(new string('1', 64), "Vulnerable driver: RTCore64.sys");
        builder.AddVulnerableDriver(new string('2', 64), "Malicious driver: rootkit.sys");
        builder.AddMalware(new string('3', 64), "Some malware");
        var threats = ThreatData.Load(builder.Build(1, DateTime.UtcNow, key), key);
        var files = new FakeFiles(new Dictionary<string, FileReport>(StringComparer.OrdinalIgnoreCase)
        {
            [@"C:\Windows\System32\drivers\good.sys"] = File(@"C:\Windows\System32\drivers\good.sys", new string('0', 64)),
            [@"C:\Tools\RTCore64.sys"] = File(@"C:\Tools\RTCore64.sys", new string('1', 64)),
            [@"C:\Windows\System32\drivers\rootkit.sys"] = File(@"C:\Windows\System32\drivers\rootkit.sys", new string('2', 64)),
            [@"C:\Windows\System32\drivers\bad.sys"] = File(@"C:\Windows\System32\drivers\bad.sys", new string('3', 64)),
            [@"C:\Windows\System32\drivers\plain.sys"] = File(@"C:\Windows\System32\drivers\plain.sys", new string('4', 64), signed: false),
        });
        var inventory = new DriverInventory(
            new FakeDrivers(
                new RawDriver("good", "Good driver", @"\SystemRoot\System32\drivers\good.sys"),
                new RawDriver("RTCore64", null, @"\??\C:\Tools\RTCore64.sys"),
                new RawDriver("rootkit", null, @"System32\drivers\rootkit.sys"),
                new RawDriver("bad", null, null),
                new RawDriver("plain", null, null),
                new RawDriver("vanished", null, @"\??\X:\gone\vanished.sys")),
            files, threats, Windows);

        var drivers = inventory.Build().ToDictionary(d => d.Name);

        Assert.Equal(DriverFlag.None, drivers["good"].Flag);
        Assert.Null(drivers["good"].Finding);
        Assert.Equal(DriverFlag.Vulnerable, drivers["RTCore64"].Flag);
        Assert.Contains("RTCore64.sys", drivers["RTCore64"].Finding, StringComparison.Ordinal);
        Assert.Equal(DriverFlag.Malicious, drivers["rootkit"].Flag);
        Assert.Equal(DriverFlag.Malicious, drivers["bad"].Flag);
        Assert.Equal(DriverFlag.NotSigned, drivers["plain"].Flag);
        Assert.Equal(DriverFlag.None, drivers["vanished"].Flag);   // an unreadable path is not an alarm
        Assert.Equal(6, drivers.Count);
    }

    [Fact]
    public void WithoutThreatDataOnlyTheSignatureCounts()
    {
        var files = new FakeFiles(new Dictionary<string, FileReport>(StringComparer.OrdinalIgnoreCase)
        {
            [@"C:\Windows\System32\drivers\a.sys"] = File(@"C:\Windows\System32\drivers\a.sys", new string('1', 64)),
        });

        var driver = new DriverInventory(new FakeDrivers(), files, null, Windows).Describe(new RawDriver("a", null, null));

        Assert.Equal(DriverFlag.None, driver.Flag);
    }

    [Fact]
    public void TheRunningDriversOfThisPcAreReadAndClean()
    {
        var raw = new WindowsDriverSource().Running();

        Assert.True(raw.Count > 20, $"Only {raw.Count} drivers were listed.");
        Assert.All(raw, d => Assert.False(string.IsNullOrEmpty(d.Name)));

        var (_, _, _, inventory) = LocalInspection.Create();
        var drivers = inventory.Build();
        var found = drivers.Count(d => d.File is { Exists: true });
        Assert.True(found > raw.Count * 0.8, $"Only {found} of {raw.Count} driver files were found: the paths are not understood.");

        // On a clean build machine, Windows' own drivers must verify: a "not signed" here means the signature check is wrong.
        var unsignedWindows = drivers.Where(d => d.Flag == DriverFlag.NotSigned && d.File?.Company == "Microsoft Corporation").ToList();
        Assert.True(unsignedWindows.Count == 0, "Not signed: " + string.Join(", ", unsignedWindows.Select(d => d.Path)));
    }

    [Fact]
    public void LolDriversDataIsImported()
    {
        const string json = """
            [
              { "Category": "vulnerable driver", "Tags": ["RTCore64.sys"], "KnownVulnerableSamples": [
                  { "Filename": "RTCore64.sys", "SHA256": "01AA278B07B58DC46C84BD0B1B5C8E9EE4E62EA0BF7A695862444AF32E87F1FD", "OriginalFilename": "" },
                  { "Filename": "", "SHA256": "", "OriginalFilename": "nohash.sys" },
                  { "Filename": "", "SHA256": "1111111111111111111111111111111111111111111111111111111111111111" } ] },
              { "Category": "malicious", "Tags": ["poortry.sys"], "KnownVulnerableSamples": [
                  { "OriginalFilename": "RWTKrl.sys", "SHA256": "090d409f86430e078694e621ad0bd5e458d32aa727f0eb99bda3961577df8d49" } ] },
              { "Category": "vulnerable driver" },
              "not a driver"
            ]
            """;
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));

        var entries = LolDrivers.Read(stream);

        Assert.Equal(3, entries.Count);
        Assert.Equal("Vulnerable driver: RTCore64.sys", entries["01aa278b07b58dc46c84bd0b1b5c8e9ee4e62ea0bf7a695862444af32e87f1fd"]);
        Assert.Equal("Vulnerable driver: RTCore64.sys", entries[new string('1', 64)]);   // named by the entry's tag
        Assert.Equal("Malicious driver: RWTKrl.sys", entries["090d409f86430e078694e621ad0bd5e458d32aa727f0eb99bda3961577df8d49"]);
    }

    [Fact]
    public void TheShippedDriverListIsUnderstood()
    {
        var file = Path.Combine(AppContext.BaseDirectory, "threat-data", "vulnerable-drivers.txt");
        var builder = new ThreatDataBuilder();
        using var reader = new StreamReader(file);

        var rejected = ThreatDataBuilder.ReadList(reader, builder.AddVulnerableDriver);

        Assert.Empty(rejected);
        Assert.True(builder.DriverCount > 1000, $"{builder.DriverCount} drivers");
    }
}
