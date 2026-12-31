using System.Security.Cryptography;
using CrioIce.Core;
using CrioIce.Core.Api;

namespace CrioIce.Tests;

public sealed class ThreatDataTests : IDisposable
{
    private const string Eicar = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
    private const string Thumbprint = "0123456789ABCDEF0123456789ABCDEF01234567";

    private static readonly DateTime Built = new(2026, 12, 31, 12, 0, 0, DateTimeKind.Utc);

    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "crioice-tests-" + Guid.NewGuid().ToString("N"));

    public ThreatDataTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        _key.Dispose();
        Directory.Delete(_folder, recursive: true);
    }

    private byte[] Package(long version = 5, int extraMalware = 0)
    {
        var builder = new ThreatDataBuilder();
        Assert.True(builder.AddMalware(Eicar, "EICAR test file"));
        for (var i = 0; i < extraMalware; i++)
        {
            Assert.True(builder.AddMalware(Convert.ToHexString(SHA256.HashData(BitConverter.GetBytes(i))), $"Family {i % 7}"));
        }

        Assert.True(builder.AddBadSigner(Thumbprint, "Stolen certificate"));
        Assert.True(builder.AddVulnerableDriver(new string('C', 64), "Vulnerable driver"));
        builder.AddSource(new ThreatSource("Test list", "CC0", "https://example.com"));
        return builder.Build(version, Built, _key);
    }

    [Fact]
    public void APackageIsBuiltVerifiedAndSearched()
    {
        var data = ThreatData.Load(Package(extraMalware: 500), _key);

        Assert.Equal(5, data.Info.Version);
        Assert.Equal(Built, data.Info.BuiltUtc);
        Assert.Equal(501, data.Info.MalwareHashes);
        Assert.Equal(1, data.Info.BadSigners);
        Assert.Equal(1, data.Info.VulnerableDrivers);
        Assert.Equal("Test list", Assert.Single(data.Info.Sources).Name);

        Assert.Equal("EICAR test file", data.Malware(Eicar)?.Label);
        Assert.Equal("EICAR test file", data.Malware(Eicar.ToUpperInvariant())?.Label);
        Assert.Equal("Stolen certificate", data.BadSigner(Thumbprint)?.Label);
        Assert.Equal("Vulnerable driver", data.VulnerableDriver(new string('c', 64))?.Label);
        for (var i = 0; i < 500; i++)
        {
            Assert.Equal($"Family {i % 7}", data.Malware(Convert.ToHexString(SHA256.HashData(BitConverter.GetBytes(i))))?.Label);
        }

        Assert.Null(data.Malware(new string('0', 64)));
        Assert.Null(data.Malware(new string('F', 64)));
        Assert.Null(data.Malware(null));
        Assert.Null(data.Malware("not a hash"));
        Assert.Null(data.Malware(Thumbprint));          // a thumbprint is not a file hash
        Assert.Null(data.BadSigner(Eicar));
        Assert.Null(data.VulnerableDriver(Eicar));
    }

    [Fact]
    public void AChangedPackageIsRefused()
    {
        var package = Package();
        for (var at = 0; at < package.Length; at += Math.Max(1, package.Length / 40))
        {
            var changed = (byte[])package.Clone();
            changed[at] ^= 0x01;
            Assert.Throws<InvalidDataException>(() => ThreatData.Load(changed, _key));
        }
    }

    [Fact]
    public void APackageSignedBySomeoneElseIsRefused()
    {
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        Assert.Throws<InvalidDataException>(() => ThreatData.Load(Package(), other));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(5)]
    [InlineData(13)]
    [InlineData(40)]
    public void ACutOrForeignFileIsRefused(int length)
    {
        var cut = Package().AsSpan(0, length).ToArray();

        Assert.Throws<InvalidDataException>(() => ThreatData.Load(cut, _key));
        Assert.Throws<InvalidDataException>(() => ThreatData.Load(new byte[length], _key));
    }

    [Fact]
    public void WrongFingerprintsAreNotAdded()
    {
        var builder = new ThreatDataBuilder();

        Assert.False(builder.AddMalware("abc", "too short"));
        Assert.False(builder.AddMalware(new string('z', 64), "not hex"));
        Assert.False(builder.AddBadSigner(Eicar, "a hash is not a thumbprint"));
        Assert.Equal(0, builder.MalwareCount);
    }

    [Fact]
    public void ListFilesAreRead()
    {
        var builder = new ThreatDataBuilder();
        using var reader = new StringReader($"# comment\n\n{Eicar} EICAR test file\n{new string('a', 64)}\nnonsense line\n{Eicar} a second name is ignored\n");

        var rejected = ThreatDataBuilder.ReadList(reader, builder.AddMalware);

        Assert.Equal("nonsense line", Assert.Single(rejected));
        Assert.Equal(2, builder.MalwareCount);
        var data = ThreatData.Load(builder.Build(1, Built, _key), _key);
        Assert.Equal("EICAR test file", data.Malware(Eicar)?.Label);
        Assert.Equal(string.Empty, data.Malware(new string('a', 64))?.Label);
    }

    [Fact]
    public void TheStoreNeverGoesBackToAnOlderPackage()
    {
        var file = Path.Combine(_folder, "threat-data.bin");
        var mark = Path.Combine(_folder, "threat-data.version");
        var store = new ThreatDataStore(_key);

        Assert.False(store.TryLoad(file, mark));          // nothing installed
        File.WriteAllBytes(file, Package(version: 7));
        Assert.True(store.TryLoad(file, mark));
        Assert.Equal(7, store.Current.Info.Version);

        File.WriteAllBytes(file, Package(version: 6));
        Assert.False(store.TryLoad(file, mark));
        Assert.Equal(7, store.Current.Info.Version);
        Assert.Contains("older", store.State, StringComparison.Ordinal);

        // After a restart the mark still forbids going back.
        var restarted = new ThreatDataStore(_key);
        Assert.False(restarted.TryLoad(file, mark));
        Assert.True(restarted.Current.IsEmpty);

        File.WriteAllBytes(file, Package(version: 8));
        Assert.True(restarted.TryLoad(file, mark));
        Assert.NotNull(restarted.Malware(Eicar));
    }

    [Fact]
    public void WithoutAKeyNoPackageIsAccepted()
    {
        var file = Path.Combine(_folder, "threat-data.bin");
        File.WriteAllBytes(file, Package());
        var store = new ThreatDataStore(null);

        Assert.False(store.TryLoad(file));
        Assert.True(store.Current.IsEmpty);
        Assert.Null(store.Malware(Eicar));
    }

    [Fact]
    public void ThePlaceholderKeyFileHoldsNoKey()
    {
        Assert.Null(ThreatDataKey.FromPem("# no key yet"));
        Assert.Null(ThreatDataKey.FromPem("-----BEGIN PUBLIC KEY-----\nnot a key\n-----END PUBLIC KEY-----"));

        using var read = ThreatDataKey.FromPem(_key.ExportSubjectPublicKeyInfoPem());
        Assert.NotNull(read);
        Assert.NotNull(ThreatData.Load(Package(), read));
    }

    [Fact]
    public void ThisBuildCarriesCrioSoftsPublicKeyAndNoPrivateKey()
    {
        using var key = ThreatDataKey.Publisher();

        Assert.NotNull(key);
        Assert.Equal(256, key.KeySize);
        Assert.Throws<CryptographicException>(() => key.ExportParameters(includePrivateParameters: true));
        Assert.Throws<InvalidDataException>(() => ThreatData.Load(Package(), key));   // a package signed by anyone else is refused
    }

    [Fact]
    public void AKnownMalwareFileIsMaliciousWhateverItsSignature()
    {
        var threats = ThreatData.Load(Package(), _key);
        var classifier = new TrustClassifier(TrustedPublishers.Default, fullRights: true, threats);
        const string path = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
        var signed = new SignatureInfo(SignatureState.Valid, SignatureKind.Embedded, Signer: "Google LLC");
        var report = new FileReport(new FileFacts(path, true, 68, Sha256: Eicar.ToUpperInvariant()), signed, null);

        var result = classifier.Classify(new RawProcess(100, 4, "chrome.exe", path), report, LocationClass.ProgramFiles);

        Assert.Equal(Verdict.Malicious, result.Verdict);
        Assert.Equal(ReasonCodes.KnownMalware, result.Reasons[0].Code);
        Assert.Contains("EICAR", result.Reasons[0].Text, StringComparison.Ordinal);
    }

    [Fact]
    public void AFileSignedWithAMalwareCertificateIsMalicious()
    {
        var threats = ThreatData.Load(Package(), _key);
        var classifier = new TrustClassifier(TrustedPublishers.Default, fullRights: true, threats);
        const string path = @"C:\Program Files\Tool\tool.exe";
        var signed = new SignatureInfo(SignatureState.Valid, SignatureKind.Embedded, Signer: "Google LLC", Thumbprint: Thumbprint);
        var report = new FileReport(new FileFacts(path, true, 10, Sha256: new string('9', 64)), signed, null);

        var result = classifier.Classify(new RawProcess(100, 4, "tool.exe", path), report, LocationClass.ProgramFiles);

        Assert.Equal(Verdict.Malicious, result.Verdict);
        Assert.Equal(ReasonCodes.MalwareSigner, result.Reasons[0].Code);
    }

    [Fact]
    public void WithoutAMatchTheVerdictIsUnchanged()
    {
        var classifier = new TrustClassifier(TrustedPublishers.Default, fullRights: true, ThreatData.Load(Package(), _key));
        const string path = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
        var report = new FileReport(
            new FileFacts(path, true, 10, Sha256: new string('9', 64)),
            new SignatureInfo(SignatureState.Valid, SignatureKind.Embedded, Signer: "Google LLC", Thumbprint: new string('8', 40)), null);

        Assert.Equal(Verdict.Trusted, classifier.Classify(new RawProcess(100, 4, "chrome.exe", path), report, LocationClass.ProgramFiles).Verdict);
    }

    [Fact]
    public void TheStatusReportsTheThreatData()
    {
        var file = Path.Combine(_folder, "threat-data.bin");
        File.WriteAllBytes(file, Package(version: 42));
        var threats = new ThreatDataStore(_key);
        var inventory = new InventoryStore();

        var before = new ApiHandler(inventory, threats).Handle(new ApiRequest(ApiCommands.Status), new ApiClient(false, null));
        Assert.Null(before.Status!.ThreatData);
        Assert.NotNull(before.Status.ThreatDataState);

        Assert.True(threats.TryLoad(file));
        var after = new ApiHandler(inventory, threats).Handle(new ApiRequest(ApiCommands.Status), new ApiClient(false, null));
        Assert.Equal(42, after.Status!.ThreatData!.Version);

        var wire = ApiJson.DeserializeResponse(ApiJson.Serialize(after));
        Assert.Equal(42, wire!.Status!.ThreatData!.Version);
        Assert.Equal("Test list", wire.Status.ThreatData.Sources[0].Name);
    }
}
