using CrioIce.Core;

namespace CrioIce.Tests;

public sealed class TrustClassifierTests
{
    private readonly TrustClassifier _classifier = new(TrustedPublishers.Default);

    private static RawProcess Process(string path, int pid = 1000) =>
        new(pid, 4, path[(path.LastIndexOf('\\') + 1)..], path);

    private static FileReport Report(string path, SignatureInfo signature, ZoneInfo? zone = null, bool exists = true) =>
        new(new FileFacts(path, exists, Size: 10, Sha256: new string('A', 64)), signature, zone);

    private static SignatureInfo Signed(string signer, SignatureKind kind = SignatureKind.Embedded) =>
        new(SignatureState.Valid, kind, Signer: signer);

    [Fact]
    public void WindowsSignedInTheWindowsFolderIsSystem()
    {
        const string path = @"C:\Windows\System32\svchost.exe";

        var result = _classifier.Classify(Process(path), Report(path, Signed("Microsoft Windows Publisher", SignatureKind.Catalog)), LocationClass.Windows);

        Assert.Equal(Verdict.System, result.Verdict);
        Assert.Contains(result.Reasons, r => r.Code == ReasonCodes.WindowsSigned);
    }

    [Fact]
    public void WindowsSignedOutsideTheWindowsFolderIsOnlyTrusted()
    {
        const string path = @"C:\Tools\cmd.exe";

        var result = _classifier.Classify(Process(path), Report(path, Signed("Microsoft Windows")), LocationClass.Other);

        Assert.Equal(Verdict.Trusted, result.Verdict);
        Assert.Contains(result.Reasons, r => r.Code == ReasonCodes.WindowsSignedElsewhere);
    }

    [Fact]
    public void AKnownPublisherIsTrusted()
    {
        const string path = @"C:\Program Files\Google\Chrome\Application\chrome.exe";

        var result = _classifier.Classify(Process(path), Report(path, Signed("Google LLC")), LocationClass.ProgramFiles);

        Assert.Equal(Verdict.Trusted, result.Verdict);
        Assert.Single(result.Reasons);
    }

    [Fact]
    public void APublisherSigningUnderAProductNameIsKnownByItsOrganization()
    {
        const string path = @"C:\Program Files\dotnet\dotnet.exe";
        var signature = new SignatureInfo(SignatureState.Valid, SignatureKind.Embedded, Signer: ".NET", Organization: "Microsoft Corporation");

        var result = _classifier.Classify(Process(path), Report(path, signature), LocationClass.ProgramFiles);

        Assert.Equal(Verdict.Trusted, result.Verdict);
        Assert.Contains("Microsoft Corporation", result.Reasons[0].Text, StringComparison.Ordinal);
    }

    [Fact]
    public void AValidSignatureFromAnUnratedPublisherIsSignedUnknown()
    {
        const string path = @"C:\Program Files\Acme\acme.exe";

        var result = _classifier.Classify(Process(path), Report(path, Signed("Acme Widgets Ltd")), LocationClass.ProgramFiles);

        Assert.Equal(Verdict.SignedUnknownPublisher, result.Verdict);
    }

    [Fact]
    public void NoSignatureIsUnsigned()
    {
        const string path = @"C:\Users\ann\AppData\Local\Tool\tool.exe";

        var result = _classifier.Classify(Process(path), Report(path, SignatureInfo.NotSigned), LocationClass.UserProfile);

        Assert.Equal(Verdict.Unsigned, result.Verdict);
        Assert.Contains(result.Reasons, r => r.Code == ReasonCodes.NotSigned);
        Assert.Contains(result.Reasons, r => r.Code == ReasonCodes.UserWritableLocation);
    }

    [Theory]
    [InlineData(SignatureState.Tampered, ReasonCodes.SignatureTampered)]
    [InlineData(SignatureState.Revoked, ReasonCodes.SignatureRevoked)]
    [InlineData(SignatureState.Distrusted, ReasonCodes.SignatureDistrusted)]
    public void ABrokenSignatureIsSuspicious(SignatureState state, string code)
    {
        const string path = @"C:\Program Files\Acme\acme.exe";

        var result = _classifier.Classify(
            Process(path), Report(path, new SignatureInfo(state, SignatureKind.Embedded, Signer: "Google LLC")), LocationClass.ProgramFiles);

        Assert.Equal(Verdict.Suspicious, result.Verdict);
        Assert.Contains(result.Reasons, r => r.Code == code);
    }

    [Theory]
    [InlineData(SignatureState.Expired)]
    [InlineData(SignatureState.UntrustedRoot)]
    [InlineData(SignatureState.Invalid)]
    public void ASignatureWindowsCannotVouchForCountsAsUnsigned(SignatureState state)
    {
        const string path = @"C:\Program Files\Acme\acme.exe";

        var result = _classifier.Classify(
            Process(path), Report(path, new SignatureInfo(state, SignatureKind.Embedded, Signer: "Microsoft Corporation")), LocationClass.ProgramFiles);

        Assert.Equal(Verdict.Unsigned, result.Verdict);
    }

    [Fact]
    public void AWindowsNameOutsideTheWindowsFolderIsSuspiciousEvenWhenSigned()
    {
        const string path = @"C:\Users\ann\AppData\Roaming\svchost.exe";

        var result = _classifier.Classify(Process(path), Report(path, Signed("Acme Widgets Ltd")), LocationClass.UserProfile);

        Assert.Equal(Verdict.Suspicious, result.Verdict);
        Assert.Equal(ReasonCodes.Impersonation, result.Reasons[0].Code);
    }

    [Fact]
    public void AWindowsNameInTheWindowsFolderSignedBySomeoneElseIsSuspicious()
    {
        const string path = @"C:\Windows\System32\lsass.exe";

        var result = _classifier.Classify(Process(path), Report(path, Signed("Google LLC")), LocationClass.Windows);

        Assert.Equal(Verdict.Suspicious, result.Verdict);
    }

    [Fact]
    public void TheWindowsNameCheckIgnoresCase()
    {
        const string path = @"D:\stuff\SVCHOST.EXE";

        var result = _classifier.Classify(Process(path), Report(path, SignatureInfo.NotSigned), LocationClass.Other);

        Assert.Equal(Verdict.Suspicious, result.Verdict);
    }

    [Fact]
    public void AMissingProgramFileIsSuspicious()
    {
        const string path = @"C:\Users\ann\AppData\Local\Temp\gone.exe";

        var result = _classifier.Classify(Process(path), Report(path, SignatureInfo.NotSigned, exists: false), LocationClass.Temp);

        Assert.Equal(Verdict.Suspicious, result.Verdict);
        Assert.Equal(ReasonCodes.FileMissing, result.Reasons[0].Code);
    }

    [Fact]
    public void TheKernelsFilelessProcessesAreSystem()
    {
        Assert.Equal(Verdict.System, _classifier.Classify(new RawProcess(0, 0, "[System Process]"), null, LocationClass.Unknown).Verdict);
        Assert.Equal(Verdict.System, _classifier.Classify(new RawProcess(4, 0, "System"), null, LocationClass.Unknown).Verdict);
        Assert.Equal(Verdict.System, _classifier.Classify(new RawProcess(132, 4, "Registry"), null, LocationClass.Unknown).Verdict);
    }

    [Fact]
    public void AProcessWithoutAProgramFileIsSuspiciousForTheService()
    {
        var result = _classifier.Classify(new RawProcess(4242, 700, "ghost.exe"), null, LocationClass.Unknown);

        Assert.Equal(Verdict.Suspicious, result.Verdict);
        Assert.Equal(ReasonCodes.NoImage, result.Reasons[0].Code);
    }

    [Fact]
    public void WithoutFullRightsAnUnreadableProcessIsNotInspectedRatherThanSuspicious()
    {
        var limited = new TrustClassifier(TrustedPublishers.Default, fullRights: false);

        var result = limited.Classify(new RawProcess(4242, 700, "other-user.exe"), null, LocationClass.Unknown);

        Assert.Null(result.Verdict);
        Assert.Equal(ReasonCodes.NotInspected, result.Reasons[0].Code);
    }

    [Fact]
    public void AStoreAppWithoutItsOwnSignatureIsNotCalledUnsigned()
    {
        const string path = @"C:\Program Files\WindowsApps\Contoso.App_1.0.0.0_x64__abc\App.exe";

        var result = _classifier.Classify(Process(path), Report(path, SignatureInfo.NotSigned), LocationClass.StoreApp);

        Assert.Equal(Verdict.SignedUnknownPublisher, result.Verdict);
        Assert.Equal(ReasonCodes.StorePackage, result.Reasons[0].Code);
    }

    [Fact]
    public void ADownloadIsNotedWithoutChangingTheVerdict()
    {
        const string path = @"C:\Users\ann\Downloads\setup.exe";

        var result = _classifier.Classify(
            Process(path), Report(path, Signed("Google LLC"), new ZoneInfo(3, "https://example.com/setup.exe")), LocationClass.Downloads);

        Assert.Equal(Verdict.Trusted, result.Verdict);
        Assert.Contains(result.Reasons, r => r.Code == ReasonCodes.FromInternet);
        Assert.Contains(result.Reasons, r => r.Code == ReasonCodes.UserWritableLocation);
    }

    [Fact]
    public void OnlySystemAndTrustedCountAsASafeSource()
    {
        Assert.True(Classification.IsSafeSource(Verdict.System));
        Assert.True(Classification.IsSafeSource(Verdict.Trusted));
        Assert.False(Classification.IsSafeSource(Verdict.SignedUnknownPublisher));
        Assert.False(Classification.IsSafeSource(Verdict.Unsigned));
        Assert.False(Classification.IsSafeSource(Verdict.Suspicious));
        Assert.False(Classification.IsSafeSource(Verdict.Malicious));
        Assert.False(Classification.IsSafeSource(null));
    }
}
