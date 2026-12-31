using System.Security.Principal;
using CrioIce.Core;

namespace CrioIce.Tests;

/// <summary>
/// Tests against the real Windows this runs on: the process list, real signatures and a real
/// inventory. They only read, need no administrator rights, and change nothing.
/// </summary>
public sealed class WindowsTests
{
    private static string System32(string file) =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), file);

    [Fact]
    public void TheSnapshotContainsThisProcessInFull()
    {
        var me = new WindowsProcessSource().Snapshot().Single(p => p.Pid == Environment.ProcessId);
        using var identity = WindowsIdentity.GetCurrent();

        Assert.Equal(Environment.ProcessPath, me.Path, ignoreCase: true);
        Assert.False(string.IsNullOrEmpty(me.CommandLine));
        Assert.Equal(identity.User!.Value, me.UserSid);
        Assert.NotNull(me.StartUtc);
        Assert.InRange(me.StartUtc.Value, DateTime.UtcNow.AddHours(-12), DateTime.UtcNow.AddMinutes(1));
        Assert.NotEqual(IntegrityLevel.Unknown, me.Integrity);
        Assert.NotNull(me.Elevated);
        Assert.NotNull(me.SessionId);
        Assert.True(me.ParentPid > 0);
    }

    [Fact]
    public void TheSnapshotListsTheKernel()
    {
        var processes = new WindowsProcessSource().Snapshot();

        Assert.Contains(processes, p => p.Pid == 4 && p.Name == "System");
        Assert.True(processes.Count > 10);
    }

    [Fact]
    public void AWindowsLibraryWithAnEmbeddedSignatureIsValid()
    {
        var signature = new AuthenticodeSignatures().Describe(System32("ntdll.dll"));

        Assert.Equal(SignatureState.Valid, signature.State);
        Assert.StartsWith("Microsoft", signature.Signer, StringComparison.Ordinal);
        Assert.NotNull(signature.Thumbprint);
    }

    [Fact]
    public void AWindowsProgramSignedThroughACatalogIsValid()
    {
        // cmd.exe carries no signature of its own; Windows vouches for it in a security catalog.
        var signature = new AuthenticodeSignatures().Describe(System32("cmd.exe"));

        Assert.Equal(SignatureState.Valid, signature.State);
        Assert.StartsWith("Microsoft", signature.Signer, StringComparison.Ordinal);
        if (signature.Kind == SignatureKind.Catalog)
        {
            Assert.EndsWith(".cat", signature.CatalogFile, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void AFileNobodySignedIsNotSigned()
    {
        var path = Path.Combine(Path.GetTempPath(), "crioice-unsigned-" + Guid.NewGuid().ToString("N") + ".exe");
        File.WriteAllBytes(path, [0x4D, 0x5A, 0, 0, 1, 2, 3, 4]);
        try
        {
            var signature = new AuthenticodeSignatures().Describe(path);

            Assert.NotEqual(SignatureState.Valid, signature.State);
            Assert.Null(signature.Signer);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void TheInspectorFingerprintsAFileAndRemembersIt()
    {
        var inspector = new FileInspector(new AuthenticodeSignatures());
        var path = System32("cmd.exe");

        var first = inspector.Inspect(path);
        var second = inspector.Inspect(path);

        Assert.True(first.File.Exists);
        Assert.Equal(64, first.File.Sha256!.Length);
        Assert.Equal("Microsoft Corporation", first.File.Company);
        Assert.Same(first, second);
    }

    [Fact]
    public void AMissingFileIsReportedAsMissing()
    {
        var report = new FileInspector(new AuthenticodeSignatures()).Inspect(@"C:\crioice-does-not-exist\nothing.exe");

        Assert.False(report.File.Exists);
        Assert.Equal(SignatureState.NotSigned, report.Signature.State);
    }

    [Fact]
    public void ARealInventoryJudgesWindowsItselfAsSystem()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var elevated = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        var inventory = new ProcessInventory(
            new WindowsProcessSource(),
            new FileInspector(new AuthenticodeSignatures()),
            new LocationClassifier(KnownFolders.Current()),
            new TrustClassifier(TrustedPublishers.Default, fullRights: elevated));

        var result = inventory.Build(DateTime.UtcNow);

        Assert.NotEmpty(result.Processes);
        Assert.Equal(Verdict.System, result.Processes.Single(p => p.Pid == 4).Verdict);
        Assert.All(result.Processes, p => Assert.NotEmpty(p.Reasons));

        // Every core Windows program that could be read must come out as System or Trusted:
        // anything else means the signature check (catalogs included) or the impersonation rule is wrong.
        var core = result.Processes.Where(p =>
            p.Location == LocationClass.Windows && p.Verdict is not null && WindowsNames.CoreBinaries.Contains(p.Name));
        Assert.All(core, p => Assert.True(
            Classification.IsSafeSource(p.Verdict),
            $"{p.Path}: {p.Verdict} ({string.Join("; ", p.Reasons.Select(r => r.Code))})"));
    }
}
