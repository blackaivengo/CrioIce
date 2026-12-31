using System.Diagnostics;
using CrioIce.Core;

namespace CrioIce.Tests;

public sealed class TerminationTests
{
    private static readonly DateTime Now = new(2026, 12, 31, 12, 0, 0, DateTimeKind.Utc);

    private static ProcessRecord P(
        int pid, string name, string? path, Verdict? verdict, LocationClass location, string? signer = null, DateTime? start = null) =>
        new(
            ProcessRecord.KeyOf(pid, start ?? Now), pid, 4, name, path, null, null, null, 1, IntegrityLevel.Medium, false, start ?? Now,
            path is null ? null : new FileFacts(path, true, 10),
            signer is null ? SignatureInfo.NotSigned : new SignatureInfo(SignatureState.Valid, SignatureKind.Embedded, Signer: signer),
            location, null, verdict, []);

    [Fact]
    public void AnOrdinaryProgramMayBeEnded()
    {
        Assert.Null(TerminationGuard.Refusal(P(500, "notepad.exe", @"C:\Windows\System32\notepad.exe", Verdict.System, LocationClass.Windows, "Microsoft Windows"), 1));
        Assert.Null(TerminationGuard.Refusal(P(501, "tool.exe", @"C:\Users\ann\tool.exe", Verdict.Unsigned, LocationClass.UserProfile), 1));
        Assert.Null(TerminationGuard.Refusal(P(502, "explorer.exe", @"C:\Windows\explorer.exe", Verdict.System, LocationClass.Windows, "Microsoft Windows"), 1));
    }

    [Theory]
    [InlineData("csrss.exe")]
    [InlineData("lsass.exe")]
    [InlineData("services.exe")]
    [InlineData("SVCHOST.EXE")]
    [InlineData("winlogon.exe")]
    public void WindowsCriticalProgramsAreNeverEnded(string name)
    {
        var refusal = TerminationGuard.Refusal(P(600, name, @"C:\Windows\System32\" + name, Verdict.System, LocationClass.Windows, "Microsoft Windows Publisher"), 1);

        Assert.NotNull(refusal);
    }

    [Fact]
    public void AFakeWithACriticalNameMayBeEnded()
    {
        // Named svchost.exe but in a user's folder and judged suspicious: exactly what should be endable.
        var fake = P(700, "svchost.exe", @"C:\Users\ann\AppData\Roaming\svchost.exe", Verdict.Suspicious, LocationClass.UserProfile);

        Assert.Null(TerminationGuard.Refusal(fake, 1));
    }

    [Fact]
    public void TheKernelIsNeverEnded()
    {
        Assert.NotNull(TerminationGuard.Refusal(P(4, "System", null, Verdict.System, LocationClass.Unknown), 1));
        Assert.NotNull(TerminationGuard.Refusal(P(0, "[System Process]", null, Verdict.System, LocationClass.Unknown), 1));
        Assert.NotNull(TerminationGuard.Refusal(P(140, "Registry", null, Verdict.System, LocationClass.Unknown), 1));
    }

    [Fact]
    public void CrioIceDoesNotEndItself()
    {
        Assert.NotNull(TerminationGuard.Refusal(P(4242, "crioice-ui.exe", @"C:\Program Files\CrioIce\crioice-ui.exe", Verdict.Trusted, LocationClass.ProgramFiles, "CrioSoft LLC"), 4242));
    }

    [Fact]
    public void DefenderAndCrioSoftServicesAreNotEnded()
    {
        Assert.NotNull(TerminationGuard.Refusal(P(800, "MsMpEng.exe", @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe", Verdict.Trusted, LocationClass.ProgramData, "Microsoft Windows Publisher"), 1));
        Assert.NotNull(TerminationGuard.Refusal(P(801, "crioice-svc.exe", @"C:\Program Files\CrioIce\crioice-svc.exe", Verdict.Trusted, LocationClass.ProgramFiles, "CrioSoft LLC"), 1));
        Assert.NotNull(TerminationGuard.Refusal(P(802, "criofire-svc.exe", @"C:\Program Files\CrioFire\criofire-svc.exe", Verdict.Trusted, LocationClass.ProgramFiles, "CrioSoft LLC"), 1));
    }

    [Fact]
    public void ImpostorsOfProtectionSoftwareMayBeEnded()
    {
        Assert.Null(TerminationGuard.Refusal(P(900, "MsMpEng.exe", @"C:\Users\ann\MsMpEng.exe", Verdict.Unsigned, LocationClass.UserProfile), 1));
        Assert.Null(TerminationGuard.Refusal(P(901, "crioice-svc.exe", @"C:\Users\ann\crioice-svc.exe", Verdict.Suspicious, LocationClass.UserProfile), 1));
    }

    [Fact]
    public void ARealProcessIsEndedAndAReusedIdIsNot()
    {
        using var child = Process.Start(new ProcessStartInfo("cmd.exe", "/k")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,   // keeps cmd waiting instead of exiting
        })!;
        try
        {
            var inventory = LocalInspection.Create().Inventory;
            var raw = new WindowsProcessSource().Snapshot().Single(p => p.Pid == child.Id);
            var record = inventory.Describe(raw);
            var terminator = new ProcessTerminator();

            // The same ID with another start time stands for "that process ended and its ID was reused".
            var stale = record with { StartUtc = record.StartUtc!.Value.AddSeconds(-30) };
            Assert.Equal(TerminationOutcome.Replaced, terminator.Terminate(stale).Outcome);
            Assert.False(child.HasExited);

            // A process CrioIce could not read is not ended blind.
            Assert.Equal(TerminationOutcome.Refused, terminator.Terminate(record with { StartUtc = null }).Outcome);
            Assert.False(child.HasExited);

            var result = terminator.Terminate(record);
            Assert.True(result.Ended, result.Message);
            Assert.True(child.WaitForExit(5000));

            Assert.Equal(TerminationOutcome.Gone, terminator.Terminate(record).Outcome);
        }
        finally
        {
            if (!child.HasExited)
            {
                child.Kill();
            }
        }
    }
}
