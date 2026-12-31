using CrioIce.Core;

namespace CrioIce.Tests;

public sealed class ProcessViewTests
{
    private static readonly DateTime T0 = new(2026, 12, 31, 8, 0, 0, DateTimeKind.Utc);

    private static ProcessRecord P(int pid, int parent, string name, int startMinute = 0, Verdict? verdict = Verdict.Trusted, string? signer = null, string? user = null) =>
        new(
            ProcessRecord.KeyOf(pid, T0.AddMinutes(startMinute)), pid, parent, name, @"C:\Apps\" + name, null, null, user, 1,
            IntegrityLevel.Medium, false, T0.AddMinutes(startMinute),
            new FileFacts(@"C:\Apps\" + name, true, 10, Sha256: "ABCDEF0123", Company: "Contoso Ltd"),
            signer is null ? SignatureInfo.NotSigned : new SignatureInfo(SignatureState.Valid, SignatureKind.Embedded, Signer: signer),
            LocationClass.Other, null, verdict, []);

    [Fact]
    public void ChildrenFollowTheirParent()
    {
        var rows = ProcessTree.Order(
        [
            P(30, 10, "child-b.exe", 2),
            P(10, 1, "parent.exe", 1),
            P(40, 30, "grandchild.exe", 3),
            P(20, 10, "child-a.exe", 2),
            P(50, 999, "orphan.exe", 1),
        ]);

        string[] expected = ["orphan.exe:0", "parent.exe:0", "child-a.exe:1", "child-b.exe:1", "grandchild.exe:2"];
        Assert.Equal(expected, rows.Select(r => $"{r.Process.Name}:{r.Depth}"));
    }

    [Fact]
    public void AReusedPidIsNotAParent()
    {
        // PID 10 was reused by a process that started after its supposed child.
        var rows = ProcessTree.Order([P(10, 1, "newcomer.exe", 30), P(20, 10, "older.exe", 5)]);

        Assert.All(rows, r => Assert.Equal(0, r.Depth));
    }

    [Fact]
    public void LoopsAndSelfParentsDoNotHang()
    {
        var rows = ProcessTree.Order([P(1, 2, "a.exe"), P(2, 1, "b.exe"), P(3, 3, "self.exe")]);

        Assert.Equal(3, rows.Count);
        Assert.Equal(3, rows.Select(r => r.Process.Pid).Distinct().Count());
    }

    [Fact]
    public void AnEmptyListGivesAnEmptyTree()
    {
        Assert.Empty(ProcessTree.Order([]));
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData("  ", true)]
    [InlineData("chrome", true)]
    [InlineData("CHROME google", true)]
    [InlineData("4242", true)]
    [InlineData("contoso", true)]
    [InlineData("abcdef", true)]
    [InlineData("ann", true)]
    [InlineData("chrome firefox", false)]
    [InlineData("zzz", false)]
    public void SearchNeedsEveryWord(string? search, bool expected)
    {
        var process = P(4242, 1, "chrome.exe", signer: "Google LLC", user: @"PC\ann");

        Assert.Equal(expected, ProcessFilter.Matches(process, search));
    }

    [Fact]
    public void FiltersCombine()
    {
        ProcessRecord[] all =
        [
            P(1, 0, "system.exe", verdict: Verdict.System),
            P(2, 0, "trusted.exe", verdict: Verdict.Trusted),
            P(3, 0, "unsigned.exe", verdict: Verdict.Unsigned),
            P(4, 0, "odd.exe", verdict: Verdict.Suspicious),
            P(5, 0, "hidden.exe", verdict: null),
        ];

        int[] notSafe = [3, 4, 5];
        int[] three = [3];
        int[] four = [4];
        Assert.Equal(5, ProcessFilter.Apply(all, null, false, null).Count());
        Assert.Equal(notSafe, ProcessFilter.Apply(all, null, true, null).Select(p => p.Pid));
        Assert.Equal(three, ProcessFilter.Apply(all, Verdict.Unsigned, false, null).Select(p => p.Pid));
        Assert.Equal(four, ProcessFilter.Apply(all, null, true, "odd").Select(p => p.Pid));
        Assert.Empty(ProcessFilter.Apply(all, Verdict.System, true, null));
    }

    [Fact]
    public void WorseVerdictsAreMoreSevere()
    {
        Assert.True(ProcessFilter.Severity(Verdict.Malicious) > ProcessFilter.Severity(Verdict.Suspicious));
        Assert.True(ProcessFilter.Severity(Verdict.Suspicious) > ProcessFilter.Severity(Verdict.Unsigned));
        Assert.True(ProcessFilter.Severity(Verdict.Unsigned) > ProcessFilter.Severity(null));
        Assert.True(ProcessFilter.Severity(null) > ProcessFilter.Severity(Verdict.Trusted));
        Assert.True(ProcessFilter.Severity(Verdict.Trusted) > ProcessFilter.Severity(Verdict.System));
    }
}
