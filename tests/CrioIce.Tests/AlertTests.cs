using System.Diagnostics;
using System.Security.Principal;
using CrioIce.Core;
using CrioIce.Core.Api;

namespace CrioIce.Tests;

public sealed class AlertTests
{
    private static readonly DateTime Now = new(2026, 12, 31, 12, 0, 0, DateTimeKind.Utc);

    private static ProcessRecord P(int pid, string name, Verdict? verdict, int risk = 0, string? command = null) =>
        new(
            ProcessRecord.KeyOf(pid, Now), pid, 4, name, @"C:\Somewhere\" + name, command, null, null, 1,
            IntegrityLevel.Medium, false, Now,
            new FileFacts(@"C:\Somewhere\" + name, true, 10, Sha256: new string('A', 64)),
            SignatureInfo.NotSigned, LocationClass.Other, null, verdict, [new Reason("test", "Why it was flagged.")])
        { Risk = risk };

    private static DriverRecord D(string name, DriverFlag flag, char hash = 'C') =>
        new(name, null, @"C:\Windows\System32\drivers\" + name + ".sys",
            new FileFacts(@"C:\Windows\System32\drivers\" + name + ".sys", true, 10, Sha256: new string(hash, 64)),
            null, flag, flag == DriverFlag.None ? null : "Listed as a vulnerable driver.");

    [Fact]
    public void OnlySuspiciousAndMaliciousProcessesAlert()
    {
        var store = new AlertStore();
        var raised = store.Consider(
        [
            P(1, "system.exe", Verdict.System),
            P(2, "plain.exe", Verdict.Unsigned),
            P(3, "hidden.exe", null),
            P(4, "odd.exe", Verdict.Suspicious, 35),
            P(5, "worse.exe", Verdict.Suspicious, 60),
            P(6, "bad.exe", Verdict.Malicious),
        ], Now);

        Assert.Equal(3, raised.Count);
        Assert.Equal(AlertSeverity.Medium, raised.Single(a => a.Name == "odd.exe").Severity);
        Assert.Equal(AlertSeverity.High, raised.Single(a => a.Name == "worse.exe").Severity);
        Assert.Equal(AlertSeverity.Critical, raised.Single(a => a.Name == "bad.exe").Severity);
        Assert.Equal("Why it was flagged.", Assert.Single(raised[0].Details));
        Assert.Equal(3, store.Count);
    }

    [Fact]
    public void AProcessAlertsOnceAndNewestComesFirst()
    {
        var store = new AlertStore();
        var seen = new List<Alert>();
        store.Raised += seen.Add;

        Assert.Single(store.Consider([P(4, "odd.exe", Verdict.Suspicious, 35)], Now));
        Assert.Empty(store.Consider([P(4, "odd.exe", Verdict.Suspicious, 35)], Now.AddSeconds(15)));
        Assert.Single(store.Consider([P(4, "odd.exe", Verdict.Suspicious, 35), P(7, "new.exe", Verdict.Malicious)], Now.AddSeconds(30)));

        string[] newestFirst = ["new.exe", "odd.exe"];
        Assert.Equal(newestFirst, store.All().Select(a => a.Name));
        Assert.Equal(2, seen.Count);
        Assert.True(store.All()[0].Id > store.All()[1].Id);
    }

    [Fact]
    public void FlaggedDriversAlertOncePerFile()
    {
        var store = new AlertStore();
        var raised = store.Consider(
            [D("fine", DriverFlag.None), D("nosig", DriverFlag.NotSigned), D("weak", DriverFlag.Vulnerable), D("evil", DriverFlag.Malicious, 'D')], Now);

        Assert.Equal(2, raised.Count);
        Assert.Equal(AlertSeverity.Medium, raised.Single(a => a.Name == "weak").Severity);
        Assert.Equal(AlertSeverity.Critical, raised.Single(a => a.Name == "evil").Severity);
        Assert.All(raised, a => Assert.Equal(AlertKind.Driver, a.Kind));
        Assert.Empty(store.Consider([D("weak", DriverFlag.Vulnerable)], Now.AddMinutes(10)));
    }

    [Fact]
    public void OnlyTheNewestAlertsAreKept()
    {
        var store = new AlertStore();
        store.Consider(Enumerable.Range(1, AlertStore.MaxAlerts + 20).Select(i => P(i + 10, $"p{i}.exe", Verdict.Suspicious, 30)), Now);

        Assert.Equal(AlertStore.MaxAlerts, store.Count);
        Assert.Equal($"p{AlertStore.MaxAlerts + 20}.exe", store.All()[0].Name);
    }

    [Fact]
    public void AlertsSurviveARestartAndDoNotRepeat()
    {
        var file = Path.Combine(Path.GetTempPath(), $"crioice-alerts-{Guid.NewGuid():N}.json");
        try
        {
            new AlertStore(file).Consider([P(4, "odd.exe", Verdict.Suspicious, 35, command: "odd.exe --password hunter2")], Now);

            Assert.DoesNotContain("hunter2", File.ReadAllText(file), StringComparison.Ordinal);   // command lines are never stored

            var again = new AlertStore(file);
            var kept = Assert.Single(again.All());
            Assert.Equal("odd.exe", kept.Name);
            Assert.Equal(AlertSeverity.Medium, kept.Severity);
            Assert.Empty(again.Consider([P(4, "odd.exe", Verdict.Suspicious, 35)], Now.AddMinutes(1)));
            Assert.True(Assert.Single(again.Consider([P(9, "next.exe", Verdict.Malicious)], Now.AddMinutes(1))).Id > kept.Id);
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Fact]
    public void ADamagedAlertFileMeansStartingEmpty()
    {
        var file = Path.Combine(Path.GetTempPath(), $"crioice-alerts-{Guid.NewGuid():N}.json");
        try
        {
            File.WriteAllText(file, "{ not json");
            var store = new AlertStore(file);

            Assert.Empty(store.All());
            Assert.Single(store.Consider([P(4, "odd.exe", Verdict.Suspicious, 35)], Now));
            Assert.Single(new AlertStore(file).All());
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Fact]
    public void TheApiGivesAlertsAndCountsThem()
    {
        var inventory = new InventoryStore { LiveEvents = "on" };
        var alerts = new AlertStore();
        alerts.Consider([P(4, "odd.exe", Verdict.Suspicious, 35)], Now);
        var handler = new ApiHandler(inventory, null, alerts);
        var anyone = new ApiClient(false, "S-1-5-21-1-2-3-1001");

        var list = handler.Handle(new ApiRequest(ApiCommands.Alerts), anyone);
        var status = handler.Handle(new ApiRequest(ApiCommands.Status), anyone);

        Assert.True(list.Ok);
        Assert.Equal("odd.exe", Assert.Single(list.Alerts!).Name);
        Assert.Equal(1, status.Status!.Alerts);
        Assert.Equal("on", status.Status.LiveEvents);
        Assert.Empty(new ApiHandler(inventory).Handle(new ApiRequest(ApiCommands.Alerts), anyone).Alerts!);

        var wire = ApiJson.DeserializeResponse(ApiJson.Serialize(list));
        Assert.Equal(AlertSeverity.Medium, Assert.Single(wire!.Alerts!).Severity);
    }

    [Theory]
    [InlineData(new byte[] { 0x39, 0x30, 0, 0, 1, 2, 3, 4 }, 12345)]
    [InlineData(new byte[] { 4, 0, 0, 0 }, null)]
    [InlineData(new byte[] { 0, 0, 0, 0 }, null)]
    [InlineData(new byte[] { 1, 2 }, null)]
    [InlineData(new byte[] { 0xFF, 0xFF, 0xFF, 0xFF }, null)]
    public void TheNewProcessIdIsReadFromAStartEvent(byte[] data, int? expected)
    {
        Assert.Equal(expected, ProcessStartEvents.ParseProcessStart(data));
    }

    [Fact]
    public void AProcessIsDescribedByItsId()
    {
        var source = new WindowsProcessSource();
        using var me = Process.GetCurrentProcess();

        var raw = source.Describe(me.Id);

        Assert.NotNull(raw);
        Assert.Equal(me.Id, raw.Pid);
        Assert.Equal(Path.GetFileName(Environment.ProcessPath), raw.Name, ignoreCase: true);
        Assert.Equal(source.Snapshot().Single(p => p.Pid == me.Id).ParentPid, raw.ParentPid);
        Assert.Null(source.Describe(4));
        Assert.Null(source.Describe(0x7FFFFFF0));
    }

    [Fact]
    public async Task AStartingProcessIsSeenAsItHappens()
    {
        using (var identity = WindowsIdentity.GetCurrent())
        {
            Assert.SkipUnless(new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator), "Event tracing needs administrator rights.");
        }

        var seen = new System.Collections.Concurrent.ConcurrentDictionary<int, bool>();
        using var events = new ProcessStartEvents();
        events.Started += pid => seen[pid] = true;
        events.Start();
        await Task.Delay(500, TestContext.Current.CancellationToken);

        using var child = Process.Start(new ProcessStartInfo("cmd.exe", "/c exit 0") { CreateNoWindow = true, UseShellExecute = false })!;
        var pid = child.Id;
        await child.WaitForExitAsync(TestContext.Current.CancellationToken);

        for (var i = 0; i < 100 && !seen.ContainsKey(pid); i++)
        {
            await Task.Delay(100, TestContext.Current.CancellationToken);
        }

        Assert.True(seen.ContainsKey(pid), $"No start event for PID {pid}; {seen.Count} other starts were seen.");
    }
}
