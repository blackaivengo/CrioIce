using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using CrioIce.Cli;
using CrioIce.Core;
using CrioIce.Core.Api;

namespace CrioIce.Tests;

public sealed class ResponseTests
{
    private static readonly DateTime Now = new(2027, 1, 1, 12, 0, 0, DateTimeKind.Utc);
    private static readonly string HashA = new('A', 64);
    private static readonly string HashB = new('B', 64);

    private static ProcessRecord P(
        int pid, string name, Verdict? verdict, int risk = 0, string? reason = null, Verdict? fileVerdict = null, string? sha256 = null,
        string folder = @"C:\Users\ann\", LocationClass location = LocationClass.UserProfile) =>
        new(
            ProcessRecord.KeyOf(pid, Now), pid, 4, name, folder + name, null, null, null, 1, IntegrityLevel.Medium, false, Now,
            new FileFacts(folder + name, true, 10, Sha256: sha256 ?? HashA),
            SignatureInfo.NotSigned, location, null, verdict, [new Reason(reason ?? "test", "Why.")])
        { Risk = risk, FileVerdict = fileVerdict };

    private sealed class FakeControl : IProcessControl
    {
        public List<string> Calls { get; } = [];

        public bool Fail { get; set; }

        public ActionResult Suspend(ProcessRecord process) => Did("suspend", process);

        public ActionResult Resume(ProcessRecord process) => Did("resume", process);

        public ActionResult End(ProcessRecord process) => Did("end", process);

        private ActionResult Did(string what, ProcessRecord process)
        {
            Calls.Add($"{what} {process.Pid}");
            return new ActionResult(!Fail, Fail ? "It did not work." : $"Did {what}.");
        }
    }

    private static (Responder Responder, FakeControl Control, InventoryStore Store, AlertStore Alerts) Setup(ResponseMode mode, params ProcessRecord[] running)
    {
        var store = new InventoryStore();
        store.Set(new Inventory(running, Now, 1));
        var control = new FakeControl();
        var alerts = new AlertStore();
        return (new Responder(store, control, null, new DecisionStore(), alerts) { Mode = mode }, control, store, alerts);
    }

    [Theory]
    // Verdict, risk, reason code, file vouched for, mode => action
    [InlineData(Verdict.Unsigned, 0, "x", false, ResponseMode.Strict, ResponseAction.None)]
    [InlineData(Verdict.Malicious, 0, ReasonCodes.KnownMalware, false, ResponseMode.Monitor, ResponseAction.None)]
    [InlineData(Verdict.Suspicious, 90, "x", false, ResponseMode.Monitor, ResponseAction.None)]
    [InlineData(Verdict.Malicious, 0, ReasonCodes.BlockedHere, false, ResponseMode.Monitor, ResponseAction.End)]
    [InlineData(Verdict.Malicious, 0, ReasonCodes.KnownMalware, false, ResponseMode.Balanced, ResponseAction.Quarantine)]
    [InlineData(Verdict.Malicious, 0, ReasonCodes.MalwareSigner, false, ResponseMode.Balanced, ResponseAction.Suspend)]
    [InlineData(Verdict.Suspicious, 60, "x", false, ResponseMode.Balanced, ResponseAction.Suspend)]
    [InlineData(Verdict.Suspicious, 59, "x", false, ResponseMode.Balanced, ResponseAction.None)]
    [InlineData(Verdict.Suspicious, 60, "x", true, ResponseMode.Balanced, ResponseAction.Suspend)]
    [InlineData(Verdict.Malicious, 0, ReasonCodes.KnownMalware, false, ResponseMode.Strict, ResponseAction.Quarantine)]
    [InlineData(Verdict.Suspicious, 60, "x", false, ResponseMode.Strict, ResponseAction.Quarantine)]
    [InlineData(Verdict.Suspicious, 60, "x", true, ResponseMode.Strict, ResponseAction.End)]
    [InlineData(Verdict.Suspicious, 30, "x", false, ResponseMode.Strict, ResponseAction.Suspend)]
    public void ThePolicyDecidesByModeAndEvidence(Verdict verdict, int risk, string reason, bool vouched, ResponseMode mode, ResponseAction expected)
    {
        var process = P(1000, "tool.exe", verdict, risk, reason, vouched ? Verdict.System : null);

        Assert.Equal(expected, ResponsePolicy.Decide(process, mode));
    }

    [Theory]
    [InlineData("Balanced", ResponseMode.Balanced)]
    [InlineData(" strict ", ResponseMode.Strict)]
    [InlineData("MONITOR", ResponseMode.Monitor)]
    [InlineData("aggressive", null)]
    [InlineData(null, null)]
    public void ModesAreReadFromSettings(string? text, ResponseMode? expected)
    {
        Assert.Equal(expected, ResponsePolicy.ParseMode(text));
    }

    [Fact]
    public void DecisionsAreKeptAndAppliedByExactFile()
    {
        var file = Path.Combine(Path.GetTempPath(), $"crioice-decisions-{Guid.NewGuid():N}.json");
        try
        {
            var store = new DecisionStore(file);
            Assert.True(store.Set(new Decision(HashA, DecisionKind.Allow, "tool.exe", @"C:\tool.exe", Now, "S-1-5-21-1")));
            Assert.True(store.Set(new Decision(HashB, DecisionKind.Block, "bad.exe", null, Now.AddMinutes(1))));
            Assert.Throws<ArgumentException>(() => store.Set(new Decision("abc", DecisionKind.Allow, "x", null, Now)));

            var again = new DecisionStore(file);
            Assert.Equal(DecisionKind.Allow, again.Find(HashA.ToLowerInvariant())!.Kind);
            Assert.Equal("bad.exe", again.All()[0].Name);   // newest first
            Assert.Null(again.Find(new string('C', 64)));
            Assert.Null(again.Find(null));

            Assert.True(again.Remove(HashA));
            Assert.False(again.Remove(HashA));
            Assert.Single(new DecisionStore(file).All());
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Fact]
    public void AnAllowedFileIsCalmAndABlockedOneIsMalicious()
    {
        var allowed = DecisionStore.Apply(P(1, "tool.exe", Verdict.Malicious, reason: ReasonCodes.KnownMalware), new Decision(HashA, DecisionKind.Allow, "tool.exe", null, Now));
        Assert.Equal(Verdict.Unsigned, allowed.Verdict);
        Assert.Equal(Verdict.Malicious, allowed.FileVerdict);
        Assert.Equal(ReasonCodes.AllowedHere, allowed.Reasons[0].Code);
        Assert.Equal(2, allowed.Reasons.Count);

        var blocked = DecisionStore.Apply(P(2, "tool.exe", Verdict.Unsigned), new Decision(HashA, DecisionKind.Block, "tool.exe", null, Now));
        Assert.Equal(Verdict.Malicious, blocked.Verdict);
        Assert.Equal(ReasonCodes.BlockedHere, blocked.Reasons[0].Code);
        Assert.Equal(ResponseAction.End, ResponsePolicy.Decide(blocked, ResponseMode.Monitor));
    }

    [Fact]
    public void TheInventoryJudgesByDecisionBeforeTheRules()
    {
        var decisions = new DecisionStore();
        var inventory = new ProcessInventory(null!, null!, null!, null!, decisions);
        var risky = P(1, "invoice.pdf.exe", Verdict.Unsigned, location: LocationClass.Temp);   // double extension + temp = 35 points

        Assert.Equal(Verdict.Suspicious, inventory.Judge(risky, null, Now).Verdict);

        decisions.Set(new Decision(HashA, DecisionKind.Allow, "invoice.pdf.exe", null, Now));
        var judged = inventory.Judge(risky, null, Now);
        Assert.Equal(Verdict.Unsigned, judged.Verdict);
        Assert.Equal(0, judged.Risk);

        Assert.Empty(new AlertStore().Consider([judged], Now));
    }

    [Fact]
    public void AlertsAreAnsweredAndTheAnswerIsNotedOnTheAlert()
    {
        var high = P(10, "odd.exe", Verdict.Suspicious, 70);
        var low = P(11, "meh.exe", Verdict.Suspicious, 30, sha256: HashB);
        var (responder, control, _, alerts) = Setup(ResponseMode.Balanced, high, low);

        responder.Handle(alerts.Consider([high, low], Now), [high, low]);

        string[] onlyTheHighOne = ["suspend 10"];
        Assert.Equal(onlyTheHighOne, control.Calls);
        Assert.Equal("Did suspend.", alerts.All().Single(a => a.Name == "odd.exe").Action);
        Assert.Null(alerts.All().Single(a => a.Name == "meh.exe").Action);
        Assert.Equal(10, Assert.Single(responder.Held()).Pid);

        Assert.True(responder.Resume(high).Ok);
        Assert.Empty(responder.Held());
    }

    [Fact]
    public void AFailedActionIsSaidSoAndKnownMalwareIsEndedWithoutAQuarantine()
    {
        var bad = P(10, "bad.exe", Verdict.Malicious, reason: ReasonCodes.KnownMalware);
        var (responder, control, _, _) = Setup(ResponseMode.Balanced, bad);

        Assert.Equal("Did end.", responder.Respond(bad));   // no quarantine folder: at least it is ended
        string[] ended = ["end 10"];
        Assert.Equal(ended, control.Calls);

        control.Fail = true;
        Assert.StartsWith("CrioIce did not act:", responder.Respond(bad), StringComparison.Ordinal);
        Assert.Null(responder.Respond(P(12, "fine.exe", Verdict.Trusted)));
    }

    [Fact]
    public void SuspendedProcessesThatEndAreForgotten()
    {
        var odd = P(10, "odd.exe", Verdict.Suspicious, 70);
        var (responder, _, store, _) = Setup(ResponseMode.Balanced, odd);
        responder.Suspend(odd);

        store.Set(new Inventory([], Now, 1));
        responder.Forget(store.Current);
        store.Set(new Inventory([odd], Now, 1));

        Assert.Empty(responder.Held());
    }

    [Fact]
    public void WindowsAndTrustedFilesAreNeverAllowedBlockedOrRemoved()
    {
        var shell = P(20, "powershell.exe", Verdict.Suspicious, 60, fileVerdict: Verdict.System, folder: @"C:\Windows\System32\", location: LocationClass.Windows) with
        {
            Hits = [new RuleHit(RuleCodes.EncodedPowerShell, 60, "Encoded.", "T1027")],
        };
        var trusted = P(21, "chrome.exe", Verdict.Trusted, sha256: HashB);
        var unknown = P(22, "tool.exe", Verdict.Suspicious, 40, sha256: new string('C', 64));
        var (responder, _, _, _) = Setup(ResponseMode.Monitor, shell, trusted, unknown);

        Assert.False(responder.Decide(shell, DecisionKind.Allow, null).Ok);
        Assert.False(responder.Decide(shell, DecisionKind.Block, null).Ok);
        Assert.False(responder.Decide(trusted, DecisionKind.Allow, null).Ok);
        Assert.False(responder.Decide(trusted, DecisionKind.Block, null).Ok);
        Assert.False(responder.DecideByHash(HashB, DecisionKind.Block, null, null, null).Ok);   // the hash of a running trusted program
        Assert.False(responder.DecideByHash("nonsense", DecisionKind.Block, null, null, null).Ok);
        Assert.False(responder.QuarantineFile(shell, "x").Ok);
        Assert.Empty(responder.Decisions.All());

        Assert.True(responder.Decide(unknown, DecisionKind.Allow, "S-1-5-21-1").Ok);
        Assert.True(responder.Decide(unknown, DecisionKind.Block, "S-1-5-21-1").Ok);   // replaces the allow
        Assert.Equal(DecisionKind.Block, Assert.Single(responder.Decisions.All()).Kind);
        Assert.True(responder.Unlist(new string('C', 64)).Ok);
        Assert.False(responder.Unlist(new string('C', 64)).Ok);
    }

    [Fact]
    public void OnlyElevatedAdministratorsMayChangeAnything()
    {
        var odd = P(10, "odd.exe", Verdict.Suspicious, 40);
        var (responder, control, store, alerts) = Setup(ResponseMode.Monitor, odd);
        var handler = new ApiHandler(store, null, alerts, responder);
        var user = new ApiClient(false, "S-1-5-21-1-2-3-1001");
        var admin = new ApiClient(true, "S-1-5-21-1-2-3-500");

        foreach (var command in new[]
                 {
                     ApiCommands.Suspend, ApiCommands.Resume, ApiCommands.End, ApiCommands.Quarantine, ApiCommands.Allow, ApiCommands.Block,
                     ApiCommands.Unlist, ApiCommands.Restore, ApiCommands.DeleteQuarantined,
                 })
        {
            var refused = handler.Handle(new ApiRequest(command, 10, "0123456789ab", HashA), user);
            Assert.False(refused.Ok);
            Assert.Contains("administrator", refused.Error, StringComparison.Ordinal);
        }

        Assert.Empty(control.Calls);
        Assert.Empty(responder.Decisions.All());
        Assert.False(new ApiHandler(store).Handle(new ApiRequest(ApiCommands.End, 10), admin).Ok);   // direct inspection changes nothing

        var suspended = handler.Handle(new ApiRequest(ApiCommands.Suspend, 10), admin);
        Assert.True(suspended.Ok);
        Assert.Equal("Did suspend.", suspended.Message);
        Assert.Equal(10, Assert.Single(handler.Handle(new ApiRequest(ApiCommands.Held), user).Processes!).Pid);
        Assert.Equal(1, handler.Handle(new ApiRequest(ApiCommands.Status), user).Status!.Held);
        Assert.Equal("Monitor", handler.Handle(new ApiRequest(ApiCommands.Status), user).Status!.Mode);

        Assert.False(handler.Handle(new ApiRequest(ApiCommands.End, 999), admin).Ok);
        Assert.False(handler.Handle(new ApiRequest(ApiCommands.End), admin).Ok);
        Assert.False(handler.Handle(new ApiRequest(ApiCommands.Restore, Id: "0123456789ab"), admin).Ok);   // no quarantine here

        Assert.True(handler.Handle(new ApiRequest(ApiCommands.Block, Sha256: HashB), admin).Ok);
        var listed = Assert.Single(handler.Handle(new ApiRequest(ApiCommands.Decisions), user).Decisions!);
        Assert.Equal("S-1-5-21-1-2-3-500", listed.By);
        var wire = ApiJson.DeserializeResponse(ApiJson.Serialize(handler.Handle(new ApiRequest(ApiCommands.Decisions), user)));
        Assert.Equal(DecisionKind.Block, Assert.Single(wire!.Decisions!).Kind);
    }

    [Fact]
    public void TheCommandLineTakesTheNewCommands()
    {
        Assert.Equal(1234, CommandLine.Parse(["suspend", "1234"]).Pid);
        Assert.Equal(CliCommand.Quarantine, CommandLine.Parse(["quarantine", "1234"]).Command);
        Assert.Equal(CliCommand.Quarantined, CommandLine.Parse(["quarantined", "--json"]).Command);
        Assert.Equal("0123456789ab", CommandLine.Parse(["restore", "0123456789ab"]).Id);
        Assert.Equal(HashA, CommandLine.Parse(["block", HashA]).Sha256);
        Assert.Equal(77, CommandLine.Parse(["allow", "77"]).Pid);
        Assert.Equal(HashA, CommandLine.Parse(["unlist", HashA]).Sha256);

        Assert.NotNull(CommandLine.Parse(["suspend"]).Error);
        Assert.NotNull(CommandLine.Parse(["suspend", "abc"]).Error);
        Assert.NotNull(CommandLine.Parse(["end", "1", "2"]).Error);
        Assert.NotNull(CommandLine.Parse(["restore", "../../x"]).Error);
        Assert.NotNull(CommandLine.Parse(["unlist", "77"]).Error);
        Assert.NotNull(CommandLine.Parse(["allow"]).Error);
        Assert.NotNull(CommandLine.Parse(["end", "1", "--local"]).Error);
        Assert.Null(CommandLine.Parse(["held", "--local"]).Error);
    }

    [Fact]
    public void ARealProcessIsSuspendedResumedAndEnded()
    {
        var marker = Path.Combine(Path.GetTempPath(), $"crioice-resumed-{Guid.NewGuid():N}.txt");
        using var child = Process.Start(new ProcessStartInfo("cmd.exe", "/k") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true })!;
        try
        {
            var record = LocalInspection.Create().Inventory.Describe(new WindowsProcessSource().Snapshot().Single(p => p.Pid == child.Id));
            var control = new WindowsProcessControl(new ProcessTerminator());

            Assert.False(control.Suspend(record with { StartUtc = record.StartUtc!.Value.AddSeconds(-30) }).Ok);   // a reused ID is not touched

            var suspended = control.Suspend(record);
            Assert.True(suspended.Ok, suspended.Message);

            // A suspended cmd does not carry out what it is told; it does the moment it is resumed.
            child.StandardInput.WriteLine($"echo done> \"{marker}\"");
            child.StandardInput.Flush();
            Thread.Sleep(1500);
            Assert.False(File.Exists(marker), "The process still ran while suspended.");

            Assert.True(control.Resume(record).Ok);
            for (var i = 0; i < 100 && !File.Exists(marker); i++)
            {
                Thread.Sleep(100);
            }

            Assert.True(File.Exists(marker), "The process did not run again after it was resumed.");

            Assert.True(control.End(record).Ok);
            Assert.True(child.WaitForExit(10_000));
            Assert.False(control.Suspend(record).Ok);
        }
        finally
        {
            if (!child.HasExited)
            {
                child.Kill();
            }

            File.Delete(marker);
        }
    }

    private static string TempFolder()
    {
        var folder = Path.Combine(Path.GetTempPath(), $"crioice-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(folder);
        return folder;
    }

    [Fact]
    public void AFileGoesIntoQuarantineAndComesBackUnchanged()
    {
        var folder = TempFolder();
        try
        {
            var content = RandomNumberGenerator.GetBytes(200_000);
            var sha256 = Convert.ToHexString(SHA256.HashData(content));
            var victim = Path.Combine(folder, "tool.exe");
            File.WriteAllBytes(victim, content);
            var store = new QuarantineStore(Path.Combine(folder, "q"));

            var wrong = store.Add(victim, HashA, "Test.", Now);
            Assert.False(wrong.Ok);   // not the content that was judged
            Assert.True(File.Exists(victim));
            Assert.Empty(store.All());

            var added = store.Add(victim, sha256.ToLowerInvariant(), "Test.", Now);
            Assert.True(added.Ok, added.Message);
            Assert.False(File.Exists(victim));
            var item = Assert.Single(new QuarantineStore(Path.Combine(folder, "q")).All());   // survives a restart
            Assert.Equal(victim, item.OriginalPath, ignoreCase: true);
            Assert.Equal(200_000, item.Size);
            var kept = File.ReadAllBytes(Path.Combine(folder, "q", item.Id + ".q"));
            Assert.False(kept.AsSpan().IndexOf(content.AsSpan(0, 64)) >= 0);   // scrambled: not runnable, not the same bytes

            File.WriteAllText(victim, "something else is here now");
            Assert.False(store.Restore(item.Id).Ok);   // nothing is overwritten
            File.Delete(victim);
            Assert.False(store.Restore("ffffffffffff").Ok);

            var restored = store.Restore(item.Id);
            Assert.True(restored.Ok, restored.Message);
            Assert.Equal(content, File.ReadAllBytes(victim));
            Assert.Empty(store.All());
            Assert.Empty(Directory.GetFiles(Path.Combine(folder, "q"), "*.q"));

            Assert.True(store.Add(victim, sha256, "Again.", Now).Ok);
            Assert.True(store.Delete(store.All()[0].Id).Ok);
            Assert.Empty(store.All());
            Assert.False(File.Exists(victim));
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void LinksAreNeverFollowedIntoQuarantine()
    {
        RequireAdministrator();
        var folder = TempFolder();
        try
        {
            var real = Path.Combine(folder, "real");
            Directory.CreateDirectory(real);
            var precious = Path.Combine(real, "precious.exe");
            File.WriteAllText(precious, "do not move me");
            var sha256 = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(precious)));
            var store = new QuarantineStore(Path.Combine(folder, "q"));

            var fileLink = Path.Combine(folder, "link.exe");
            File.CreateSymbolicLink(fileLink, precious);
            Assert.False(store.Add(fileLink, sha256, "Test.", Now).Ok);

            var folderLink = Path.Combine(folder, "elsewhere");
            Directory.CreateSymbolicLink(folderLink, real);
            Assert.False(store.Add(Path.Combine(folderLink, "precious.exe"), sha256, "Test.", Now).Ok);

            Assert.False(store.Add(real, sha256, "Test.", Now).Ok);   // a folder
            Assert.Equal("do not move me", File.ReadAllText(precious));
            Assert.Empty(store.All());
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void ARunningProgramIsEndedAndItsFileQuarantined()
    {
        var folder = TempFolder();
        try
        {
            var tool = Path.Combine(folder, "crioice-test-tool.exe");
            File.Copy(Path.Combine(Environment.SystemDirectory, "cmd.exe"), tool);
            using var child = Process.Start(new ProcessStartInfo(tool, "/k") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true })!;
            try
            {
                // Judged malicious for the test: what matters here is ending it and moving the file.
                var record = LocalInspection.Create().Inventory.Describe(new WindowsProcessSource().Snapshot().Single(p => p.Pid == child.Id)) with
                {
                    Verdict = Verdict.Malicious,
                };
                var store = new InventoryStore();
                store.Set(new Inventory([record], Now, 1));
                var quarantine = new QuarantineStore(Path.Combine(folder, "q"));
                var responder = new Responder(store, new WindowsProcessControl(new ProcessTerminator()), quarantine, new DecisionStore(), new AlertStore())
                {
                    Mode = ResponseMode.Balanced,
                };

                var done = responder.QuarantineFile(record, "Test.");

                Assert.True(done.Ok, done.Message);
                Assert.True(child.WaitForExit(10_000));
                Assert.False(File.Exists(tool));
                Assert.Equal(record.File!.Sha256, Assert.Single(quarantine.All()).Sha256, ignoreCase: true);
            }
            finally
            {
                if (!child.HasExited)
                {
                    child.Kill();
                    child.WaitForExit(5_000);
                }
            }
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void TheDataFolderIsTakenOverForAdministratorsOnly()
    {
        RequireAdministrator();
        var folder = TempFolder();
        try
        {
            var planted = Path.Combine(folder, "decisions.json");
            File.WriteAllText(planted, "[]");
            var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
            var open = new FileSecurity();
            open.AddAccessRule(new FileSystemAccessRule(everyone, FileSystemRights.FullControl, AccessControlType.Allow));
            new FileInfo(planted).SetAccessControl(open);
            Directory.CreateSymbolicLink(Path.Combine(folder, "link"), Path.GetTempPath());

            DataFolder.Secure(folder, usersMayRead: true);
            var fresh = Path.Combine(folder, "Quarantine");
            DataFolder.Secure(fresh, usersMayRead: false);

            var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var writing = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

            var top = new DirectoryInfo(folder).GetAccessControl();
            Assert.True(top.AreAccessRulesProtected);
            Assert.Equal(administrators, top.GetOwner(typeof(SecurityIdentifier)));
            foreach (FileSystemAccessRule rule in top.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                var sid = (SecurityIdentifier)rule.IdentityReference;
                Assert.True(sid == administrators || sid == system || (sid == users && (rule.FileSystemRights & writing) == 0), $"Unexpected rule for {sid}: {rule.FileSystemRights}");
            }

            // The planted file no longer carries its own permissions, and the link is gone (its target is not).
            foreach (FileSystemAccessRule rule in new FileInfo(planted).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                Assert.NotEqual(everyone, (SecurityIdentifier)rule.IdentityReference);
            }

            Assert.False(Directory.Exists(Path.Combine(folder, "link")));
            Assert.True(Directory.Exists(Path.GetTempPath()));

            foreach (FileSystemAccessRule rule in new DirectoryInfo(fresh).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                Assert.NotEqual(users, (SecurityIdentifier)rule.IdentityReference);
            }
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    private static void RequireAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        Assert.SkipUnless(new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator), "Needs administrator rights.");
    }
}
