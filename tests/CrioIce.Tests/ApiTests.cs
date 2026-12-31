using System.Text;
using CrioIce.Core;
using CrioIce.Core.Api;

namespace CrioIce.Tests;

public sealed class ApiTests
{
    private const string Ann = "S-1-5-21-1-2-3-1001";
    private const string Bob = "S-1-5-21-1-2-3-1002";

    private static readonly DateTime Now = new(2026, 12, 30, 20, 0, 0, DateTimeKind.Utc);

    private static ProcessRecord Record(int pid, string name, string userSid, Verdict? verdict, string? commandLine = null, ZoneInfo? zone = null) =>
        new(
            ProcessRecord.KeyOf(pid, Now), pid, 4, name, @"C:\Apps\" + name, commandLine, userSid, null, 1,
            IntegrityLevel.Medium, false, Now,
            new FileFacts(@"C:\Apps\" + name, true, 10, Sha256: new string('B', 64)),
            new SignatureInfo(SignatureState.Valid, SignatureKind.Embedded, Signer: "Google LLC"),
            LocationClass.Other, zone, verdict,
            [new Reason(ReasonCodes.TrustedPublisher, "Signed by Google LLC.")]);

    private static ApiHandler Handler(params ProcessRecord[] processes)
    {
        var store = new InventoryStore();
        store.Set(new Inventory(processes, Now, 42));
        return new ApiHandler(store);
    }

    [Fact]
    public void StatusCountsProcessesPerVerdict()
    {
        var handler = Handler(
            Record(1, "a.exe", Ann, Verdict.Trusted),
            Record(2, "b.exe", Ann, Verdict.Trusted),
            Record(3, "c.exe", Ann, Verdict.Unsigned),
            Record(4, "d.exe", Bob, null));

        var response = handler.Handle(new ApiRequest(ApiCommands.Status), new ApiClient(false, Ann));

        Assert.True(response.Ok);
        Assert.NotNull(response.Status);
        Assert.Equal(4, response.Status.Total);
        Assert.Equal(1, response.Status.NotInspected);
        Assert.Equal(2, response.Status.Counts["Trusted"]);
        Assert.Equal(1, response.Status.Counts["Unsigned"]);
        Assert.Equal(Now, response.Status.LastScanUtc);
        Assert.Equal(42, response.Status.ScanMs);
    }

    [Fact]
    public void BeforeTheFirstPassStatusSaysSo()
    {
        var response = new ApiHandler(new InventoryStore()).Handle(new ApiRequest(ApiCommands.Status), new ApiClient(false, Ann));

        Assert.True(response.Ok);
        Assert.Null(response.Status!.LastScanUtc);
        Assert.Equal(0, response.Status.Total);
    }

    [Fact]
    public void AnOrdinaryUserDoesNotSeeOtherAccountsCommandLines()
    {
        var handler = Handler(
            Record(1, "mine.exe", Ann, Verdict.Trusted, "mine.exe --token secret-a", new ZoneInfo(3, "https://a.example/mine.exe")),
            Record(2, "theirs.exe", Bob, Verdict.Trusted, "theirs.exe --password hunter2", new ZoneInfo(3, "https://b.example/theirs.exe")));

        var response = handler.Handle(new ApiRequest(ApiCommands.List), new ApiClient(false, Ann));

        var mine = response.Processes!.Single(p => p.Pid == 1);
        var theirs = response.Processes!.Single(p => p.Pid == 2);
        Assert.Equal("mine.exe --token secret-a", mine.CommandLine);
        Assert.Equal("https://a.example/mine.exe", mine.Zone!.HostUrl);
        Assert.Null(theirs.CommandLine);
        Assert.Null(theirs.Zone!.HostUrl);
        Assert.Equal(3, theirs.Zone.ZoneId);
        Assert.Equal(Verdict.Trusted, theirs.Verdict);       // the verdict and the path stay visible
        Assert.Equal(@"C:\Apps\theirs.exe", theirs.Path);
    }

    [Fact]
    public void AnElevatedAdministratorSeesEverything()
    {
        var handler = Handler(Record(2, "theirs.exe", Bob, Verdict.Trusted, "theirs.exe --password hunter2"));

        var response = handler.Handle(new ApiRequest(ApiCommands.Inspect, 2), new ApiClient(true, Ann));

        Assert.Equal("theirs.exe --password hunter2", response.Process!.CommandLine);
    }

    [Fact]
    public void ACallerWithoutAnAccountSeesNoCommandLines()
    {
        var handler = Handler(Record(1, "a.exe", Ann, Verdict.Trusted, "a.exe --secret"));

        var response = handler.Handle(new ApiRequest(ApiCommands.Inspect, 1), new ApiClient(false, null));

        Assert.Null(response.Process!.CommandLine);
    }

    [Fact]
    public void InspectNeedsAKnownProcess()
    {
        var handler = Handler(Record(1, "a.exe", Ann, Verdict.Trusted));
        var client = new ApiClient(false, Ann);

        Assert.False(handler.Handle(new ApiRequest(ApiCommands.Inspect), client).Ok);
        Assert.False(handler.Handle(new ApiRequest(ApiCommands.Inspect, 999), client).Ok);
        Assert.True(handler.Handle(new ApiRequest(ApiCommands.Inspect, 1), client).Ok);
    }

    [Fact]
    public void AnUnknownCommandIsRefused()
    {
        var response = Handler().Handle(new ApiRequest("terminate", 1), new ApiClient(true, Ann));

        Assert.False(response.Ok);
        Assert.NotNull(response.Error);
    }

    [Fact]
    public void AResponseSurvivesTheWire()
    {
        var sent = Handler(Record(7, "a.exe", Ann, Verdict.SignedUnknownPublisher, "a.exe /x", new ZoneInfo(3, "https://a.example/a.exe")))
            .Handle(new ApiRequest(ApiCommands.List), new ApiClient(true, Ann));

        var line = ApiJson.Serialize(sent);
        var received = ApiJson.DeserializeResponse(line);

        Assert.DoesNotContain('\n', line);   // one line is one message
        Assert.Contains("\"verdict\":\"SignedUnknownPublisher\"", line, StringComparison.Ordinal);
        Assert.NotNull(received);
        var process = Assert.Single(received.Processes!);
        Assert.Equal(7, process.Pid);
        Assert.Equal(Verdict.SignedUnknownPublisher, process.Verdict);
        Assert.Equal("Google LLC", process.Signature!.Signer);
        Assert.Equal(SignatureState.Valid, process.Signature.State);
        Assert.Equal(ReasonCodes.TrustedPublisher, process.Reasons[0].Code);
        Assert.Equal(Now, process.StartUtc);
    }

    [Fact]
    public void ARequestSurvivesTheWire()
    {
        var received = ApiJson.DeserializeRequest(ApiJson.Serialize(new ApiRequest(ApiCommands.Inspect, 1234)));

        Assert.Equal(new ApiRequest(ApiCommands.Inspect, 1234), received);
    }

    [Fact]
    public async Task RequestsAreReadLineByLine()
    {
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes("{\"command\":\"status\"}\r\n{\"command\":\"list\"}\nlast"));
        var reader = new RequestReader(stream, 1024);

        Assert.Equal("{\"command\":\"status\"}", await reader.ReadLineAsync(TestContext.Current.CancellationToken));
        Assert.Equal("{\"command\":\"list\"}", await reader.ReadLineAsync(TestContext.Current.CancellationToken));
        Assert.Equal("last", await reader.ReadLineAsync(TestContext.Current.CancellationToken));
        Assert.Null(await reader.ReadLineAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AnEndlessLineIsCutOff()
    {
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(new string('x', 100_000)));
        var reader = new RequestReader(stream, 1024);

        await Assert.ThrowsAsync<InvalidDataException>(() => reader.ReadLineAsync(TestContext.Current.CancellationToken));
    }
}
