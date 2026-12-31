using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using CrioIce.Core;

namespace CrioIce.Tests;

public sealed class UpdaterTests : IDisposable
{
    private static readonly Uri Source = new("https://example.com/threat-data.bin");

    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "crioice-updater-" + Guid.NewGuid().ToString("N"));
    private readonly string _file;

    public UpdaterTests()
    {
        Directory.CreateDirectory(_folder);
        _file = Path.Combine(_folder, "threat-data.bin");
    }

    public void Dispose()
    {
        _key.Dispose();
        Directory.Delete(_folder, recursive: true);
    }

    private byte[] Package(long version, ECDsa? key = null)
    {
        var builder = new ThreatDataBuilder();
        builder.AddMalware(new string('a', 64), "Sample");
        return builder.Build(version, DateTime.UtcNow, key ?? _key);
    }

    /// <summary>A server that answers with what the test hands it, and notes what was asked.</summary>
    private sealed class Server(Func<HttpRequestMessage, HttpResponseMessage> answer) : HttpMessageHandler
    {
        public List<HttpRequestMessage> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request);
            return Task.FromResult(answer(request));
        }
    }

    private static HttpResponseMessage Ok(byte[] body, string? tag = null)
    {
        var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(body) };
        if (tag is not null)
        {
            response.Headers.ETag = new EntityTagHeaderValue(tag);
        }

        return response;
    }

    private async Task<(UpdateResult Result, Server Server)> RunAsync(Func<HttpRequestMessage, HttpResponseMessage> answer, long current = 0, ECDsa? key = null, Uri? source = null, bool noKey = false)
    {
        var server = new Server(answer);
        using var http = new HttpClient(server);
        var updater = new ThreatDataUpdater(http, noKey ? null : key ?? _key, source ?? Source);
        return (await updater.UpdateAsync(_file, current, TestContext.Current.CancellationToken), server);
    }

    [Fact]
    public async Task ANewerPackageIsInstalled()
    {
        var package = Package(9);

        var (result, _) = await RunAsync(_ => Ok(package, "\"v9\""), current: 5);

        Assert.Equal(UpdateOutcome.Installed, result.Outcome);
        Assert.Equal(package, await File.ReadAllBytesAsync(_file, TestContext.Current.CancellationToken));
        Assert.Equal("\"v9\"", await File.ReadAllTextAsync(_file + ".etag", TestContext.Current.CancellationToken));
        Assert.False(File.Exists(_file + ".new"));
    }

    [Fact]
    public async Task TheNextLookAsksOnlyForChanges()
    {
        var package = Package(9);
        await RunAsync(_ => Ok(package, "\"v9\""));

        var (result, server) = await RunAsync(_ => new HttpResponseMessage(HttpStatusCode.NotModified), current: 9);

        Assert.Equal(UpdateOutcome.UpToDate, result.Outcome);
        Assert.Equal("\"v9\"", Assert.Single(server.Requests).Headers.IfNoneMatch.Single().Tag);
    }

    [Fact]
    public async Task APackageSignedBySomeoneElseIsRefusedAndNothingIsTouched()
    {
        await File.WriteAllBytesAsync(_file, Package(5), TestContext.Current.CancellationToken);
        var before = await File.ReadAllBytesAsync(_file, TestContext.Current.CancellationToken);
        using var attacker = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var forged = Package(99, attacker);

        var (result, _) = await RunAsync(_ => Ok(forged), current: 5);

        Assert.Equal(UpdateOutcome.Refused, result.Outcome);
        Assert.Equal(before, await File.ReadAllBytesAsync(_file, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AnOlderPackageIsRefused()
    {
        var (result, _) = await RunAsync(_ => Ok(Package(4)), current: 5);

        Assert.Equal(UpdateOutcome.Refused, result.Outcome);
        Assert.False(File.Exists(_file));
    }

    [Fact]
    public async Task TheSameVersionIsUpToDate()
    {
        var (result, _) = await RunAsync(_ => Ok(Package(5)), current: 5);

        Assert.Equal(UpdateOutcome.UpToDate, result.Outcome);
        Assert.False(File.Exists(_file));
    }

    [Fact]
    public async Task GarbageIsRefused()
    {
        var (result, _) = await RunAsync(_ => Ok("<html>Not found</html>"u8.ToArray()));

        Assert.Equal(UpdateOutcome.Refused, result.Outcome);
        Assert.False(File.Exists(_file));
    }

    [Theory]
    [InlineData(HttpStatusCode.NotFound, UpdateOutcome.NotPublished)]
    [InlineData(HttpStatusCode.InternalServerError, UpdateOutcome.Failed)]
    [InlineData(HttpStatusCode.Forbidden, UpdateOutcome.Failed)]
    public async Task ServerAnswersAreUnderstood(HttpStatusCode status, UpdateOutcome expected)
    {
        var (result, _) = await RunAsync(_ => new HttpResponseMessage(status));

        Assert.Equal(expected, result.Outcome);
    }

    [Fact]
    public async Task ANetworkFailureIsNotAnError()
    {
        var (result, _) = await RunAsync(_ => throw new HttpRequestException("no route to host"));

        Assert.Equal(UpdateOutcome.Failed, result.Outcome);
    }

    [Fact]
    public async Task OnlyHttpsIsUsedAndAKeyIsNeeded()
    {
        var package = Package(9);

        var (plain, server) = await RunAsync(_ => Ok(package), source: new Uri("http://example.com/threat-data.bin"));
        var (keyless, _) = await RunAsync(_ => Ok(package), noKey: true);

        Assert.Equal(UpdateOutcome.Refused, plain.Outcome);
        Assert.Empty(server.Requests);
        Assert.Equal(UpdateOutcome.Refused, keyless.Outcome);
        Assert.False(File.Exists(_file));
    }
}
