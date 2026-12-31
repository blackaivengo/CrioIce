using System.IO;
using System.Windows.Threading;
using CrioIce.Core;
using CrioIce.Core.Api;

namespace CrioIce.App;

/// <summary>
/// The app's data: the newest inventory, fetched every few seconds on a background thread from
/// the service (or by inspecting directly), and handed to the pages on the UI thread.
/// </summary>
internal sealed class AppModel(DataMode mode, Dispatcher dispatcher) : IDisposable
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(5);

    private readonly CancellationTokenSource _stop = new();
    private readonly SemaphoreSlim _poke = new(0);
    private CrioIceClient? _client;
    private ProcessInventory? _local;
    private ThreatDataStore? _localThreats;
    private volatile DataMode _mode = mode;
    private bool _started;

    /// <summary>Raised on the UI thread after every fetch, successful or not.</summary>
    public event EventHandler? Updated;

    public DataMode Mode => _mode;

    public Inventory Inventory { get; private set; } = Inventory.Empty;

    /// <summary>The threat data the source uses; null when none is installed (or the source does not say).</summary>
    public ThreatDataInfo? ThreatData { get; private set; }

    /// <summary>The source answered the last fetch.</summary>
    public bool Connected { get; private set; }

    /// <summary>At least one fetch has finished.</summary>
    public bool Loaded { get; private set; }

    /// <summary>Reading every process needs more rights than this user has (direct inspection only).</summary>
    public bool Limited => Inventory.NotInspected > 0;

    public void Start()
    {
        if (_started)
        {
            return;
        }

        _started = true;
        _ = Task.Run(RunAsync);
    }

    /// <summary>Fetch again now instead of at the next turn.</summary>
    public void Refresh() => _poke.Release();

    /// <summary>Stop asking the service and inspect directly instead.</summary>
    public void UseLocal()
    {
        _mode = DataMode.Local;
        Refresh();
    }

    public void Dispose()
    {
        _stop.Cancel();
        _stop.Dispose();
        _poke.Dispose();
    }

    private async Task RunAsync()
    {
        var token = _stop.Token;
        try
        {
            while (!token.IsCancellationRequested)
            {
                var (connected, inventory, threatData) = Fetch();
                _ = dispatcher.BeginInvoke(() =>
                {
                    Connected = connected;
                    Loaded = true;
                    if (inventory is not null)
                    {
                        Inventory = inventory;
                        ThreatData = threatData;
                    }

                    Updated?.Invoke(this, EventArgs.Empty);
                });

                await _poke.WaitAsync(Interval, token).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException)
        {
            // The app is closing.
        }
        finally
        {
            _client?.Dispose();
        }
    }

    private (bool Connected, Inventory? Inventory, ThreatDataInfo? ThreatData) Fetch()
    {
        try
        {
            switch (_mode)
            {
                case DataMode.Sample:
                    return (true, SampleData.Create(), null);

                case DataMode.Local:
                    if (_local is null)
                    {
                        (_local, _, _localThreats) = LocalInspection.Create();
                    }

                    return (true, _local.Build(DateTime.UtcNow), _localThreats is { Current.IsEmpty: false } ? _localThreats.Current.Info : null);

                default:
                    _client ??= CrioIceClient.TryConnect(timeoutMs: 800);
                    if (_client is null)
                    {
                        return (false, null, null);
                    }

                    var list = _client.Send(new ApiRequest(ApiCommands.List));
                    var status = _client.Send(new ApiRequest(ApiCommands.Status));
                    if (!list.Ok || list.Processes is null || status.Status is null)
                    {
                        return (false, null, null);
                    }

                    return (true, new Inventory(list.Processes, status.Status.LastScanUtc ?? DateTime.MinValue, status.Status.ScanMs), status.Status.ThreatData);
            }
        }
        catch (Exception ex) when (ex is IOException or System.Text.Json.JsonException or InvalidOperationException or UnauthorizedAccessException)
        {
            // The service went away mid-answer: connect again at the next turn.
            _client?.Dispose();
            _client = null;
            return (false, null, null);
        }
    }
}
