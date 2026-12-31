using System.IO;
using System.Windows.Threading;
using CrioIce.Core;
using CrioIce.Core.Api;

namespace CrioIce.App;

/// <summary>
/// The app's data: the newest inventory of processes and drivers, fetched every few seconds on a
/// background thread from the service (or by inspecting directly), and handed to the pages on
/// the UI thread.
/// </summary>
internal sealed class AppModel(DataMode mode, Dispatcher dispatcher) : IDisposable
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(5);

    /// <summary>Inspecting directly, the drivers are read again every this many turns: they change rarely.</summary>
    private const int LocalDriverTurns = 24;

    private readonly CancellationTokenSource _stop = new();
    private readonly SemaphoreSlim _poke = new(0);
    private CrioIceClient? _client;
    private ProcessInventory? _local;
    private ThreatDataStore? _localThreats;
    private DriverInventory? _localDrivers;
    private int _turn;
    private volatile DataMode _mode = mode;
    private bool _started;

    /// <summary>Raised on the UI thread after every fetch, successful or not.</summary>
    public event EventHandler? Updated;

    public DataMode Mode => _mode;

    public Inventory Inventory { get; private set; } = Inventory.Empty;

    /// <summary>The running kernel drivers.</summary>
    public IReadOnlyList<DriverRecord> Drivers { get; private set; } = [];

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
                var fetched = Fetch();
                _ = dispatcher.BeginInvoke(() =>
                {
                    Connected = fetched.Connected;
                    Loaded = true;
                    if (fetched.Inventory is not null)
                    {
                        Inventory = fetched.Inventory;
                        ThreatData = fetched.ThreatData;
                    }

                    if (fetched.Drivers is not null)
                    {
                        Drivers = fetched.Drivers;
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

    private Fetched Fetch()
    {
        try
        {
            switch (_mode)
            {
                case DataMode.Sample:
                    return new Fetched(true, SampleData.Create(), null, SampleData.Drivers());

                case DataMode.Local:
                    if (_local is null)
                    {
                        (_local, _, _localThreats, _localDrivers) = LocalInspection.Create();
                    }

                    var inventory = _local.Build(DateTime.UtcNow);
                    var localDrivers = _turn++ % LocalDriverTurns == 0 ? _localDrivers?.Build() : null;
                    return new Fetched(true, inventory, _localThreats is { Current.IsEmpty: false } ? _localThreats.Current.Info : null, localDrivers);

                default:
                    _client ??= CrioIceClient.TryConnect(timeoutMs: 800);
                    if (_client is null)
                    {
                        return Fetched.Offline;
                    }

                    var list = _client.Send(new ApiRequest(ApiCommands.List));
                    var status = _client.Send(new ApiRequest(ApiCommands.Status));
                    var drivers = _client.Send(new ApiRequest(ApiCommands.Drivers));
                    if (!list.Ok || list.Processes is null || status.Status is null)
                    {
                        return Fetched.Offline;
                    }

                    return new Fetched(
                        true,
                        new Inventory(list.Processes, status.Status.LastScanUtc ?? DateTime.MinValue, status.Status.ScanMs),
                        status.Status.ThreatData,
                        drivers.Drivers);   // null from an older service: the list is left as it is
            }
        }
        catch (Exception ex) when (ex is IOException or System.Text.Json.JsonException or InvalidOperationException or UnauthorizedAccessException)
        {
            // The service went away mid-answer: connect again at the next turn.
            _client?.Dispose();
            _client = null;
            return Fetched.Offline;
        }
    }

    /// <summary>What one fetch brought. A null part was not fetched this time and stays as it is.</summary>
    private sealed record Fetched(bool Connected, Inventory? Inventory, ThreatDataInfo? ThreatData, IReadOnlyList<DriverRecord>? Drivers)
    {
        public static Fetched Offline { get; } = new(false, null, null, null);
    }
}
