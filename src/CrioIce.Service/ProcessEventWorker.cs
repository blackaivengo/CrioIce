using System.Threading.Channels;
using CrioIce.Core;

namespace CrioIce.Service;

/// <summary>
/// Looks at every process the moment it starts: reads it, classifies it, scores it against the
/// heuristic rules, and raises an alert when it is suspicious, even if the process is gone a
/// second later. The regular pass (<see cref="InventoryWorker"/>) stays the ground truth; if
/// Windows refuses the event session, the pass still sees everything that runs long enough.
/// </summary>
internal sealed partial class ProcessEventWorker(
    ILogger<ProcessEventWorker> logger, WindowsProcessSource source, ProcessInventory inventory, InventoryStore store, AlertStore alerts, Responder responder) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // A burst of starts (a build, an installer) is taken in order; beyond 4096 waiting, the oldest are dropped
        // and left to the regular pass.
        var started = Channel.CreateBounded<int>(new BoundedChannelOptions(4096) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });
        using var events = new ProcessStartEvents();
        events.Started += pid => started.Writer.TryWrite(pid);
        try
        {
            events.Start();
            store.LiveEvents = "on";
            LogStarted(logger);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            store.LiveEvents = "off: Windows refused the event session";
            LogRefused(logger, ex);
            return;
        }

        try
        {
            await foreach (var pid in started.Reader.ReadAllAsync(stoppingToken).ConfigureAwait(false))
            {
                try
                {
                    Look(pid);
                }
#pragma warning disable CA1031 // One process that cannot be read must not end the watching of all the others.
                catch (Exception ex)
#pragma warning restore CA1031
                {
                    LogFailed(logger, pid, ex);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Service stopping.
        }
    }

    private void Look(int pid)
    {
        if (source.Describe(pid) is not { } raw)
        {
            return;   // already gone
        }

        var now = DateTime.UtcNow;
        var record = inventory.Describe(raw);
        var parent = store.Current.Processes.FirstOrDefault(p => p.Pid == raw.ParentPid && (p.StartUtc is null || raw.StartUtc is null || p.StartUtc <= raw.StartUtc));
        if (parent is null && source.Describe(raw.ParentPid) is { } rawParent && (rawParent.StartUtc is null || raw.StartUtc is null || rawParent.StartUtc <= raw.StartUtc))
        {
            parent = inventory.Describe(rawParent);   // the parent is new too
        }

        ProcessRecord[] judged = [inventory.Judge(record, parent, now)];
        var raised = alerts.Consider(judged, now);
        foreach (var alert in raised)
        {
            LogAlert(logger, alert.Title, alert.Path ?? string.Empty, alert.Risk);
        }

        responder.Handle(raised, judged);
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Watching process starts as they happen.")]
    private static partial void LogStarted(ILogger logger);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Windows refused the process event session. Short-lived processes are only seen if they run until the next pass.")]
    private static partial void LogRefused(ILogger logger, Exception exception);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Alert: {Title} ({Path}), risk score {Risk}.")]
    private static partial void LogAlert(ILogger logger, string title, string path, int risk);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Process {Pid} could not be looked at as it started.")]
    private static partial void LogFailed(ILogger logger, int pid, Exception exception);
}
