using CrioIce.Core;

namespace CrioIce.Service;

/// <summary>
/// Takes a fresh inventory of the running processes every few seconds. Phase 1 polls; phase 4
/// adds real-time process events (ETW), and this pass stays as the ground truth they are checked
/// against. Program files are inspected once and remembered, so a pass after the first is cheap.
/// </summary>
internal sealed partial class InventoryWorker(ILogger<InventoryWorker> logger, ProcessInventory inventory, InventoryStore store) : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(15);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var first = true;
        var failing = false;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var result = inventory.Build(DateTime.UtcNow);
                store.Set(result);
                if (first)
                {
                    LogFirstPass(logger, result.Processes.Count, result.DurationMs);
                    first = false;
                }

                failing = false;
            }
#pragma warning disable CA1031 // A service that watches the PC keeps running through an unexpected error and tries again.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                if (!failing)
                {
                    LogFailed(logger, ex);
                    failing = true;
                }
            }

            try
            {
                await Task.Delay(Interval, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "First inventory: {Count} processes in {Milliseconds} ms.")]
    private static partial void LogFirstPass(ILogger logger, int count, int milliseconds);

    [LoggerMessage(Level = LogLevel.Error, Message = "The process inventory failed. Trying again every few seconds.")]
    private static partial void LogFailed(ILogger logger, Exception exception);
}
