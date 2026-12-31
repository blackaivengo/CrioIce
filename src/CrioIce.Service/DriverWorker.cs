using CrioIce.Core;

namespace CrioIce.Service;

/// <summary>
/// Looks at the running kernel drivers when the service starts and every ten minutes after:
/// drivers change rarely, and each file is inspected once and remembered.
/// </summary>
internal sealed partial class DriverWorker(ILogger<DriverWorker> logger, DriverInventory drivers, InventoryStore store, AlertStore alerts) : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(10);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var reported = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var list = drivers.Build();
                store.SetDrivers(list);
                alerts.Consider(list, DateTime.UtcNow);
                foreach (var driver in list.Where(d => d.Flag is DriverFlag.Vulnerable or DriverFlag.Malicious))
                {
                    if (reported.Add(driver.File?.Sha256 ?? driver.Name))
                    {
                        LogFlagged(logger, driver.Name, driver.Path ?? string.Empty, driver.Finding ?? string.Empty);
                    }
                }
            }
#pragma warning disable CA1031 // A service that watches the PC keeps running through an unexpected error and tries again.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                LogFailed(logger, ex);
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

    [LoggerMessage(Level = LogLevel.Warning, Message = "Driver {Name} ({Path}): {Finding}")]
    private static partial void LogFlagged(ILogger logger, string name, string path, string finding);

    [LoggerMessage(Level = LogLevel.Error, Message = "The driver inventory failed. Trying again in ten minutes.")]
    private static partial void LogFailed(ILogger logger, Exception exception);
}
