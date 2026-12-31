using CrioIce.Core.Api;

namespace CrioIce.Service;

/// <summary>
/// Hosts the local API (\\.\pipe\crioice) so crioice.exe and the app can read the inventory
/// without administrator rights.
/// </summary>
internal sealed partial class ApiService(ILogger<ApiService> logger, ApiHandler handler) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            var server = new ApiServer(handler);
            // Another program may hold the pipe's name (it took it while the service was not
            // running, to pose as the service). Keep trying: the name is ours the moment it lets go,
            // and CrioIce's own programs refuse a pipe that is not the service's.
            var reported = false;
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    LogListening(logger, ApiServer.DefaultPipeName);
                    await server.RunAsync(stoppingToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    if (!reported)
                    {
                        LogFailed(logger, ex);
                        reported = true;
                    }
                }

                await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Service stopping.
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Local API listening on named pipe {PipeName}.")]
    private static partial void LogListening(ILogger logger, string pipeName);

    [LoggerMessage(Level = LogLevel.Error, Message = "The local API could not start (another program may be holding the pipe's name). Trying again every few seconds.")]
    private static partial void LogFailed(ILogger logger, Exception exception);
}
