using System.Security.AccessControl;
using System.Security.Principal;
using CrioIce.Core;
using CrioIce.Core.Api;

namespace CrioIce.Service;

/// <summary>
/// Keeps the threat data current. Loads the package from %ProgramData%\CrioIce when the service
/// starts and whenever the file changes, and (unless switched off) looks for a newer package
/// from CrioSoft every few hours. A package is used only after its signature checks out against
/// CrioSoft's key, so neither the folder nor the download is trusted by itself; the folder is
/// still kept writable by administrators only, so an ordinary user cannot remove the data.
/// Settings (appsettings.json): "ThreatData:AutoUpdate" (true) and "ThreatData:Url".
/// </summary>
internal sealed partial class ThreatDataWorker(ILogger<ThreatDataWorker> logger, ThreatDataStore store, IConfiguration configuration) : BackgroundService
{
    private static readonly TimeSpan FileCheck = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan UpdateCheck = TimeSpan.FromHours(6);
    private static readonly TimeSpan FirstUpdateCheck = TimeSpan.FromSeconds(30);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var file = ThreatDataStore.DefaultFile;
        var folder = Path.GetDirectoryName(file)!;
        var highWater = Path.Combine(folder, "threat-data.version");
        var autoUpdate = configuration.GetValue("ThreatData:AutoUpdate", true);
        var url = configuration.GetValue<string>("ThreatData:Url") ?? ThreatDataUpdater.DefaultUrl;

        using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(10) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"CrioIce/{ApiHandler.ProductVersion.Split('+')[0]}");
        using var key = ThreatDataKey.Publisher();
        var updater = Uri.TryCreate(url, UriKind.Absolute, out var source) ? new ThreatDataUpdater(http, key, source) : null;

        (long Length, DateTime Written)? seen = null;
        var first = true;
        var nextUpdate = DateTime.UtcNow + FirstUpdateCheck;
        string? lastUpdateMessage = null;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (first)
                {
                    EnsureFolder(folder);
                }

                if (autoUpdate && updater is not null && DateTime.UtcNow >= nextUpdate)
                {
                    nextUpdate = DateTime.UtcNow + UpdateCheck;
                    var result = await updater.UpdateAsync(file, store.Current.Info.Version, stoppingToken).ConfigureAwait(false);
                    if (result.Message != lastUpdateMessage)   // say a thing once, not every six hours
                    {
                        lastUpdateMessage = result.Message;
                        LogState(logger, result.Message);
                    }
                }

                var info = new FileInfo(file);
                (long, DateTime)? now = info.Exists ? (info.Length, info.LastWriteTimeUtc) : null;
                if (first || now != seen)
                {
                    seen = now;
                    var loaded = store.TryLoad(file, highWater);
                    if (loaded || info.Exists || first)
                    {
                        LogState(logger, store.State);
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                LogProblem(logger, ex);
            }

            first = false;
            try
            {
                var wait = autoUpdate && nextUpdate - DateTime.UtcNow < FileCheck ? FirstUpdateCheck : FileCheck;
                await Task.Delay(wait, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    /// <summary>Creates the data folder for SYSTEM and administrators to write, everyone else to read.</summary>
    private static void EnsureFolder(string folder)
    {
        if (Directory.Exists(folder))
        {
            return;
        }

        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        const InheritanceFlags Inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, Inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, Inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.ReadAndExecute, Inherit, PropagationFlags.None, AccessControlType.Allow));
        security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        new DirectoryInfo(folder).Create(security);
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Threat data: {State}")]
    private static partial void LogState(ILogger logger, string state);

    [LoggerMessage(Level = LogLevel.Warning, Message = "The threat-data folder could not be prepared or read.")]
    private static partial void LogProblem(ILogger logger, Exception exception);
}
