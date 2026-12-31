using System.Security.AccessControl;
using System.Security.Principal;
using CrioIce.Core;

namespace CrioIce.Service;

/// <summary>
/// Loads the threat-data package from %ProgramData%\CrioIce when the service starts and whenever
/// the file changes. The package is used only after its signature checks out against CrioSoft's
/// key, so the folder's contents are never trusted by themselves; the folder is still kept
/// writable by administrators only, so an ordinary user cannot remove the data.
/// </summary>
internal sealed partial class ThreatDataWorker(ILogger<ThreatDataWorker> logger, ThreatDataStore store) : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var file = ThreatDataStore.DefaultFile;
        var folder = Path.GetDirectoryName(file)!;
        var highWater = Path.Combine(folder, "threat-data.version");
        (long Length, DateTime Written)? seen = null;
        var first = true;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (first)
                {
                    EnsureFolder(folder);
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
                await Task.Delay(Interval, stoppingToken).ConfigureAwait(false);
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
