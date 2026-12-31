using System.Security.Principal;
using CrioIce.Core.Api;

namespace CrioIce.Core;

/// <summary>
/// Inspecting this PC directly, with the rights of whoever runs the program, instead of asking
/// the service: what "crioice --local" and the app's "Inspect directly" use.
/// </summary>
public static class LocalInspection
{
    /// <summary>
    /// Inventory builders for the current user (processes and drivers), that user as an API
    /// client, and the installed threat data (verified like the service verifies it; empty when
    /// none is installed).
    /// </summary>
    public static (ProcessInventory Inventory, ApiClient Client, ThreatDataStore Threats, DriverInventory Drivers) Create()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var elevated = identity.IsSystem || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        using var key = ThreatDataKey.Publisher();
        var threats = new ThreatDataStore(key);
        threats.TryLoad(ThreatDataStore.DefaultFile);
        var files = new FileInspector(new AuthenticodeSignatures());
        var folders = KnownFolders.Current();
        var inventory = new ProcessInventory(
            new WindowsProcessSource(),
            files,
            new LocationClassifier(folders),
            new TrustClassifier(TrustedPublishers.Default, fullRights: elevated, threats));
        var drivers = new DriverInventory(new WindowsDriverSource(), files, threats, folders.Windows);
        return (inventory, new ApiClient(elevated, identity.User?.Value), threats, drivers);
    }
}
