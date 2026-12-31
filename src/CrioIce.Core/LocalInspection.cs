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
    /// An inventory builder for the current user, that user as an API client, and the installed
    /// threat data (verified like the service verifies it; empty when none is installed).
    /// </summary>
    public static (ProcessInventory Inventory, ApiClient Client, ThreatDataStore Threats) Create()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var elevated = identity.IsSystem || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        using var key = ThreatDataKey.Publisher();
        var threats = new ThreatDataStore(key);
        threats.TryLoad(ThreatDataStore.DefaultFile);
        var inventory = new ProcessInventory(
            new WindowsProcessSource(),
            new FileInspector(new AuthenticodeSignatures()),
            new LocationClassifier(KnownFolders.Current()),
            new TrustClassifier(TrustedPublishers.Default, fullRights: elevated, threats));
        return (inventory, new ApiClient(elevated, identity.User?.Value), threats);
    }
}
