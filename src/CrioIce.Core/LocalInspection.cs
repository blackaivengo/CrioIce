using System.Security.Principal;
using CrioIce.Core.Api;

namespace CrioIce.Core;

/// <summary>
/// Inspecting this PC directly, with the rights of whoever runs the program, instead of asking
/// the service: what "crioice --local" and the app's "Inspect directly" use.
/// </summary>
public static class LocalInspection
{
    /// <summary>An inventory builder for the current user, and that user as an API client.</summary>
    public static (ProcessInventory Inventory, ApiClient Client) Create()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var elevated = identity.IsSystem || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        var inventory = new ProcessInventory(
            new WindowsProcessSource(),
            new FileInspector(new AuthenticodeSignatures()),
            new LocationClassifier(KnownFolders.Current()),
            new TrustClassifier(TrustedPublishers.Default, fullRights: elevated));
        return (inventory, new ApiClient(elevated, identity.User?.Value));
    }
}
