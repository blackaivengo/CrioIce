using System.Reflection;

namespace CrioIce.Core.Api;

/// <summary>
/// Answers API requests from the newest inventory. Pure logic, unit-tested: it touches neither
/// the pipe nor Windows.
/// </summary>
/// <param name="threats">The threat data in use, reported with the status; null when there is none to report.</param>
/// <param name="alerts">The alerts raised so far; null when this source raises none.</param>
/// <param name="responder">Carries out the commands that change something; null where nothing can be changed (direct inspection).</param>
public sealed class ApiHandler(InventoryStore store, ThreatDataStore? threats = null, AlertStore? alerts = null, Responder? responder = null)
{
    public static string ProductVersion { get; } =
        typeof(ApiHandler).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
        ?? typeof(ApiHandler).Assembly.GetName().Version?.ToString()
        ?? "0.0.0";

    public ApiResponse Handle(ApiRequest request, ApiClient client)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(client);
        var inventory = store.Current;
        if (ApiCommands.IsWrite(request.Command))
        {
            return Change(request, client, inventory);
        }

        switch (request.Command)
        {
            case ApiCommands.Status:
                return new ApiResponse(true, Status: StatusOf(inventory, store.StartedUtc, threats, store.Drivers) with
                {
                    Alerts = alerts?.Count ?? 0,
                    LiveEvents = store.LiveEvents,
                    Mode = responder?.Mode.ToString(),
                    Held = responder?.Held().Count ?? 0,
                    Quarantined = responder?.Quarantine?.All().Count ?? 0,
                });

            case ApiCommands.Held:
                return new ApiResponse(true, Processes: [.. (responder?.Held() ?? []).Select(p => Redact(p, client))]);

            case ApiCommands.Quarantined:
                return new ApiResponse(true, Quarantined: responder?.Quarantine?.All() ?? []);

            case ApiCommands.Decisions:
                return new ApiResponse(true, Decisions: responder?.Decisions.All() ?? []);

            case ApiCommands.Alerts:
                return new ApiResponse(true, Alerts: alerts?.All() ?? []);

            case ApiCommands.Drivers:
                return new ApiResponse(true, Drivers: store.Drivers);

            case ApiCommands.List:
                return new ApiResponse(true, Processes: [.. inventory.Processes.Select(p => Redact(p, client))]);

            case ApiCommands.Inspect:
                if (request.Pid is not { } pid)
                {
                    return ApiResponse.Failure("inspect needs a process ID.");
                }

                var found = inventory.Processes.FirstOrDefault(p => p.Pid == pid);
                return found is null
                    ? ApiResponse.Failure($"No running process has the ID {pid}.")
                    : new ApiResponse(true, Process: Redact(found, client));

            default:
                return ApiResponse.Failure("Unknown command.");
        }
    }

    /// <summary>The commands that change something: elevated administrators only, whatever else is true.</summary>
    private ApiResponse Change(ApiRequest request, ApiClient client, Inventory inventory)
    {
        if (!client.Elevated)
        {
            return ApiResponse.Failure("This changes something on this PC, so it needs an administrator. Run it from an elevated (administrator) prompt.");
        }

        if (responder is null)
        {
            return ApiResponse.Failure("Changes need the CrioIce service.");
        }

        ActionResult result;
        switch (request.Command)
        {
            case ApiCommands.Restore or ApiCommands.DeleteQuarantined:
                if (string.IsNullOrWhiteSpace(request.Id))
                {
                    return ApiResponse.Failure("That needs the quarantined file's ID (see: crioice quarantined).");
                }

                if (responder.Quarantine is not { } quarantine)
                {
                    return ApiResponse.Failure("The quarantine is not available: its folder could not be secured. See the service's log.");
                }

                result = request.Command == ApiCommands.Restore ? quarantine.Restore(request.Id.Trim()) : quarantine.Delete(request.Id.Trim());
                break;

            case ApiCommands.Unlist:
                result = request.Sha256 is { } listed ? responder.Unlist(listed.Trim()) : new ActionResult(false, "unlist needs the file's SHA-256 (see: crioice decisions).");
                break;

            case ApiCommands.Allow or ApiCommands.Block when request.Pid is null && request.Sha256 is { } sha256:
                result = responder.DecideByHash(
                    sha256.Trim(), request.Command == ApiCommands.Allow ? DecisionKind.Allow : DecisionKind.Block, null, null, client.UserSid);
                break;

            default:
                if (request.Pid is not { } pid)
                {
                    return ApiResponse.Failure("That needs a process ID.");
                }

                if (inventory.Processes.FirstOrDefault(p => p.Pid == pid) is not { } process)
                {
                    return ApiResponse.Failure($"No running process has the ID {pid}.");
                }

                result = request.Command switch
                {
                    ApiCommands.Suspend => responder.Suspend(process),
                    ApiCommands.Resume => responder.Resume(process),
                    ApiCommands.End => responder.End(process),
                    ApiCommands.Quarantine => responder.QuarantineFile(process, "Quarantined by an administrator."),
                    ApiCommands.Allow => responder.Decide(process, DecisionKind.Allow, client.UserSid),
                    _ => responder.Decide(process, DecisionKind.Block, client.UserSid),
                };
                break;
        }

        return result.Ok ? new ApiResponse(true, Message: result.Message) : ApiResponse.Failure(result.Message);
    }

    public static ServiceStatus StatusOf(Inventory inventory, DateTime startedUtc, ThreatDataStore? threats = null, IReadOnlyList<DriverRecord>? drivers = null)
    {
        ArgumentNullException.ThrowIfNull(inventory);
        return new ServiceStatus(
            ProductVersion,
            startedUtc,
            inventory.TakenUtc == DateTime.MinValue ? null : inventory.TakenUtc,
            inventory.DurationMs,
            inventory.Processes.Count,
            inventory.NotInspected,
            inventory.Counts(),
            threats is { Current.IsEmpty: false } ? threats.Current.Info : null,
            threats?.State,
            drivers?.Count ?? 0,
            drivers?.Count(d => d.Flag != DriverFlag.None) ?? 0);
    }

    /// <summary>
    /// What this caller may see of a process. Windows does not show an ordinary user the command
    /// lines of other accounts' processes (they can hold passwords and private paths), and the
    /// service must not become a way around that. The verdict, publisher and path stay visible:
    /// they are what "is this PC safe?" needs. Elevated administrators see everything.
    /// </summary>
    public static ProcessRecord Redact(ProcessRecord process, ApiClient client)
    {
        ArgumentNullException.ThrowIfNull(process);
        ArgumentNullException.ThrowIfNull(client);
        var own = client.UserSid is not null && string.Equals(client.UserSid, process.UserSid, StringComparison.Ordinal);
        if (client.Elevated || own)
        {
            return process;
        }

        return process with
        {
            CommandLine = null,
            Zone = process.Zone is null ? null : new ZoneInfo(process.Zone.ZoneId),   // the zone, not where it was downloaded from
        };
    }
}
