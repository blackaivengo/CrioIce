using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace CrioIce.Core.Api;

/// <summary>
/// The commands of the local API. Anyone on this PC may use the ones that read; the ones that
/// change something (<see cref="IsWrite"/>) are for elevated administrators only.
/// </summary>
public static class ApiCommands
{
    public const string Status = "status";
    public const string List = "list";
    public const string Inspect = "inspect";
    public const string Drivers = "drivers";
    public const string Alerts = "alerts";
    public const string Held = "held";
    public const string Quarantined = "quarantined";
    public const string Decisions = "decisions";

    public const string Suspend = "suspend";
    public const string Resume = "resume";
    public const string End = "end";
    public const string Quarantine = "quarantine";
    public const string Restore = "restore";
    public const string DeleteQuarantined = "deleteQuarantined";
    public const string Allow = "allow";
    public const string Block = "block";
    public const string Unlist = "unlist";

    /// <summary>Whether a command changes something on this PC.</summary>
    public static bool IsWrite(string? command) =>
        command is Suspend or Resume or End or Quarantine or Restore or DeleteQuarantined or Allow or Block or Unlist;
}

/// <summary>A request: one line of JSON.</summary>
/// <param name="Pid">The process meant: for inspect, suspend, resume, end, quarantine, allow and block.</param>
/// <param name="Id">For restore and deleteQuarantined: the quarantined file's ID.</param>
/// <param name="Sha256">For allow, block and unlist: a program file by its SHA-256, when it is not running.</param>
public sealed record ApiRequest(string Command, int? Pid = null, string? Id = null, string? Sha256 = null);

/// <summary>How the service is doing and what the last pass found.</summary>
public sealed record ServiceStatus(
    string Version,
    DateTime StartedUtc,
    DateTime? LastScanUtc,
    int ScanMs,
    int Total,
    int NotInspected,
    IReadOnlyDictionary<string, int> Counts,
    ThreatDataInfo? ThreatData = null,
    string? ThreatDataState = null,
    int Drivers = 0,
    int FlaggedDrivers = 0,
    int Alerts = 0,
    string? LiveEvents = null,
    string? Mode = null,
    int Held = 0,
    int Quarantined = 0);

/// <summary>A response: one line of JSON.</summary>
public sealed record ApiResponse(
    bool Ok,
    string? Error = null,
    ServiceStatus? Status = null,
    IReadOnlyList<ProcessRecord>? Processes = null,
    ProcessRecord? Process = null,
    IReadOnlyList<DriverRecord>? Drivers = null,
    IReadOnlyList<Alert>? Alerts = null,
    string? Message = null,
    IReadOnlyList<QuarantinedFile>? Quarantined = null,
    IReadOnlyList<Decision>? Decisions = null)
{
    public static ApiResponse Failure(string error) => new(false, error);
}

/// <summary>Who is asking. Decides how much of other accounts' processes they may see.</summary>
/// <param name="Elevated">True for an elevated administrator (or the system itself).</param>
/// <param name="UserSid">The caller's account, or null when it could not be established.</param>
public sealed record ApiClient(bool Elevated, string? UserSid);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UseStringEnumConverter = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(ApiRequest))]
[JsonSerializable(typeof(ApiResponse))]
[JsonSerializable(typeof(Inventory))]
internal sealed partial class ApiJsonContext : JsonSerializerContext
{
}

/// <summary>Reads and writes the API's JSON without reflection.</summary>
public static class ApiJson
{
    private static readonly JsonSerializerOptions Indented = new(ApiJsonContext.Default.Options) { WriteIndented = true };

    public static string Serialize(ApiRequest request) => JsonSerializer.Serialize(request, ApiJsonContext.Default.ApiRequest);

    public static string Serialize(ApiResponse response) => JsonSerializer.Serialize(response, ApiJsonContext.Default.ApiResponse);

    /// <summary>The same JSON on several lines, for people and files (never for the pipe, where a line is a message).</summary>
    public static string SerializeIndented(ApiResponse response) =>
        JsonSerializer.Serialize(response, (JsonTypeInfo<ApiResponse>)Indented.GetTypeInfo(typeof(ApiResponse)));

    public static ApiRequest? DeserializeRequest(string json) => JsonSerializer.Deserialize(json, ApiJsonContext.Default.ApiRequest);

    public static ApiResponse? DeserializeResponse(string json) => JsonSerializer.Deserialize(json, ApiJsonContext.Default.ApiResponse);
}
