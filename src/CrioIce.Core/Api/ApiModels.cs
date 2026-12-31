using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace CrioIce.Core.Api;

/// <summary>The commands of the local API. Phase 1 only reads; nothing here changes the PC.</summary>
public static class ApiCommands
{
    public const string Status = "status";
    public const string List = "list";
    public const string Inspect = "inspect";
    public const string Drivers = "drivers";
    public const string Alerts = "alerts";
}

/// <summary>A request: one line of JSON.</summary>
/// <param name="Pid">For "inspect": the process to describe.</param>
public sealed record ApiRequest(string Command, int? Pid = null);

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
    string? LiveEvents = null);

/// <summary>A response: one line of JSON.</summary>
public sealed record ApiResponse(
    bool Ok,
    string? Error = null,
    ServiceStatus? Status = null,
    IReadOnlyList<ProcessRecord>? Processes = null,
    ProcessRecord? Process = null,
    IReadOnlyList<DriverRecord>? Drivers = null,
    IReadOnlyList<Alert>? Alerts = null)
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
