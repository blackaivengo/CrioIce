using System.Globalization;
using CrioIce.Core;

namespace CrioIce.Cli;

/// <summary>What the user asked crioice.exe to do.</summary>
public enum CliCommand
{
    Help,
    Version,
    Status,
    List,
    Inspect,
    Drivers,
    Alerts,
    Held,
    Quarantined,
    Decisions,
    Suspend,
    Resume,
    End,
    Quarantine,
    Restore,
    DeleteQuarantined,
    Allow,
    Block,
    Unlist,
}

/// <summary>A parsed command line.</summary>
/// <param name="Local">Inspect this PC directly, with this user's rights, instead of asking the service.</param>
/// <param name="UnsafeOnly">List only processes that are not from a safe source, or only flagged drivers.</param>
/// <param name="Verdict">List only processes with this verdict.</param>
public sealed record CliOptions(
    CliCommand Command,
    bool Json = false,
    bool Local = false,
    bool UnsafeOnly = false,
    Verdict? Verdict = null,
    int? Pid = null,
    string? Error = null,
    string? Id = null,
    string? Sha256 = null);

/// <summary>Parses crioice.exe's arguments. Pure logic, unit-tested.</summary>
public static class CommandLine
{
    public const string Usage = """
        crioice: CrioIce security monitoring, command line

        Usage:
          crioice status                 How the service is doing and the count per verdict
          crioice list                   Every running process with its verdict
          crioice list --unsafe          Only processes that are not from a safe source
          crioice list --verdict <name>  Only one verdict: system, trusted, signed-unknown,
                                         unsigned, suspicious, malicious
          crioice inspect <pid>          Everything known about one process, with the reasons
          crioice drivers                Every running kernel driver
          crioice drivers --flagged      Only drivers that are vulnerable, malicious or not signed
          crioice alerts                 What CrioIce has alerted on, newest first
          crioice held                   Processes CrioIce suspended that wait for a decision
          crioice quarantined            Files in quarantine
          crioice decisions              Programs allowed or blocked on this PC
          crioice version

        Changes (from an administrator prompt; they need the service):
          crioice suspend <pid>          Freeze a process until it is resumed or ended
          crioice resume <pid>
          crioice end <pid>              End a process
          crioice quarantine <pid>       End every process running that file and move the file
                                         to quarantine
          crioice restore <id>           Put a quarantined file back where it was
          crioice delete-quarantined <id>
          crioice allow <pid | sha256>   Never alert on this exact program file
          crioice block <pid | sha256>   End this program whenever it starts
          crioice unlist <sha256>        Remove an allow or block decision

        Options:
          --json    Print JSON, for scripts
          --local   Inspect directly with your own rights instead of asking the service
                    (run elevated to see every process)
        """;

    public static CliOptions Parse(IReadOnlyList<string> args)
    {
        ArgumentNullException.ThrowIfNull(args);
        if (args.Count == 0)
        {
            return new CliOptions(CliCommand.Help);
        }

        CliCommand command;
        switch (args[0].ToLowerInvariant())
        {
            case "help" or "--help" or "-h" or "/?":
                return new CliOptions(CliCommand.Help);
            case "version" or "--version":
                return new CliOptions(CliCommand.Version);
            case "status":
                command = CliCommand.Status;
                break;
            case "list":
                command = CliCommand.List;
                break;
            case "inspect":
                command = CliCommand.Inspect;
                break;
            case "drivers":
                command = CliCommand.Drivers;
                break;
            case "alerts":
                command = CliCommand.Alerts;
                break;
            case "held":
                command = CliCommand.Held;
                break;
            case "quarantined":
                command = CliCommand.Quarantined;
                break;
            case "decisions":
                command = CliCommand.Decisions;
                break;
            case "suspend":
                command = CliCommand.Suspend;
                break;
            case "resume":
                command = CliCommand.Resume;
                break;
            case "end":
                command = CliCommand.End;
                break;
            case "quarantine":
                command = CliCommand.Quarantine;
                break;
            case "restore":
                command = CliCommand.Restore;
                break;
            case "delete-quarantined":
                command = CliCommand.DeleteQuarantined;
                break;
            case "allow":
                command = CliCommand.Allow;
                break;
            case "block":
                command = CliCommand.Block;
                break;
            case "unlist":
                command = CliCommand.Unlist;
                break;
            default:
                return Fail($"Unknown command '{args[0]}'.");
        }

        var options = new CliOptions(command);
        for (var i = 1; i < args.Count; i++)
        {
            var arg = args[i];
            switch (arg.ToLowerInvariant())
            {
                case "--json":
                    options = options with { Json = true };
                    break;
                case "--local":
                    options = options with { Local = true };
                    break;
                case "--flagged" when command == CliCommand.Drivers:
                    options = options with { UnsafeOnly = true };
                    break;
                case "--unsafe" when command == CliCommand.List:
                    options = options with { UnsafeOnly = true };
                    break;
                case "--verdict" when command == CliCommand.List:
                    if (++i >= args.Count || ParseVerdict(args[i]) is not { } verdict)
                    {
                        return Fail("--verdict needs one of: system, trusted, signed-unknown, unsigned, suspicious, malicious.");
                    }

                    options = options with { Verdict = verdict };
                    break;
                default:
                    var hasTarget = options.Pid is not null || options.Id is not null || options.Sha256 is not null;
                    if (!hasTarget && TakesSha256(command) && DecisionStore.IsSha256(arg))
                    {
                        options = options with { Sha256 = arg };
                        break;
                    }

                    if (!hasTarget && TakesPid(command) && int.TryParse(arg, NumberStyles.None, CultureInfo.InvariantCulture, out var pid))
                    {
                        options = options with { Pid = pid };
                        break;
                    }

                    if (!hasTarget && command is CliCommand.Restore or CliCommand.DeleteQuarantined && arg.Length == 12 && arg.All(char.IsAsciiHexDigit))
                    {
                        options = options with { Id = arg };
                        break;
                    }

                    return Fail($"Unexpected argument '{arg}'.");
            }
        }

        if (options.Local && IsChange(command))
        {
            return Fail("Changes go through the service; --local cannot be used with them.");
        }

        var word = args[0].ToLowerInvariant();
        return command switch
        {
            CliCommand.Inspect or CliCommand.Suspend or CliCommand.Resume or CliCommand.End or CliCommand.Quarantine when options.Pid is null
                => Fail($"{word} needs a process ID, for example: crioice {word} 1234"),
            CliCommand.Allow or CliCommand.Block when options.Pid is null && options.Sha256 is null
                => Fail($"{word} needs a process ID or a file's SHA-256 (64 hexadecimal digits)."),
            CliCommand.Unlist when options.Sha256 is null => Fail("unlist needs the file's SHA-256 (see: crioice decisions)."),
            CliCommand.Restore or CliCommand.DeleteQuarantined when options.Id is null
                => Fail($"{word} needs the quarantined file's ID (see: crioice quarantined)."),
            _ => options,
        };
    }

    /// <summary>Whether the command changes something on this PC (and so needs the service and an administrator).</summary>
    public static bool IsChange(CliCommand command) => command >= CliCommand.Suspend;

    private static bool TakesPid(CliCommand command) =>
        command is CliCommand.Inspect or CliCommand.Suspend or CliCommand.Resume or CliCommand.End or CliCommand.Quarantine or CliCommand.Allow or CliCommand.Block;

    private static bool TakesSha256(CliCommand command) => command is CliCommand.Allow or CliCommand.Block or CliCommand.Unlist;

    public static Verdict? ParseVerdict(string text) => text?.ToLowerInvariant() switch
    {
        "system" => Verdict.System,
        "trusted" => Verdict.Trusted,
        "signed-unknown" or "signedunknownpublisher" or "unknown" => Verdict.SignedUnknownPublisher,
        "unsigned" => Verdict.Unsigned,
        "suspicious" => Verdict.Suspicious,
        "malicious" => Verdict.Malicious,
        _ => null,
    };

    /// <summary>The verdict as people read it.</summary>
    public static string Label(Verdict? verdict) => verdict switch
    {
        Verdict.System => "System",
        Verdict.Trusted => "Trusted",
        Verdict.SignedUnknownPublisher => "Signed, unknown publisher",
        Verdict.Unsigned => "Unsigned",
        Verdict.Suspicious => "Suspicious",
        Verdict.Malicious => "Malicious",
        _ => "Not inspected",
    };

    private static CliOptions Fail(string error) => new(CliCommand.Help, Error: error);
}
