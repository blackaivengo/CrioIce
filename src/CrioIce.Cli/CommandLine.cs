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
    string? Error = null);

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
          crioice version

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
                    if (command == CliCommand.Inspect && options.Pid is null
                        && int.TryParse(arg, NumberStyles.None, CultureInfo.InvariantCulture, out var pid))
                    {
                        options = options with { Pid = pid };
                        break;
                    }

                    return Fail($"Unexpected argument '{arg}'.");
            }
        }

        return command == CliCommand.Inspect && options.Pid is null
            ? Fail("inspect needs a process ID, for example: crioice inspect 1234")
            : options;
    }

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
