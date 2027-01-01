using System.Runtime.InteropServices;
using CrioIce.Core.Interop;

namespace CrioIce.Core;

/// <summary>How much CrioIce does by itself when it alerts.</summary>
public enum ResponseMode
{
    /// <summary>Alert only. Programs an administrator blocked are still ended.</summary>
    Monitor,

    /// <summary>Quarantine known malware; suspend a process at a high risk score until someone decides.</summary>
    Balanced,

    /// <summary>End and quarantine at a high risk score; suspend anything suspicious.</summary>
    Strict,
}

/// <summary>What CrioIce does about a process by itself.</summary>
public enum ResponseAction
{
    None,

    /// <summary>Freeze it: it keeps its memory and windows but runs nothing until it is resumed.</summary>
    Suspend,

    /// <summary>End the process; its file stays.</summary>
    End,

    /// <summary>End every process running the file and move the file to quarantine.</summary>
    Quarantine,
}

/// <summary>Decides the automatic response. Pure logic, unit-tested.</summary>
public static class ResponsePolicy
{
    public static ResponseMode? ParseMode(string? text) => text?.Trim().ToLowerInvariant() switch
    {
        "monitor" => ResponseMode.Monitor,
        "balanced" => ResponseMode.Balanced,
        "strict" => ResponseMode.Strict,
        _ => null,
    };

    /// <summary>What the program file itself was judged, before rules and decisions.</summary>
    public static Verdict? FileVerdictOf(ProcessRecord process)
    {
        ArgumentNullException.ThrowIfNull(process);
        return process.FileVerdict ?? process.Verdict;
    }

    public static ResponseAction Decide(ProcessRecord process, ResponseMode mode)
    {
        ArgumentNullException.ThrowIfNull(process);
        if (process.Verdict is not (Verdict.Suspicious or Verdict.Malicious))
        {
            return ResponseAction.None;
        }

        // An administrator's block is an instruction, not a guess: it holds in every mode.
        if (process.Reasons.Any(r => r.Code == ReasonCodes.BlockedHere))
        {
            return ResponseAction.End;
        }

        if (mode == ResponseMode.Monitor)
        {
            return ResponseAction.None;
        }

        // A Windows or trusted program that was asked to do something bad is stopped; its file is never taken away.
        var fileIsVouchedFor = Classification.IsSafeSource(FileVerdictOf(process));
        var remove = fileIsVouchedFor ? ResponseAction.End : ResponseAction.Quarantine;
        var knownMalware = process.Reasons.Any(r => r.Code == ReasonCodes.KnownMalware);
        if (mode == ResponseMode.Balanced)
        {
            return knownMalware ? ResponseAction.Quarantine
                : process.Verdict == Verdict.Malicious || process.Risk >= Heuristics.HighAt ? ResponseAction.Suspend
                : ResponseAction.None;
        }

        return knownMalware ? ResponseAction.Quarantine
            : process.Verdict == Verdict.Malicious || process.Risk >= Heuristics.HighAt ? remove
            : ResponseAction.Suspend;
    }
}

/// <summary>Acts on a running process. An interface so the logic around it is tested without touching any.</summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1716:Identifiers should not match keywords", Justification = "Named after the commands people type: resume, end.")]
public interface IProcessControl
{
    ActionResult Suspend(ProcessRecord process);

    ActionResult Resume(ProcessRecord process);

    ActionResult End(ProcessRecord process);
}

/// <summary>
/// Suspends, resumes and ends processes with the rights of whoever runs CrioIce. Before anything
/// it checks the guard (<see cref="TerminationGuard"/>: Windows' critical programs, Defender and
/// CrioSoft's services are never touched) and that the process ID still belongs to the process meant.
/// </summary>
public sealed class WindowsProcessControl(IProcessTerminator terminator) : IProcessControl
{
    private const int ErrorAccessDenied = 5;
    private const int ErrorInvalidParameter = 87;
    private const uint StillActive = 259;

    public ActionResult Suspend(ProcessRecord process) => Change(process, suspend: true);

    public ActionResult Resume(ProcessRecord process) => Change(process, suspend: false);

    public ActionResult End(ProcessRecord process)
    {
        var result = terminator.Terminate(process);
        return new ActionResult(result.Ended || result.Outcome == TerminationOutcome.Gone, result.Message);
    }

    private static unsafe ActionResult Change(ProcessRecord process, bool suspend)
    {
        ArgumentNullException.ThrowIfNull(process);
        var verb = suspend ? "suspend" : "resume";
        if (suspend && TerminationGuard.Refusal(process, Environment.ProcessId) is { } refusal)
        {
            return new ActionResult(false, refusal);
        }

        if (process.StartUtc is not { } expectedStart)
        {
            return new ActionResult(false, $"CrioIce could not read this process, so it cannot be sure which process it would {verb}.");
        }

        var handle = Native.OpenProcess(Native.ProcessSuspendResume | Native.ProcessQueryLimitedInformation, inherit: false, (uint)process.Pid);
        if (handle == 0)
        {
            return new ActionResult(false, Marshal.GetLastPInvokeError() switch
            {
                ErrorInvalidParameter => $"{process.Name} has already ended.",
                ErrorAccessDenied => $"Windows did not allow CrioIce to {verb} {process.Name}: it is protected or runs with more rights.",
                var error => $"Windows could not open {process.Name} (error {error}).",
            });
        }

        try
        {
            long creation, exit, kernel, user;
            if (!Native.GetProcessTimes(handle, &creation, &exit, &kernel, &user) || creation != expectedStart.ToFileTimeUtc())
            {
                return new ActionResult(false, $"{process.Name} has already ended, and its process ID {process.Pid} now belongs to another process. Nothing was changed.");
            }

            uint exitCode;
            if (Native.GetExitCodeProcess(handle, &exitCode) && exitCode != StillActive)
            {
                return new ActionResult(false, $"{process.Name} has already ended.");
            }

            var status = suspend ? Native.NtSuspendProcess(handle) : Native.NtResumeProcess(handle);
            return status >= 0
                ? new ActionResult(true, suspend
                    ? $"{process.Name} (PID {process.Pid}) was suspended. It runs nothing until it is resumed or ended."
                    : $"{process.Name} (PID {process.Pid}) was resumed.")
                : new ActionResult(false, $"Windows could not {verb} {process.Name} (status 0x{status:X8}).");
        }
        finally
        {
            Native.CloseHandle(handle);
        }
    }
}

/// <summary>
/// Carries out response actions: the ones an administrator asks for through the API, and the
/// automatic ones the <see cref="ResponsePolicy"/> decides when an alert is raised.
/// </summary>
/// <param name="quarantine">Null when the quarantine folder could not be secured: files are then left in place.</param>
public sealed class Responder(InventoryStore store, IProcessControl control, QuarantineStore? quarantine, DecisionStore decisions, AlertStore alerts)
{
    private readonly Lock _gate = new();
    private readonly HashSet<string> _held = new(StringComparer.Ordinal);

    /// <summary>How much is done automatically.</summary>
    public ResponseMode Mode { get; set; } = ResponseMode.Monitor;

    public DecisionStore Decisions => decisions;

    public QuarantineStore? Quarantine => quarantine;

    /// <summary>The processes CrioIce suspended that are still waiting for a decision.</summary>
    public IReadOnlyList<ProcessRecord> Held()
    {
        lock (_gate)
        {
            return [.. store.Current.Processes.Where(p => _held.Contains(p.Key))];
        }
    }

    /// <summary>Called after each pass: forgets suspended processes that have ended.</summary>
    public void Forget(Inventory inventory)
    {
        ArgumentNullException.ThrowIfNull(inventory);
        lock (_gate)
        {
            if (_held.Count > 0)
            {
                _held.IntersectWith(inventory.Processes.Select(p => p.Key));
            }
        }
    }

    /// <summary>
    /// Responds to alerts that were just raised: decides per process, acts, and notes on the alert what was done.
    /// </summary>
    public void Handle(IReadOnlyList<Alert> raised, IEnumerable<ProcessRecord> processes)
    {
        ArgumentNullException.ThrowIfNull(raised);
        ArgumentNullException.ThrowIfNull(processes);
        if (raised.Count == 0)
        {
            return;
        }

        var byKey = processes.ToDictionary(p => p.Key, StringComparer.Ordinal);
        foreach (var alert in raised)
        {
            if (alert.Kind == AlertKind.Process && byKey.TryGetValue(alert.Subject, out var process) && Respond(process) is { } done)
            {
                alerts.SetAction(alert.Id, done);
            }
        }
    }

    /// <summary>The automatic response to one process. Returns what was done in a sentence, or null when nothing was called for.</summary>
    public string? Respond(ProcessRecord process)
    {
        ArgumentNullException.ThrowIfNull(process);
        var action = ResponsePolicy.Decide(process, Mode);
        if (action == ResponseAction.Quarantine && quarantine is null)
        {
            action = ResponseAction.End;
        }

        var result = action switch
        {
            ResponseAction.Suspend => Suspend(process),
            ResponseAction.End => End(process),
            ResponseAction.Quarantine => QuarantineFile(process, process.Reasons.Count > 0 ? process.Reasons[0].Text : "Judged malicious."),
            _ => null,
        };
        return result is null ? null : result.Ok ? result.Message : $"CrioIce did not act: {result.Message}";
    }

    public ActionResult Suspend(ProcessRecord process)
    {
        ArgumentNullException.ThrowIfNull(process);
        var result = control.Suspend(process);
        if (result.Ok)
        {
            lock (_gate)
            {
                _held.Add(process.Key);
            }
        }

        return result;
    }

    public ActionResult Resume(ProcessRecord process)
    {
        ArgumentNullException.ThrowIfNull(process);
        var result = control.Resume(process);
        if (result.Ok)
        {
            lock (_gate)
            {
                _held.Remove(process.Key);
            }
        }

        return result;
    }

    public ActionResult End(ProcessRecord process)
    {
        ArgumentNullException.ThrowIfNull(process);
        var result = control.End(process);
        if (result.Ok)
        {
            lock (_gate)
            {
                _held.Remove(process.Key);
            }
        }

        return result;
    }

    /// <summary>Ends every process running this process's file, then moves the file to quarantine.</summary>
    public ActionResult QuarantineFile(ProcessRecord process, string reason)
    {
        ArgumentNullException.ThrowIfNull(process);
        if (quarantine is null)
        {
            return new ActionResult(false, "The quarantine is not available: its folder could not be secured. See the service's log.");
        }

        if (WhyNotRemovable(process) is { } refusal)
        {
            return new ActionResult(false, refusal);
        }

        var path = process.Path!;
        var running = store.Current.Processes
            .Where(p => p.Key != process.Key && string.Equals(p.Path, path, StringComparison.OrdinalIgnoreCase))
            .Prepend(process);
        foreach (var one in running)
        {
            var ended = End(one);
            if (!ended.Ok)
            {
                return new ActionResult(false, $"{ended.Message} The file was left in place.");
            }
        }

        var moved = quarantine.Add(path, process.File!.Sha256!, reason, DateTime.UtcNow);
        return moved.Ok ? new ActionResult(true, $"{process.Name} was ended. {moved.Message}") : moved;
    }

    /// <summary>Records an administrator's decision about this process's file.</summary>
    public ActionResult Decide(ProcessRecord process, DecisionKind kind, string? by)
    {
        ArgumentNullException.ThrowIfNull(process);
        if (process.File?.Sha256 is not { } sha256 || !DecisionStore.IsSha256(sha256))
        {
            return new ActionResult(false, $"CrioIce could not read {process.Name}'s file, so it cannot be listed.");
        }

        if (kind == DecisionKind.Block && WhyNotRemovable(process) is { } refusal)
        {
            return new ActionResult(false, refusal);
        }

        if (kind == DecisionKind.Allow && Classification.IsSafeSource(ResponsePolicy.FileVerdictOf(process)))
        {
            return new ActionResult(false, process.Hits.Count > 0
                ? $"{process.Name} is a trusted program; the alert is about what it was asked to do, not about the file. Allowing the file would switch those checks off for everything it is ever asked to do, so CrioIce does not do that."
                : $"{process.Name} is already from a trusted source. There is nothing to allow.");
        }

        return DecideByHash(sha256, kind, process.Name, process.Path, by);
    }

    /// <summary>Records a decision about a file known only by its SHA-256 (a program that is not running now).</summary>
    public ActionResult DecideByHash(string sha256, DecisionKind kind, string? name, string? path, string? by)
    {
        if (!DecisionStore.IsSha256(sha256))
        {
            return new ActionResult(false, "A SHA-256 is 64 hexadecimal digits.");
        }

        // A hash alone says nothing about what the file is: it must not be a way to block Windows' own programs.
        if (kind == DecisionKind.Block
            && store.Current.Processes.FirstOrDefault(p => string.Equals(p.File?.Sha256, sha256, StringComparison.OrdinalIgnoreCase)) is { } running
            && WhyNotRemovable(running) is { } refusal)
        {
            return new ActionResult(false, refusal);
        }

        var label = name ?? sha256[..12] + "...";
        if (!decisions.Set(new Decision(sha256.ToUpperInvariant(), kind, label, path, DateTime.UtcNow, by)))
        {
            return new ActionResult(false, "The list is full. Remove entries first.");
        }

        return new ActionResult(true, kind == DecisionKind.Allow
            ? $"{label} is now allowed on this PC. CrioIce no longer alerts on this exact file."
            : $"{label} is now blocked on this PC. CrioIce ends it whenever it starts.");
    }

    public ActionResult Unlist(string sha256) =>
        decisions.Remove(sha256)
            ? new ActionResult(true, "The decision was removed. CrioIce judges the file by itself again.")
            : new ActionResult(false, "No decision is recorded for that SHA-256.");

    /// <summary>Why this process's file must never be taken away or blocked, or null when it may be.</summary>
    private static string? WhyNotRemovable(ProcessRecord process)
    {
        if (TerminationGuard.Refusal(process, Environment.ProcessId) is { } refusal)
        {
            return refusal;
        }

        if (string.IsNullOrEmpty(process.Path) || process.File?.Sha256 is null)
        {
            return $"CrioIce could not read {process.Name}'s file.";
        }

        if (Classification.IsSafeSource(ResponsePolicy.FileVerdictOf(process)))
        {
            return $"{process.Name} is part of Windows or comes from a trusted publisher. CrioIce ends such a process when needed but never removes or blocks its file.";
        }

        return null;
    }
}
