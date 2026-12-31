using System.Runtime.InteropServices;
using CrioIce.Core.Interop;

namespace CrioIce.Core;

/// <summary>How an attempt to end a process came out.</summary>
public enum TerminationOutcome
{
    /// <summary>The process was ended.</summary>
    Ended,

    /// <summary>CrioIce will not end this process (Windows needs it, or it protects the PC).</summary>
    Refused,

    /// <summary>The process had already ended.</summary>
    Gone,

    /// <summary>The process ID now belongs to a different process: nothing was ended.</summary>
    Replaced,

    /// <summary>Windows did not allow it: the process belongs to another account or runs with more rights.</summary>
    AccessDenied,

    /// <summary>It failed for another reason.</summary>
    Failed,
}

/// <summary>The outcome, and a sentence for the user.</summary>
public sealed record TerminationResult(TerminationOutcome Outcome, string Message)
{
    public bool Ended => Outcome == TerminationOutcome.Ended;
}

/// <summary>
/// Decides which processes CrioIce will never end, whoever asks: ending them would crash or lock
/// the PC, or switch its protection off. Pure logic, unit-tested. A program that only borrows a
/// protected name (a fake svchost.exe in a user's folder) is not protected.
/// </summary>
public static class TerminationGuard
{
    /// <summary>Windows programs that Windows cannot run without.</summary>
    private static readonly HashSet<string> Critical = new(StringComparer.OrdinalIgnoreCase)
    {
        "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe",
        "svchost.exe", "fontdrvhost.exe", "ntoskrnl.exe",
    };

    /// <summary>Microsoft Defender's processes.</summary>
    private static readonly HashSet<string> Defender = new(StringComparer.OrdinalIgnoreCase)
    {
        "MsMpEng.exe", "NisSrv.exe", "MpDefenderCoreService.exe", "SecurityHealthService.exe",
    };

    /// <summary>CrioSoft's own services: stopped through Windows' Services, not by ending the process.</summary>
    private static readonly HashSet<string> OwnServices = new(StringComparer.OrdinalIgnoreCase)
    {
        "crioice-svc.exe", "criofire-svc.exe",
    };

    /// <summary>Why this process must not be ended, or null when ending it is allowed.</summary>
    /// <param name="ownPid">The process asking: it does not end itself.</param>
    public static string? Refusal(ProcessRecord process, int ownPid)
    {
        ArgumentNullException.ThrowIfNull(process);
        if (process.Pid == ownPid)
        {
            return "This is CrioIce itself. Close it the usual way.";
        }

        if (process.Pid is 0 or 4 || (string.IsNullOrEmpty(process.Path) && WindowsNames.IsKernelProcess(process.Pid, process.Name)))
        {
            return "This is part of the Windows kernel and cannot be ended.";
        }

        var genuineWindows = process.Verdict == Verdict.System && process.Location == LocationClass.Windows;
        if (genuineWindows && Critical.Contains(process.Name))
        {
            return $"Windows needs {process.Name} to keep running. Ending it would crash or lock this PC.";
        }

        var microsoftSigned = process.Signature is { IsValid: true } signature
            && (TrustedPublishers.IsMicrosoft(signature.Signer) || TrustedPublishers.IsMicrosoft(signature.Organization));
        if (microsoftSigned && Defender.Contains(process.Name))
        {
            return "This is Microsoft Defender, which protects this PC. CrioIce does not end it.";
        }

        if (OwnServices.Contains(process.Name) && process.Verdict is not (Verdict.Suspicious or Verdict.Malicious))
        {
            return "This is a CrioSoft protection service. Stop it from Windows' Services if you need to.";
        }

        return null;
    }
}

/// <summary>Ends a process. An interface so the app's logic can be tested without ending anything.</summary>
public interface IProcessTerminator
{
    TerminationResult Terminate(ProcessRecord process);
}

/// <summary>
/// Ends a process with the rights of whoever runs CrioIce: Windows decides whether that is
/// allowed, exactly as it would in Task Manager. Before ending anything it checks the guard, and
/// that the process ID still belongs to the process that was shown (Windows reuses IDs).
/// </summary>
public sealed class ProcessTerminator : IProcessTerminator
{
    private const int ErrorAccessDenied = 5;
    private const int ErrorInvalidParameter = 87;
    private const uint StillActive = 259;

    public unsafe TerminationResult Terminate(ProcessRecord process)
    {
        ArgumentNullException.ThrowIfNull(process);
        if (TerminationGuard.Refusal(process, Environment.ProcessId) is { } refusal)
        {
            return new TerminationResult(TerminationOutcome.Refused, refusal);
        }

        if (process.StartUtc is not { } expectedStart)
        {
            return new TerminationResult(
                TerminationOutcome.Refused,
                "CrioIce could not read this process, so it cannot be sure which process it would end. Run CrioIce as administrator to inspect it first.");
        }

        var handle = Native.OpenProcess(Native.ProcessTerminate | Native.ProcessQueryLimitedInformation, inherit: false, (uint)process.Pid);
        if (handle == 0)
        {
            return Marshal.GetLastPInvokeError() switch
            {
                ErrorInvalidParameter => new TerminationResult(TerminationOutcome.Gone, $"{process.Name} has already ended."),
                ErrorAccessDenied => Denied(process),
                var error => new TerminationResult(TerminationOutcome.Failed, $"Windows could not open {process.Name} (error {error})."),
            };
        }

        try
        {
            long creation, exit, kernel, user;
            if (!Native.GetProcessTimes(handle, &creation, &exit, &kernel, &user) || creation != expectedStart.ToFileTimeUtc())
            {
                return new TerminationResult(
                    TerminationOutcome.Replaced,
                    $"{process.Name} has already ended, and its process ID {process.Pid} now belongs to another process. Nothing was ended.");
            }

            // A process that has ended stays openable while anyone still holds a handle to it.
            uint exitCode;
            if (Native.GetExitCodeProcess(handle, &exitCode) && exitCode != StillActive)
            {
                return new TerminationResult(TerminationOutcome.Gone, $"{process.Name} has already ended.");
            }

            if (Native.TerminateProcess(handle, 1))
            {
                return new TerminationResult(TerminationOutcome.Ended, $"{process.Name} (PID {process.Pid}) was ended.");
            }

            var failed = Marshal.GetLastPInvokeError();
            return failed == ErrorAccessDenied
                ? Denied(process)
                : new TerminationResult(TerminationOutcome.Failed, $"Windows could not end {process.Name} (error {failed}).");
        }
        finally
        {
            Native.CloseHandle(handle);
        }
    }

    private static TerminationResult Denied(ProcessRecord process) => new(
        TerminationOutcome.AccessDenied,
        $"Windows did not allow ending {process.Name}: it belongs to another account, runs with more rights, or is protected. Start CrioIce as administrator and try again.");
}
