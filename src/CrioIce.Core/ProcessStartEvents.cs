using System.Buffers.Binary;

namespace CrioIce.Core;

/// <summary>
/// Tells when a process starts, as it happens, through a real-time event tracing session on the
/// Microsoft-Windows-Kernel-Process provider (event 1, "process start"). A program that runs for
/// a second (a command that deletes backups, a script that downloads something) is gone before
/// the next pass over the running processes; this is how CrioIce still sees it. Needs
/// administrator or SYSTEM rights. Only the new process's ID is taken from the event: everything
/// else is read from the process itself, the same way as for every other process.
/// </summary>
public sealed class ProcessStartEvents : IDisposable
{
    public const string SessionName = "CrioIce-Process";

    private static readonly Guid KernelProcessProvider = new("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716");
    private const ulong ProcessKeyword = 0x10;   // WINEVENT_KEYWORD_PROCESS: starts and stops, not threads or image loads
    private const ushort ProcessStart = 1;

    private readonly RealTimeTrace _trace;

    public ProcessStartEvents() =>
        _trace = new RealTimeTrace(SessionName, "CrioIce process starts", KernelProcessProvider, OnEvent, keywords: ProcessKeyword);

    /// <summary>Raised on the tracing thread with the ID of each process that starts. Keep the handler short.</summary>
    public event Action<int>? Started;

    /// <summary>Starts the session and its reading thread. Throws <see cref="IOException"/> if Windows refuses.</summary>
    public void Start() => _trace.Start();

    public void Dispose() => _trace.Dispose();

    /// <summary>The new process's ID from a process-start event's data: its first field in every version of the event.</summary>
    public static int? ParseProcessStart(ReadOnlySpan<byte> data) =>
        data.Length >= 4 && BinaryPrimitives.ReadUInt32LittleEndian(data) is > 4 and <= int.MaxValue and var pid ? (int)pid : null;

    private void OnEvent(ushort id, ReadOnlySpan<byte> data)
    {
        if (id == ProcessStart && ParseProcessStart(data) is { } pid)
        {
            Started?.Invoke(pid);
        }
    }
}
