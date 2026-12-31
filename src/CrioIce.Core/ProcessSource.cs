using System.Security.Principal;
using CrioIce.Core.Interop;

namespace CrioIce.Core;

/// <summary>A process's Windows integrity level.</summary>
public enum IntegrityLevel
{
    Unknown,
    Untrusted,
    Low,
    Medium,
    MediumPlus,
    High,
    System,
    Protected,
}

/// <summary>
/// A running process as Windows reports it, before CrioIce judges anything. Fields are null when
/// Windows would not say (the reader lacks the rights, or the process has no program file).
/// </summary>
public sealed record RawProcess(
    int Pid,
    int ParentPid,
    string Name,
    string? Path = null,
    string? CommandLine = null,
    string? UserSid = null,
    string? User = null,
    int? SessionId = null,
    IntegrityLevel Integrity = IntegrityLevel.Unknown,
    bool? Elevated = null,
    DateTime? StartUtc = null);

/// <summary>Lists the running processes. An interface so the logic can be tested without real ones.</summary>
public interface IProcessSource
{
    IReadOnlyList<RawProcess> Snapshot();
}

/// <summary>
/// Reads the running processes from Windows with a Toolhelp snapshot, then asks each process for
/// its program path, command line, account and rights. Only "limited information" access is
/// requested, which the service (LocalSystem) gets for almost every process and which never lets
/// CrioIce read or change another process's memory.
/// </summary>
public sealed class WindowsProcessSource : IProcessSource
{
    private readonly Lock _gate = new();
    private readonly char[] _path = new char[32768];
    private readonly byte[] _commandLine = new byte[66 * 1024];   // a UNICODE_STRING holds at most 65,535 bytes
    private readonly Dictionary<string, string?> _accounts = new(StringComparer.Ordinal);

    public IReadOnlyList<RawProcess> Snapshot()
    {
        lock (_gate)
        {
            return Read();
        }
    }

    /// <summary>
    /// One process by its ID, read now: for a process that just started and is not in a snapshot
    /// yet. Null when it has already ended or cannot be opened.
    /// </summary>
    public unsafe RawProcess? Describe(int pid)
    {
        if (pid <= 4)
        {
            return null;
        }

        lock (_gate)
        {
            uint parent = 0;
            var process = Native.OpenProcess(Native.ProcessQueryLimitedInformation, inherit: false, (uint)pid);
            if (process == 0)
            {
                return null;
            }

            try
            {
                var basic = stackalloc nuint[6];
                uint returned;
                if (Native.NtQueryInformationProcess(process, Native.ProcessBasicInformation, basic, (uint)(6 * sizeof(nuint)), &returned) >= 0)
                {
                    parent = (uint)basic[5];
                }
            }
            finally
            {
                Native.CloseHandle(process);
            }

            var raw = Describe((uint)pid, parent, string.Empty);
            if (raw.StartUtc is null)
            {
                return null;   // gone between the two looks
            }

            var cut = raw.Path?.LastIndexOf('\\') ?? -1;
            return raw with { Name = raw.Path is null ? $"PID {pid}" : raw.Path[(cut + 1)..] };
        }
    }

    /// <summary>The integrity level for the last part (RID) of an integrity SID such as S-1-16-12288.</summary>
    public static IntegrityLevel IntegrityOf(int rid) => rid switch
    {
        < 0x1000 => IntegrityLevel.Untrusted,
        < 0x2000 => IntegrityLevel.Low,
        < 0x2100 => IntegrityLevel.Medium,
        < 0x3000 => IntegrityLevel.MediumPlus,
        < 0x4000 => IntegrityLevel.High,
        < 0x5000 => IntegrityLevel.System,
        _ => IntegrityLevel.Protected,
    };

    private unsafe List<RawProcess> Read()
    {
        var list = new List<RawProcess>(256);
        var snapshot = Native.CreateToolhelp32Snapshot(Native.Th32csSnapProcess, 0);
        if (snapshot == Native.InvalidHandleValue)
        {
            return list;
        }

        try
        {
            var entry = new Native.PROCESSENTRY32W { dwSize = (uint)sizeof(Native.PROCESSENTRY32W) };
            if (!Native.Process32FirstW(snapshot, &entry))
            {
                return list;
            }

            do
            {
                var name = new string(entry.szExeFile);
                list.Add(Describe(entry.th32ProcessID, entry.th32ParentProcessID, name));
            }
            while (Native.Process32NextW(snapshot, &entry));
        }
        finally
        {
            Native.CloseHandle(snapshot);
        }

        return list;
    }

    private unsafe RawProcess Describe(uint pid, uint parentPid, string name)
    {
        int? session = null;
        uint sessionId;
        if (Native.ProcessIdToSessionId(pid, &sessionId))
        {
            session = (int)sessionId;
        }

        var bare = new RawProcess((int)pid, (int)parentPid, name, SessionId: session);
        if (pid == 0)
        {
            return bare;   // the idle process: nothing to open
        }

        var process = Native.OpenProcess(Native.ProcessQueryLimitedInformation, inherit: false, pid);
        if (process == 0)
        {
            return bare;
        }

        try
        {
            DateTime? start = null;
            long creation, exit, kernel, user;
            if (Native.GetProcessTimes(process, &creation, &exit, &kernel, &user) && creation > 0)
            {
                start = DateTime.FromFileTimeUtc(creation);
            }

            ReadToken(process, out var sid, out var integrity, out var elevated);
            return bare with
            {
                Path = ImagePath(process),
                CommandLine = CommandLine(process),
                UserSid = sid,
                User = sid is null ? null : AccountName(sid),
                Integrity = integrity,
                Elevated = elevated,
                StartUtc = start,
            };
        }
        finally
        {
            Native.CloseHandle(process);
        }
    }

    private unsafe string? ImagePath(nint process)
    {
        fixed (char* buffer = _path)
        {
            var length = (uint)_path.Length;
            return Native.QueryFullProcessImageNameW(process, 0, buffer, &length) && length > 0
                ? new string(buffer, 0, (int)length)
                : null;
        }
    }

    private unsafe string? CommandLine(nint process)
    {
        fixed (byte* buffer = _commandLine)
        {
            uint returned;
            var status = Native.NtQueryInformationProcess(
                process, Native.ProcessCommandLineInformation, buffer, (uint)_commandLine.Length, &returned);
            if (status < 0)
            {
                return null;
            }

            var text = (Native.UNICODE_STRING*)buffer;
            if (text->Buffer is null || text->Length == 0)
            {
                return null;
            }

            // Windows points Buffer into the memory it was given; refuse anything else.
            var first = (byte*)text->Buffer;
            if (first < buffer || first + text->Length > buffer + _commandLine.Length)
            {
                return null;
            }

            return new string(text->Buffer, 0, text->Length / sizeof(char));
        }
    }

    private static unsafe void ReadToken(nint process, out string? sid, out IntegrityLevel integrity, out bool? elevated)
    {
        sid = null;
        integrity = IntegrityLevel.Unknown;
        elevated = null;

        nint token;
        if (!Native.OpenProcessToken(process, Native.TokenQuery, &token))
        {
            return;
        }

        try
        {
            // TOKEN_USER and TOKEN_MANDATORY_LABEL both begin with a pointer to a SID.
            var buffer = stackalloc byte[256];
            uint returned;
            if (Native.GetTokenInformation(token, Native.TokenUser, buffer, 256, &returned))
            {
                sid = SidAt(buffer)?.Value;
            }

            if (Native.GetTokenInformation(token, Native.TokenIntegrityLevel, buffer, 256, &returned))
            {
                var label = SidAt(buffer)?.Value;
                if (label is not null && int.TryParse(label.AsSpan(label.LastIndexOf('-') + 1), out var rid))
                {
                    integrity = IntegrityOf(rid);
                }
            }

            uint isElevated;
            if (Native.GetTokenInformation(token, Native.TokenElevation, &isElevated, sizeof(uint), &returned))
            {
                elevated = isElevated != 0;
            }
        }
        finally
        {
            Native.CloseHandle(token);
        }
    }

    private static unsafe SecurityIdentifier? SidAt(byte* tokenInformation)
    {
        var pointer = *(nint*)tokenInformation;
        if (pointer == 0)
        {
            return null;
        }

        try
        {
            return new SecurityIdentifier(pointer);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    /// <summary>"DOMAIN\name" for a SID. Looked up once per SID: the lookup can ask a domain controller.</summary>
    private string? AccountName(string sid)
    {
        if (_accounts.TryGetValue(sid, out var known))
        {
            return known;
        }

        string? name;
        try
        {
            name = new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value;
        }
        catch (Exception ex) when (ex is IdentityNotMappedException or SystemException)
        {
            name = null;
        }

        _accounts[sid] = name;
        return name;
    }
}
