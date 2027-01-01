using System.Runtime.InteropServices;

namespace CrioIce.Core.Interop;

/// <summary>
/// The Windows calls CrioIce makes to look at processes. Structs keep their Windows SDK names
/// and layouts (tlhelp32.h, winternl.h); everything is passed by pointer, so nothing is marshalled.
/// </summary>
internal static unsafe partial class Native
{
    public const uint Th32csSnapProcess = 0x00000002;
    public const uint ProcessQueryLimitedInformation = 0x1000;
    public const uint ProcessTerminate = 0x0001;
    public const uint ProcessSuspendResume = 0x0800;

    public const uint GenericRead = 0x80000000;
    public const uint Delete = 0x00010000;
    public const uint FileShareRead = 0x1;
    public const uint FileShareDelete = 0x4;
    public const uint OpenExisting = 3;

    /// <summary>Open the link itself, never what it points to.</summary>
    public const uint FileFlagOpenReparsePoint = 0x00200000;
    public const uint FileFlagSequentialScan = 0x08000000;

    /// <summary>FILE_INFO_BY_HANDLE_CLASS FileDispositionInfo: a BOOLEAN, delete the file when its last handle closes.</summary>
    public const int FileDispositionInfo = 4;
    public const uint TokenQuery = 0x0008;

    /// <summary>TOKEN_INFORMATION_CLASS values.</summary>
    public const int TokenUser = 1;
    public const int TokenElevation = 20;
    public const int TokenIntegrityLevel = 25;

    /// <summary>PROCESSINFOCLASS ProcessCommandLineInformation (Windows 8.1 and later).</summary>
    public const int ProcessCommandLineInformation = 60;

    /// <summary>PROCESSINFOCLASS ProcessBasicInformation: 48 bytes on 64-bit Windows, the parent's ID at offset 40.</summary>
    public const int ProcessBasicInformation = 0;

    public static readonly nint InvalidHandleValue = -1;

    /// <summary>tlhelp32.h PROCESSENTRY32W.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESSENTRY32W
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public nuint th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        public fixed char szExeFile[260];
    }

    /// <summary>winternl.h UNICODE_STRING.</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct UNICODE_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public char* Buffer;
    }

    public const uint ScManagerEnumerateService = 0x0004;
    public const uint ServiceDriver = 0x0000000B;
    public const uint ServiceActive = 0x00000001;
    public const int ErrorMoreData = 234;

    /// <summary>winsvc.h ENUM_SERVICE_STATUS_PROCESSW (with its SERVICE_STATUS_PROCESS written out).</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct ENUM_SERVICE_STATUS_PROCESSW
    {
        public char* lpServiceName;
        public char* lpDisplayName;
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public uint dwProcessId;
        public uint dwServiceFlags;
    }

    [LibraryImport("advapi32.dll", SetLastError = true)]
    public static partial nint OpenSCManagerW(char* machine, char* database, uint access);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool EnumServicesStatusExW(
        nint manager, int infoLevel, uint serviceType, uint serviceState, byte* services, uint size,
        uint* bytesNeeded, uint* servicesReturned, uint* resumeHandle, char* groupName);

    [LibraryImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CloseServiceHandle(nint handle);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    public static partial nint CreateToolhelp32Snapshot(uint flags, uint processId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool Process32FirstW(nint snapshot, PROCESSENTRY32W* entry);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool Process32NextW(nint snapshot, PROCESSENTRY32W* entry);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    public static partial nint OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint processId);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CloseHandle(nint handle);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool TerminateProcess(nint process, uint exitCode);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetExitCodeProcess(nint process, uint* exitCode);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool QueryFullProcessImageNameW(nint process, uint flags, char* name, uint* size);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetProcessTimes(nint process, long* creation, long* exit, long* kernel, long* user);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool ProcessIdToSessionId(uint processId, uint* sessionId);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool OpenProcessToken(nint process, uint access, nint* token);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetTokenInformation(nint token, int informationClass, void* information, uint length, uint* returnLength);

    /// <summary>Returns an NTSTATUS: zero or positive on success. Suspends every thread of the process.</summary>
    [LibraryImport("ntdll.dll")]
    public static partial int NtSuspendProcess(nint process);

    /// <summary>Returns an NTSTATUS: zero or positive on success.</summary>
    [LibraryImport("ntdll.dll")]
    public static partial int NtResumeProcess(nint process);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    public static partial nint CreateFileW(char* name, uint access, uint share, void* security, uint disposition, uint flags, nint template);

    /// <summary>Returns the length written, zero on failure, or the length needed when the buffer is too small.</summary>
    [LibraryImport("kernel32.dll", SetLastError = true)]
    public static partial uint GetFinalPathNameByHandleW(nint file, char* path, uint length, uint flags);

    /// <summary>Returns the length written, zero on failure, or the length needed when the buffer is too small.</summary>
    [LibraryImport("kernel32.dll", SetLastError = true)]
    public static partial uint GetLongPathNameW(char* shortPath, char* longPath, uint length);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool SetFileInformationByHandle(nint file, int informationClass, void* information, uint size);

    /// <summary>Returns an NTSTATUS: zero or positive on success.</summary>
    [LibraryImport("ntdll.dll")]
    public static partial int NtQueryInformationProcess(nint process, int informationClass, void* information, uint length, uint* returnLength);
}
