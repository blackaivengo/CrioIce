using System.Runtime.InteropServices;
using CrioIce.Core.Interop;
using Microsoft.Win32;

namespace CrioIce.Core;

/// <summary>A running kernel driver as Windows lists it.</summary>
/// <param name="ImagePath">The driver file as its service entry names it; see <see cref="DriverPaths"/>.</param>
public sealed record RawDriver(string Name, string? DisplayName, string? ImagePath);

/// <summary>Lists the running kernel drivers. An interface so the logic can be tested without real ones.</summary>
public interface IDriverSource
{
    IReadOnlyList<RawDriver> Running();
}

/// <summary>What CrioIce found about a driver.</summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1711:Identifiers should not have incorrect suffix", Justification = "A driver is flagged or not; the name is part of the API's JSON.")]
public enum DriverFlag
{
    /// <summary>Nothing against it.</summary>
    None,

    /// <summary>It has no valid signature.</summary>
    NotSigned,

    /// <summary>A legitimate driver with a known flaw that attackers load to get into the kernel.</summary>
    Vulnerable,

    /// <summary>Known malware.</summary>
    Malicious,
}

/// <summary>A running kernel driver with its file, signature and finding.</summary>
public sealed record DriverRecord(
    string Name,
    string? DisplayName,
    string? Path,
    FileFacts? File,
    SignatureInfo? Signature,
    DriverFlag Flag,
    string? Finding);

/// <summary>Turns the path a driver's service entry gives into an ordinary path. Pure logic, unit-tested.</summary>
public static class DriverPaths
{
    /// <summary>
    /// Service entries name driver files in several ways: "\SystemRoot\System32\drivers\x.sys",
    /// "System32\drivers\x.sys" (relative to the Windows folder), "\??\C:\folder\x.sys", a plain
    /// path, or nothing at all (then the file is System32\drivers\name.sys).
    /// </summary>
    public static string Normalize(string name, string? imagePath, string windowsFolder)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentException.ThrowIfNullOrEmpty(windowsFolder);
        var windows = windowsFolder.TrimEnd('\\');
        var path = imagePath?.Trim().Trim('"') ?? string.Empty;
        if (path.Length == 0)
        {
            return $@"{windows}\System32\drivers\{name}.sys";
        }

        if (path.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            path = path[4..];
        }

        if (path.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
        {
            return $@"{windows}\{path[12..]}";
        }

        if (path.StartsWith("%SystemRoot%", StringComparison.OrdinalIgnoreCase))
        {
            return windows + path[12..];
        }

        if (path.Length >= 3 && path[1] == ':' && path[2] == '\\')
        {
            return path;
        }

        if (path.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return path;   // a network path: unusual for a driver, and judged as it is
        }

        // "\Windows\System32\..." is relative to the system drive; anything else to the Windows folder.
        return path.StartsWith('\\') ? windows[..2] + path : $@"{windows}\{path}";
    }
}

/// <summary>
/// Reads the running kernel and file-system drivers from the Service Control Manager, and each
/// one's file from its service entry in the registry. Every signed-in user may read both.
/// A driver loaded without a service entry (rare, and itself suspicious) is not seen this way;
/// a kernel driver of CrioIce's own could see those, and is not part of this version.
/// </summary>
public sealed class WindowsDriverSource : IDriverSource
{
    public unsafe IReadOnlyList<RawDriver> Running()
    {
        var drivers = new List<RawDriver>(256);
        var manager = Native.OpenSCManagerW(null, null, Native.ScManagerEnumerateService);
        if (manager == 0)
        {
            return drivers;
        }

        try
        {
            var buffer = new byte[256 * 1024];   // the most Windows returns in one call
            uint resume = 0;
            fixed (byte* services = buffer)
            {
                while (true)
                {
                    uint needed, returned;
                    var done = Native.EnumServicesStatusExW(
                        manager, 0, Native.ServiceDriver, Native.ServiceActive, services, (uint)buffer.Length,
                        &needed, &returned, &resume, null);
                    if (!done && Marshal.GetLastPInvokeError() != Native.ErrorMoreData)
                    {
                        break;
                    }

                    var entries = (Native.ENUM_SERVICE_STATUS_PROCESSW*)services;
                    for (var i = 0; i < returned; i++)
                    {
                        var name = new string(entries[i].lpServiceName);
                        var display = entries[i].lpDisplayName is null ? null : new string(entries[i].lpDisplayName);
                        drivers.Add(new RawDriver(name, display, ImagePath(name)));
                    }

                    if (done)
                    {
                        break;
                    }
                }
            }
        }
        finally
        {
            Native.CloseServiceHandle(manager);
        }

        return drivers;
    }

    private static string? ImagePath(string service)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{service}");
            return key?.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            return null;
        }
    }
}

/// <summary>Builds the list of running drivers with what CrioIce found about each.</summary>
public sealed class DriverInventory(IDriverSource source, IFileInspector files, IThreatLookup? threats, string windowsFolder)
{
    /// <summary>Entries of the vulnerable-driver list whose name starts with this are malware, not merely flawed.</summary>
    public const string MaliciousPrefix = "Malicious driver";

    public IReadOnlyList<DriverRecord> Build()
    {
        var records = new List<DriverRecord>();
        foreach (var driver in source.Running())
        {
            records.Add(Describe(driver));
        }

        return records;
    }

    public DriverRecord Describe(RawDriver driver)
    {
        ArgumentNullException.ThrowIfNull(driver);
        var path = DriverPaths.Normalize(driver.Name, driver.ImagePath, windowsFolder);
        var report = files.Inspect(path);
        if (!report.File.Exists)
        {
            // Most likely a path this code did not understand: say nothing rather than raise a false alarm.
            return new DriverRecord(driver.Name, driver.DisplayName, path, report.File, null, DriverFlag.None, null);
        }

        var (flag, finding) = Judge(report);
        return new DriverRecord(driver.Name, driver.DisplayName, path, report.File, report.Signature, flag, finding);
    }

    private (DriverFlag Flag, string? Finding) Judge(FileReport report)
    {
        if (threats?.VulnerableDriver(report.File.Sha256) is { } listed)
        {
            return listed.Label.StartsWith(MaliciousPrefix, StringComparison.OrdinalIgnoreCase)
                ? (DriverFlag.Malicious, $"Known malicious driver ({listed.Label}).")
                : (DriverFlag.Vulnerable, $"Known vulnerable driver ({listed.Label}). Attackers load drivers like this to get into the Windows kernel; update or remove the software it belongs to.");
        }

        if (threats?.Malware(report.File.Sha256) is { } malware)
        {
            return (DriverFlag.Malicious, malware.Label.Length > 0 ? $"Known malware: {malware.Label}." : "Known malware.");
        }

        if (threats?.BadSigner(report.Signature.Thumbprint) is { } signer)
        {
            return (DriverFlag.Malicious, signer.Label.Length > 0 ? $"Signed with a certificate known to sign malware: {signer.Label}." : "Signed with a certificate known to sign malware.");
        }

        return report.Signature.IsValid
            ? (DriverFlag.None, null)
            : (DriverFlag.NotSigned, "The driver file has no valid signature. Windows normally refuses such drivers.");
    }
}
