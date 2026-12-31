using System.Globalization;

namespace CrioIce.Core;

/// <summary>The kind of place a program file is in. What matters is who can write there.</summary>
public enum LocationClass
{
    Unknown,

    /// <summary>The Windows folder: only Windows itself changes it.</summary>
    Windows,

    /// <summary>Program Files: only administrators and installers write here.</summary>
    ProgramFiles,

    /// <summary>A Microsoft Store package (Program Files\WindowsApps).</summary>
    StoreApp,

    /// <summary>ProgramData: shared by all users, often writable by them.</summary>
    ProgramData,

    /// <summary>Somewhere in a user's profile.</summary>
    UserProfile,

    /// <summary>A Downloads folder.</summary>
    Downloads,

    /// <summary>A temporary folder.</summary>
    Temp,

    /// <summary>A removable drive.</summary>
    Removable,

    /// <summary>A network share or mapped drive.</summary>
    Network,

    /// <summary>Anywhere else on a fixed drive.</summary>
    Other,
}

/// <summary>The folders locations are judged against. A record so tests can use made-up folders.</summary>
public sealed record KnownFolders(string Windows, string ProgramFiles, string ProgramFilesX86, string ProgramData, string UsersRoot)
{
    /// <summary>This PC's folders. Works for the service too, whose own "user profile" is inside the Windows folder.</summary>
    public static KnownFolders Current()
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var publicFolder = Environment.GetEnvironmentVariable("PUBLIC");
        var users = string.IsNullOrEmpty(publicFolder) ? null : Path.GetDirectoryName(publicFolder);
        if (string.IsNullOrEmpty(users))
        {
            users = Path.Combine(Path.GetPathRoot(windows) ?? @"C:\", "Users");
        }

        return new KnownFolders(
            windows,
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            users);
    }
}

/// <summary>Works out the kind of place a path is in. Pure logic apart from the drive-type lookup, which can be replaced.</summary>
public sealed class LocationClassifier(KnownFolders folders, Func<string, DriveType>? driveType = null)
{
    private readonly Func<string, DriveType> _driveType = driveType ?? DriveTypeOf;

    public KnownFolders Folders { get; } = folders;

    public LocationClass Classify(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return LocationClass.Unknown;
        }

        if (path.StartsWith(@"\\", StringComparison.Ordinal) && !path.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return LocationClass.Network;
        }

        if (Under(path, Folders.Windows))
        {
            return Under(path, Path.Combine(Folders.Windows, "Temp")) ? LocationClass.Temp : LocationClass.Windows;
        }

        if (Under(path, Path.Combine(Folders.ProgramFiles, "WindowsApps")))
        {
            return LocationClass.StoreApp;
        }

        if (Under(path, Folders.ProgramFiles) || Under(path, Folders.ProgramFilesX86))
        {
            return LocationClass.ProgramFiles;
        }

        if (Under(path, Folders.UsersRoot))
        {
            if (path.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase))
            {
                return LocationClass.Temp;
            }

            return path.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase) ? LocationClass.Downloads : LocationClass.UserProfile;
        }

        if (Under(path, Folders.ProgramData))
        {
            return LocationClass.ProgramData;
        }

        return _driveType(path) switch
        {
            DriveType.Removable or DriveType.CDRom => LocationClass.Removable,
            DriveType.Network => LocationClass.Network,
            _ => LocationClass.Other,
        };
    }

    /// <summary>True for places where only Windows, administrators or the Store put files.</summary>
    public static bool IsProtected(LocationClass location) =>
        location is LocationClass.Windows or LocationClass.ProgramFiles or LocationClass.StoreApp;

    public static bool Under(string path, string folder)
    {
        if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(folder))
        {
            return false;
        }

        var prefix = folder.TrimEnd('\\', '/') + '\\';
        return path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }

    private static DriveType DriveTypeOf(string path)
    {
        try
        {
            var root = Path.GetPathRoot(path);
            return string.IsNullOrEmpty(root) ? DriveType.Unknown : new DriveInfo(root).DriveType;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            return DriveType.Unknown;
        }
    }
}

/// <summary>
/// The "Mark of the Web": what Windows recorded when a browser or mail program saved the file
/// (the Zone.Identifier stream beside the file's contents).
/// </summary>
/// <param name="ZoneId">0 this PC, 1 intranet, 2 trusted sites, 3 internet, 4 restricted sites.</param>
public sealed record ZoneInfo(int ZoneId, string? HostUrl = null, string? ReferrerUrl = null)
{
    public bool FromInternet => ZoneId >= 3;

    /// <summary>Reads the text of a Zone.Identifier stream; null when it names no zone.</summary>
    public static ZoneInfo? Parse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        int? zone = null;
        string? host = null, referrer = null;
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            var equals = line.IndexOf('=', StringComparison.Ordinal);
            if (equals <= 0)
            {
                continue;
            }

            var name = line[..equals].Trim();
            var value = line[(equals + 1)..].Trim();
            if (name.Equals("ZoneId", StringComparison.OrdinalIgnoreCase)
                && int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var id))
            {
                zone = id;
            }
            else if (name.Equals("HostUrl", StringComparison.OrdinalIgnoreCase))
            {
                host = Limit(value);
            }
            else if (name.Equals("ReferrerUrl", StringComparison.OrdinalIgnoreCase))
            {
                referrer = Limit(value);
            }
        }

        return zone is { } found ? new ZoneInfo(found, host, referrer) : null;
    }

    /// <summary>The file's mark, or null when it has none (or the drive cannot hold one).</summary>
    public static ZoneInfo? Read(string path)
    {
        try
        {
            using var stream = new FileStream(path + ":Zone.Identifier", FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var buffer = new byte[4096];   // the stream is written by other programs: read a bounded amount
            var read = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            return Parse(System.Text.Encoding.UTF8.GetString(buffer, 0, read));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            return null;
        }
    }

    private static string? Limit(string value) =>
        value.Length == 0 ? null : value.Length <= 2048 ? value : value[..2048];
}
