using System.Diagnostics;
using System.Security.Cryptography;

namespace CrioIce.Core;

/// <summary>What is known about a program file on disk.</summary>
/// <param name="Sha256">SHA-256 of the file, hex; null when the file could not be read.</param>
public sealed record FileFacts(
    string Path,
    bool Exists,
    long Size = 0,
    DateTime? LastWriteUtc = null,
    DateTime? CreatedUtc = null,
    string? Sha256 = null,
    string? Company = null,
    string? Product = null,
    string? FileVersion = null,
    string? OriginalFileName = null,
    string? Description = null)
{
    public static FileFacts Missing(string path) => new(path, Exists: false);
}

/// <summary>Everything CrioIce reads from one program file.</summary>
public sealed record FileReport(FileFacts File, SignatureInfo Signature, ZoneInfo? Zone);

/// <summary>Inspects program files. An interface so the logic can be tested without real files.</summary>
public interface IFileInspector
{
    FileReport Inspect(string path);
}

/// <summary>
/// Reads a file's fingerprint, version details, signature and origin. Many processes share one
/// file (svchost.exe, a browser's helpers), and files rarely change, so a report is kept until
/// the file's size or modification time changes.
/// </summary>
public sealed class FileInspector(ISignatureReader signatures, int maxCached = 4096) : IFileInspector
{
    private readonly Lock _gate = new();
    private readonly Dictionary<string, FileReport> _cache = new(StringComparer.OrdinalIgnoreCase);

    public FileReport Inspect(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);

        FileInfo file;
        try
        {
            file = new FileInfo(path);
            if (!file.Exists)
            {
                return new FileReport(FileFacts.Missing(path), SignatureInfo.NotSigned, null);
            }
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return new FileReport(FileFacts.Missing(path), SignatureInfo.NotSigned, null);
        }

        lock (_gate)
        {
            if (_cache.TryGetValue(path, out var known)
                && known.File.Size == file.Length
                && known.File.LastWriteUtc == file.LastWriteTimeUtc)
            {
                return known;
            }
        }

        var report = new FileReport(ReadFacts(file), ReadSignature(path), ZoneInfo.Read(path));
        lock (_gate)
        {
            if (_cache.Count >= maxCached)
            {
                _cache.Clear();   // simple and rare: everything still running is read again on the next pass
            }

            _cache[path] = report;
        }

        return report;
    }

    private SignatureInfo ReadSignature(string path)
    {
        try
        {
            return signatures.Describe(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
        {
            return new SignatureInfo(SignatureState.Invalid);
        }
    }

    private static FileFacts ReadFacts(FileInfo file)
    {
        string? hash = null;
        try
        {
            using var stream = new FileStream(
                file.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan);
            hash = Convert.ToHexString(SHA256.HashData(stream));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Locked or protected: the file exists, but its contents stay unknown.
        }

        string? company = null, product = null, version = null, original = null, description = null;
        try
        {
            var info = FileVersionInfo.GetVersionInfo(file.FullName);
            company = Clean(info.CompanyName);
            product = Clean(info.ProductName);
            version = Clean(info.FileVersion);
            original = Clean(info.OriginalFilename);
            description = Clean(info.FileDescription);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // No readable version resource.
        }

        return new FileFacts(
            file.FullName, Exists: true, file.Length, file.LastWriteTimeUtc, file.CreationTimeUtc,
            hash, company, product, version, original, description);
    }

    /// <summary>Version texts come from the file, which may be hostile: trimmed, bounded, no control characters.</summary>
    private static string? Clean(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var text = new string(value.Where(c => !char.IsControl(c)).Take(256).ToArray()).Trim();
        return text.Length == 0 ? null : text;
    }
}
