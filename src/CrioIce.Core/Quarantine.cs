using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using CrioIce.Core.Interop;
using Microsoft.Win32.SafeHandles;

namespace CrioIce.Core;

/// <summary>The outcome of something CrioIce was asked to do, and a sentence for the user.</summary>
public sealed record ActionResult(bool Ok, string Message);

/// <summary>A file held in quarantine.</summary>
/// <param name="Id">What to name it by when restoring or deleting it.</param>
public sealed record QuarantinedFile(string Id, string OriginalPath, string Name, string Sha256, long Size, DateTime WhenUtc, string Reason);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(List<QuarantinedFile>))]
internal sealed partial class QuarantineJsonContext : JsonSerializerContext
{
}

/// <summary>
/// Holds files out of harm's way: a quarantined file is taken from its place and kept in
/// CrioIce's folder in a scrambled form that cannot be run, until an administrator restores or
/// deletes it. The service does this with SYSTEM's rights, so it is careful about what it moves:
/// it opens the file itself and never a link, checks that the file is where the path says and
/// that its content is the content that was judged, and deletes through that same open file.
/// </summary>
public sealed class QuarantineStore(string folder)
{
    public const int MaxFiles = 2000;

    private const byte Scramble = 0xA5;
    private static readonly byte[] Magic = "CRIOICE-Q1\n"u8.ToArray();

    private readonly Lock _gate = new();
    private readonly List<QuarantinedFile> _files = [];
    private bool _loaded;

    private string IndexFile => Path.Combine(folder, "index.json");

    public IReadOnlyList<QuarantinedFile> All()
    {
        lock (_gate)
        {
            Load();
            return [.. _files.AsEnumerable().Reverse()];
        }
    }

    /// <summary>Moves a file into quarantine. Nothing must be running from it any more.</summary>
    /// <param name="expectedSha256">The SHA-256 of the content that was judged: a file with other content is not touched.</param>
    public unsafe ActionResult Add(string path, string expectedSha256, string reason, DateTime nowUtc)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        lock (_gate)
        {
            Load();
            if (_files.Count >= MaxFiles)
            {
                return new ActionResult(false, "The quarantine is full. Delete files from it first.");
            }

            string full;
            try
            {
                full = Path.GetFullPath(path);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                return new ActionResult(false, "That is not a usable file path.");
            }

            var name = Path.GetFileName(full);
            nint raw;
            fixed (char* text = full)
            {
                raw = Native.CreateFileW(
                    text, Native.GenericRead | Native.Delete, Native.FileShareRead | Native.FileShareDelete, null, Native.OpenExisting,
                    Native.FileFlagOpenReparsePoint | Native.FileFlagSequentialScan, 0);
            }

            if (raw == Native.InvalidHandleValue)
            {
                return new ActionResult(false, $"Windows could not open {name} (error {Marshal.GetLastPInvokeError()}).");
            }

            using var handle = new SafeFileHandle(raw, ownsHandle: true);
            var attributes = File.GetAttributes(handle);
            if (attributes.HasFlag(FileAttributes.ReparsePoint) || attributes.HasFlag(FileAttributes.Directory))
            {
                return new ActionResult(false, $"{name} is a link or a folder, not a file. CrioIce does not quarantine it.");
            }

            if (!IsAt(handle, full))
            {
                return new ActionResult(false, $"{name} is reached through a link or a mapped drive, so CrioIce cannot be sure which file it would move. Nothing was changed.");
            }

            var id = Guid.NewGuid().ToString("N")[..12];
            var kept = Path.Combine(folder, id + ".q");
            long size;
            try
            {
                Directory.CreateDirectory(folder);
                string sha256;
                using (var target = new FileStream(kept, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    target.Write(Magic);
                    using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    var buffer = new byte[81920];
                    size = 0;
                    int read;
                    while ((read = RandomAccess.Read(handle, buffer, size)) > 0)
                    {
                        hash.AppendData(buffer, 0, read);
                        Flip(buffer.AsSpan(0, read));
                        target.Write(buffer, 0, read);
                        size += read;
                    }

                    sha256 = Convert.ToHexString(hash.GetHashAndReset());
                }

                if (!string.Equals(sha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
                {
                    File.Delete(kept);
                    return new ActionResult(false, $"{name} has changed since CrioIce judged it. Nothing was changed; look at it again.");
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                TryDelete(kept);
                return new ActionResult(false, $"CrioIce could not copy {name} into quarantine: {ex.Message}");
            }

            // Delete through the file that was just read, so it cannot be swapped for another in between.
            // A program that has only just been ended can take a moment to let go of its file.
            var deleted = false;
            var error = 0;
            for (var attempt = 0; attempt < 30 && !deleted; attempt++)
            {
                byte delete = 1;
                deleted = Native.SetFileInformationByHandle(handle.DangerousGetHandle(), Native.FileDispositionInfo, &delete, 1);
                if (!deleted)
                {
                    error = Marshal.GetLastPInvokeError();
                    Thread.Sleep(100);
                }
            }

            if (!deleted)
            {
                TryDelete(kept);
                return new ActionResult(false, $"Windows did not let CrioIce remove {name} (error {error}). It may still be running. Nothing was changed.");
            }

            handle.Dispose();   // the file goes now
            _files.Add(new QuarantinedFile(id, full, name, expectedSha256.ToUpperInvariant(), size, nowUtc, reason));
            Save();
            return new ActionResult(true, $"{name} was moved to quarantine (ID {id}).");
        }
    }

    /// <summary>Puts a quarantined file back where it was. Nothing is overwritten.</summary>
    public ActionResult Restore(string id)
    {
        lock (_gate)
        {
            Load();
            if (_files.FirstOrDefault(f => string.Equals(f.Id, id, StringComparison.OrdinalIgnoreCase)) is not { } item)
            {
                return new ActionResult(false, $"Nothing in quarantine has the ID {id}.");
            }

            var kept = Path.Combine(folder, item.Id + ".q");
            if (File.Exists(item.OriginalPath) || Directory.Exists(item.OriginalPath))
            {
                return new ActionResult(false, $"There is already something at {item.OriginalPath}. Move it away first.");
            }

            var created = false;
            try
            {
                using (var source = new FileStream(kept, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (var target = new FileStream(item.OriginalPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    created = true;
                    if (!IsAt(target.SafeFileHandle, item.OriginalPath))
                    {
                        throw new IOException("Its folder is now a link to another place.");
                    }

                    var magic = new byte[Magic.Length];
                    source.ReadExactly(magic);
                    if (!magic.AsSpan().SequenceEqual(Magic))
                    {
                        throw new IOException("The quarantined copy is damaged.");
                    }

                    using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    var buffer = new byte[81920];
                    int read;
                    while ((read = source.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        Flip(buffer.AsSpan(0, read));
                        hash.AppendData(buffer, 0, read);
                        target.Write(buffer, 0, read);
                    }

                    if (!string.Equals(Convert.ToHexString(hash.GetHashAndReset()), item.Sha256, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new IOException("The quarantined copy is damaged.");
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
            {
                if (created)
                {
                    TryDelete(item.OriginalPath);
                }

                return new ActionResult(false, $"{item.Name} could not be restored: {ex.Message} It stays in quarantine.");
            }

            TryDelete(kept);
            _files.Remove(item);
            Save();
            return new ActionResult(true, $"{item.Name} was restored to {item.OriginalPath}.");
        }
    }

    /// <summary>Deletes a quarantined file for good.</summary>
    public ActionResult Delete(string id)
    {
        lock (_gate)
        {
            Load();
            if (_files.FirstOrDefault(f => string.Equals(f.Id, id, StringComparison.OrdinalIgnoreCase)) is not { } item)
            {
                return new ActionResult(false, $"Nothing in quarantine has the ID {id}.");
            }

            try
            {
                File.Delete(Path.Combine(folder, item.Id + ".q"));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return new ActionResult(false, $"{item.Name} could not be deleted from quarantine: {ex.Message}");
            }

            _files.Remove(item);
            Save();
            return new ActionResult(true, $"{item.Name} was deleted from quarantine for good.");
        }
    }

    private static void Flip(Span<byte> bytes)
    {
        for (var i = 0; i < bytes.Length; i++)
        {
            bytes[i] ^= Scramble;
        }
    }

    /// <summary>
    /// Whether the open file really is at this path: Windows' own name for the open file must be
    /// the path (short 8.3 names written out), so a folder that is a link to another place is caught.
    /// </summary>
    private static unsafe bool IsAt(SafeFileHandle handle, string fullPath)
    {
        const int Length = 4096;
        var actual = new char[Length];
        var wanted = new char[Length];
        uint actualLength;
        uint wantedLength;
        fixed (char* a = actual)
        fixed (char* w = wanted)
        fixed (char* path = fullPath)
        {
            actualLength = Native.GetFinalPathNameByHandleW(handle.DangerousGetHandle(), a, Length, 0);
            wantedLength = Native.GetLongPathNameW(path, w, Length);
        }

        if (actualLength is 0 or >= Length || wantedLength is 0 or >= Length)
        {
            return false;
        }

        var final = new string(actual, 0, (int)actualLength);
        if (final.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            final = final[4..];
        }

        return string.Equals(final, new string(wanted, 0, (int)wantedLength), StringComparison.OrdinalIgnoreCase);
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    private void Load()
    {
        if (_loaded)
        {
            return;
        }

        _loaded = true;
        try
        {
            var info = new FileInfo(IndexFile);
            if (!info.Exists || info.Length > 16 * 1024 * 1024)
            {
                return;
            }

            using var stream = File.OpenRead(IndexFile);
            foreach (var item in (JsonSerializer.Deserialize(stream, QuarantineJsonContext.Default.ListQuarantinedFile) ?? []).Take(MaxFiles))
            {
                // An ID is only ever 12 hexadecimal digits: nothing in the index can name a file outside the folder.
                if (item is { Id.Length: 12, OriginalPath: not null, Name: not null, Sha256: not null } && item.Id.All(char.IsAsciiHexDigit))
                {
                    _files.Add(item);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
        }
    }

    private void Save()
    {
        try
        {
            var fresh = IndexFile + ".new";
            File.WriteAllBytes(fresh, JsonSerializer.SerializeToUtf8Bytes(_files, QuarantineJsonContext.Default.ListQuarantinedFile));
            File.Move(fresh, IndexFile, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }
}
