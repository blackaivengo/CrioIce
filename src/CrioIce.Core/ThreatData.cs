using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace CrioIce.Core;

/// <summary>Where a part of the threat data comes from, and under which license it is passed on.</summary>
public sealed record ThreatSource(string Name, string License, string Url);

/// <summary>What a threat-data package holds.</summary>
/// <param name="Version">Rises with every package; an older package is never loaded over a newer one.</param>
public sealed record ThreatDataInfo(
    long Version,
    DateTime BuiltUtc,
    int MalwareHashes,
    int BadSigners,
    int VulnerableDrivers,
    IReadOnlyList<ThreatSource> Sources);

/// <summary>A hit in the threat data: what the entry is known as.</summary>
public sealed record ThreatMatch(string Label);

/// <summary>Looks files and signers up in the threat data. An interface so the classifier can be tested without a package.</summary>
public interface IThreatLookup
{
    /// <summary>Known malware with this SHA-256 (hex), or null.</summary>
    ThreatMatch? Malware(string? sha256);

    /// <summary>A code-signing certificate (SHA-1 thumbprint, hex) known to sign malware, or null.</summary>
    ThreatMatch? BadSigner(string? thumbprint);

    /// <summary>A driver with this SHA-256 (hex) known to be vulnerable or malicious, or null.</summary>
    ThreatMatch? VulnerableDriver(string? sha256);
}

internal sealed record ThreatHeader(
    long Version,
    DateTime BuiltUtc,
    IReadOnlyList<ThreatSource> Sources,
    IReadOnlyList<string> Labels,
    int MalwareCount,
    int SignerCount,
    int DriverCount);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(ThreatHeader))]
internal sealed partial class ThreatJsonContext : JsonSerializerContext
{
}

/// <summary>
/// One threat-data package, loaded and verified. The file is:
/// a 12-byte magic, a header (length + JSON), three sorted tables (known-malware SHA-256,
/// bad-signer SHA-1 thumbprints, vulnerable-driver SHA-256; each followed by a label number per
/// entry), then an ECDSA P-256 signature over everything before it and the signature's length.
/// Nothing in a package is used before its signature has been checked against CrioSoft's key.
/// </summary>
public sealed class ThreatData : IThreatLookup
{
    internal const int Sha256Bytes = 32;
    internal const int Sha1Bytes = 20;
    internal const int MaxHeaderBytes = 1024 * 1024;

    /// <summary>The largest package that is read (about 14 million fingerprints).</summary>
    public const int MaxPackageBytes = 512 * 1024 * 1024;

    internal static readonly byte[] Magic = "CRIOICE-TD1\n"u8.ToArray();

    private readonly byte[] _data;
    private readonly ThreatHeader _header;
    private readonly int _malware;   // offsets of the three tables in _data
    private readonly int _signers;
    private readonly int _drivers;

    private ThreatData(byte[] data, ThreatHeader header, int malware, int signers, int drivers)
    {
        _data = data;
        _header = header;
        _malware = malware;
        _signers = signers;
        _drivers = drivers;
        Info = new ThreatDataInfo(header.Version, header.BuiltUtc, header.MalwareCount, header.SignerCount, header.DriverCount, header.Sources);
    }

    /// <summary>No threat data: every lookup misses.</summary>
    public static ThreatData Empty { get; } = new([], new ThreatHeader(0, DateTime.MinValue, [], [], 0, 0, 0), 0, 0, 0);

    public ThreatDataInfo Info { get; }

    public bool IsEmpty => _header.Version == 0;

    /// <summary>
    /// Verifies and reads a package. Throws <see cref="InvalidDataException"/> when the signature
    /// is not the publisher's or the contents do not add up.
    /// </summary>
    public static ThreatData Load(byte[] package, ECDsa publisherKey)
    {
        ArgumentNullException.ThrowIfNull(package);
        ArgumentNullException.ThrowIfNull(publisherKey);
        if (package.Length < Magic.Length + 4 + 2 || !package.AsSpan(0, Magic.Length).SequenceEqual(Magic))
        {
            throw new InvalidDataException("Not a CrioIce threat-data package.");
        }

        // The signature comes first: nothing else in the file is trusted until it holds.
        var signatureLength = BinaryPrimitives.ReadUInt16LittleEndian(package.AsSpan(package.Length - 2));
        var bodyLength = package.Length - 2 - signatureLength;
        if (signatureLength == 0 || bodyLength < Magic.Length + 4)
        {
            throw new InvalidDataException("The threat-data package is cut short.");
        }

        if (!publisherKey.VerifyData(package.AsSpan(0, bodyLength), package.AsSpan(bodyLength, signatureLength), HashAlgorithmName.SHA256))
        {
            throw new InvalidDataException("The threat-data package is not signed by CrioSoft, or was changed after signing.");
        }

        var headerLength = BinaryPrimitives.ReadInt32LittleEndian(package.AsSpan(Magic.Length));
        var tables = Magic.Length + 4 + (long)headerLength;
        if (headerLength is <= 0 or > MaxHeaderBytes || tables > bodyLength)
        {
            throw new InvalidDataException("The threat-data package has a bad header.");
        }

        ThreatHeader? header;
        try
        {
            header = JsonSerializer.Deserialize(package.AsSpan(Magic.Length + 4, headerLength), ThreatJsonContext.Default.ThreatHeader);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("The threat-data package has a bad header.", ex);
        }

        if (header is null || header.Version <= 0 || header.Labels is null || header.Sources is null
            || header.MalwareCount < 0 || header.SignerCount < 0 || header.DriverCount < 0)
        {
            throw new InvalidDataException("The threat-data package has a bad header.");
        }

        var malware = tables;
        var signers = malware + ((long)header.MalwareCount * (Sha256Bytes + 2));
        var drivers = signers + ((long)header.SignerCount * (Sha1Bytes + 2));
        var end = drivers + ((long)header.DriverCount * (Sha256Bytes + 2));
        if (end != bodyLength)
        {
            throw new InvalidDataException("The threat-data package's tables do not match its header.");
        }

        return new ThreatData(package, header, (int)malware, (int)signers, (int)drivers);
    }

    public ThreatMatch? Malware(string? sha256) => Find(sha256, _malware, _header.MalwareCount, Sha256Bytes);

    public ThreatMatch? BadSigner(string? thumbprint) => Find(thumbprint, _signers, _header.SignerCount, Sha1Bytes);

    public ThreatMatch? VulnerableDriver(string? sha256) => Find(sha256, _drivers, _header.DriverCount, Sha256Bytes);

    /// <summary>The bytes of a fingerprint written as hex, or null when the text is not one of that length.</summary>
    internal static byte[]? ParseHex(string? text, int bytes)
    {
        if (text is null || text.Length != bytes * 2)
        {
            return null;
        }

        try
        {
            return Convert.FromHexString(text);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private ThreatMatch? Find(string? hex, int table, int count, int keyBytes)
    {
        if (count == 0 || ParseHex(hex, keyBytes) is not { } key)
        {
            return null;
        }

        var keys = _data.AsSpan(table, count * keyBytes);
        int low = 0, high = count - 1;
        while (low <= high)
        {
            var middle = low + ((high - low) / 2);
            var order = keys.Slice(middle * keyBytes, keyBytes).SequenceCompareTo(key);
            if (order == 0)
            {
                var label = BinaryPrimitives.ReadUInt16LittleEndian(_data.AsSpan(table + (count * keyBytes) + (middle * 2)));
                return new ThreatMatch(label < _header.Labels.Count ? _header.Labels[label] : string.Empty);
            }

            if (order < 0)
            {
                low = middle + 1;
            }
            else
            {
                high = middle - 1;
            }
        }

        return null;
    }
}

/// <summary>
/// Builds and signs a threat-data package. Used by CrioSoft's build of the package (the
/// crioice-data tool) with the private key, which never leaves CrioSoft; PCs only verify.
/// </summary>
public sealed class ThreatDataBuilder
{
    private readonly Dictionary<string, string> _malware = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _signers = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _drivers = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<ThreatSource> _sources = [];

    public int MalwareCount => _malware.Count;

    public int SignerCount => _signers.Count;

    public int DriverCount => _drivers.Count;

    /// <summary>Adds known malware by SHA-256 (hex). False when the text is not a SHA-256.</summary>
    public bool AddMalware(string sha256, string label) => Add(_malware, sha256, label, ThreatData.Sha256Bytes);

    /// <summary>Adds a certificate known to sign malware, by SHA-1 thumbprint (hex).</summary>
    public bool AddBadSigner(string thumbprint, string label) => Add(_signers, thumbprint, label, ThreatData.Sha1Bytes);

    /// <summary>Adds a vulnerable or malicious driver by SHA-256 (hex).</summary>
    public bool AddVulnerableDriver(string sha256, string label) => Add(_drivers, sha256, label, ThreatData.Sha256Bytes);

    public void AddSource(ThreatSource source)
    {
        ArgumentNullException.ThrowIfNull(source);
        _sources.Add(source);
    }

    /// <summary>
    /// Reads a list file: one entry per line, "fingerprint label words", with blank lines and
    /// lines starting with # ignored. Returns the lines that were not understood.
    /// </summary>
    public static IReadOnlyList<string> ReadList(TextReader reader, Func<string, string, bool> add)
    {
        ArgumentNullException.ThrowIfNull(reader);
        ArgumentNullException.ThrowIfNull(add);
        var rejected = new List<string>();
        while (reader.ReadLine() is { } raw)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }

            var space = line.IndexOfAny([' ', '\t', ',']);
            var key = space < 0 ? line : line[..space];
            var label = space < 0 ? string.Empty : line[(space + 1)..].Trim();
            if (!add(key, label))
            {
                rejected.Add(raw);
            }
        }

        return rejected;
    }

    /// <summary>The signed package.</summary>
    /// <param name="version">Must be higher than the last published package's.</param>
    public byte[] Build(long version, DateTime builtUtc, ECDsa privateKey)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(version);
        ArgumentNullException.ThrowIfNull(privateKey);

        var labels = new List<string> { string.Empty };
        var labelNumbers = new Dictionary<string, ushort>(StringComparer.Ordinal) { [string.Empty] = 0 };
        ushort LabelNumber(string label)
        {
            if (labelNumbers.TryGetValue(label, out var known))
            {
                return known;
            }

            if (labels.Count > ushort.MaxValue)
            {
                return 0;   // out of label numbers: the entry stays, without its name
            }

            labels.Add(label);
            return labelNumbers[label] = (ushort)(labels.Count - 1);
        }

        var malware = Table(_malware, LabelNumber);
        var signers = Table(_signers, LabelNumber);
        var drivers = Table(_drivers, LabelNumber);
        var header = JsonSerializer.SerializeToUtf8Bytes(
            new ThreatHeader(version, builtUtc.ToUniversalTime(), _sources, labels, _malware.Count, _signers.Count, _drivers.Count),
            ThreatJsonContext.Default.ThreatHeader);
        if (header.Length > ThreatData.MaxHeaderBytes)
        {
            throw new InvalidOperationException("Too many different labels or sources for one package.");
        }

        using var body = new MemoryStream();
        body.Write(ThreatData.Magic);
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(length, header.Length);
        body.Write(length);
        body.Write(header);
        body.Write(malware);
        body.Write(signers);
        body.Write(drivers);

        var signature = privateKey.SignData(body.GetBuffer().AsSpan(0, (int)body.Length), HashAlgorithmName.SHA256);
        body.Write(signature);
        BinaryPrimitives.WriteUInt16LittleEndian(length, (ushort)signature.Length);
        body.Write(length[..2]);
        return body.ToArray();
    }

    private static bool Add(Dictionary<string, string> table, string hex, string label, int bytes)
    {
        if (ThreatData.ParseHex(hex?.Trim(), bytes) is null)
        {
            return false;
        }

        table.TryAdd(hex!.Trim().ToUpperInvariant(), Clean(label));   // the first name given to a fingerprint stays
        return true;
    }

    /// <summary>Labels are shown to users: printable, on one line, and short.</summary>
    private static string Clean(string? label)
    {
        if (string.IsNullOrWhiteSpace(label))
        {
            return string.Empty;
        }

        var text = new StringBuilder();
        foreach (var c in label.Trim())
        {
            if (text.Length >= 80)
            {
                break;
            }

            text.Append(char.IsControl(c) ? ' ' : c);
        }

        return text.ToString();
    }

    /// <summary>The sorted fingerprints, then one label number for each, in the same order.</summary>
    private static byte[] Table(Dictionary<string, string> entries, Func<string, ushort> labelNumber)
    {
        var sorted = entries.Select(e => (Key: Convert.FromHexString(e.Key), e.Value)).ToList();
        sorted.Sort((a, b) => a.Key.AsSpan().SequenceCompareTo(b.Key));
        if (sorted.Count == 0)
        {
            return [];
        }

        var keyBytes = sorted[0].Key.Length;
        var table = new byte[sorted.Count * (keyBytes + 2)];
        for (var i = 0; i < sorted.Count; i++)
        {
            sorted[i].Key.CopyTo(table, i * keyBytes);
            BinaryPrimitives.WriteUInt16LittleEndian(table.AsSpan((sorted.Count * keyBytes) + (i * 2)), labelNumber(sorted[i].Value));
        }

        return table;
    }
}

/// <summary>CrioSoft's public key for threat data, compiled into CrioIce.</summary>
public static class ThreatDataKey
{
    /// <summary>
    /// The key packages must be signed with, or null while this build carries no key (then no
    /// package is accepted at all). The caller disposes it.
    /// </summary>
    public static ECDsa? Publisher()
    {
        using var stream = typeof(ThreatDataKey).Assembly.GetManifestResourceStream("ThreatDataPublicKey.pem");
        if (stream is null)
        {
            return null;
        }

        using var reader = new StreamReader(stream);
        return FromPem(reader.ReadToEnd());
    }

    /// <summary>A public key from PEM text, or null when the text holds none.</summary>
    public static ECDsa? FromPem(string pem)
    {
        if (string.IsNullOrWhiteSpace(pem) || !pem.Contains("-----BEGIN PUBLIC KEY-----", StringComparison.Ordinal))
        {
            return null;
        }

        var key = ECDsa.Create();
        try
        {
            key.ImportFromPem(pem);
            return key;
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException)
        {
            key.Dispose();
            return null;
        }
    }
}

/// <summary>
/// The threat data in use. Loads a package file after verifying it, never goes back to an older
/// version (so a stale package cannot be slipped in to hide newer entries), and hands the
/// classifier whatever is current while a newer package is being loaded.
/// </summary>
public sealed class ThreatDataStore(ECDsa? publisherKey) : IThreatLookup
{
    private ThreatData _current = ThreatData.Empty;
    private long _highest;

    /// <summary>The usual place of the package: %ProgramData%\CrioIce\threat-data.bin.</summary>
    public static string DefaultFile { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "CrioIce", "threat-data.bin");

    public ThreatData Current => Volatile.Read(ref _current);

    /// <summary>What happened at the last load, in a sentence.</summary>
    public string State { get; private set; } = "No threat data loaded.";

    /// <summary>Loads the package at <paramref name="path"/> if it is valid and not older than what is loaded.</summary>
    /// <param name="highWaterFile">
    /// Remembers the highest version ever loaded, so the rule against going back survives a restart.
    /// </param>
    public bool TryLoad(string path, string? highWaterFile = null)
    {
        if (publisherKey is null)
        {
            State = "This build of CrioIce carries no threat-data key, so no package is accepted.";
            return false;
        }

        try
        {
            var file = new FileInfo(path);
            if (!file.Exists)
            {
                State = "No threat data installed.";
                return false;
            }

            if (file.Length > ThreatData.MaxPackageBytes)
            {
                State = "The threat-data package is too large.";
                return false;
            }

            var data = ThreatData.Load(File.ReadAllBytes(path), publisherKey);
            var highest = Math.Max(_highest, ReadHighWater(highWaterFile));
            if (data.Info.Version < highest)
            {
                State = $"The threat-data package (version {data.Info.Version}) is older than one loaded before (version {highest}) and was refused.";
                return false;
            }

            Volatile.Write(ref _current, data);
            _highest = data.Info.Version;
            WriteHighWater(highWaterFile, data.Info.Version);
            State = $"Threat data version {data.Info.Version} loaded.";
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            State = ex is InvalidDataException ? ex.Message : "The threat-data package could not be read.";
            return false;
        }
    }

    public ThreatMatch? Malware(string? sha256) => Current.Malware(sha256);

    public ThreatMatch? BadSigner(string? thumbprint) => Current.BadSigner(thumbprint);

    public ThreatMatch? VulnerableDriver(string? sha256) => Current.VulnerableDriver(sha256);

    private static long ReadHighWater(string? file)
    {
        try
        {
            return file is not null && File.Exists(file)
                && long.TryParse(File.ReadAllText(file).Trim(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var version)
                ? version
                : 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return 0;
        }
    }

    private static void WriteHighWater(string? file, long version)
    {
        if (file is null)
        {
            return;
        }

        try
        {
            File.WriteAllText(file, version.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Without the note the rule still holds until the next restart.
        }
    }
}
