using System.Globalization;
using System.Security.Cryptography;
using CrioIce.Core;

// crioice-data: CrioSoft's tool for threat-data packages. It is not shipped to users.
//   keygen  makes the key pair once; the private key stays offline, the public key goes into the build
//   build   turns the list files of a folder into one signed package
//   info    verifies a package and says what it holds
// Exit codes: 0 fine, 1 failed, 2 wrong usage.
const string Usage = """
    crioice-data: builds and checks CrioIce threat-data packages

    Usage:
      crioice-data keygen --private <file> --public <file>
          Makes a new signing key pair. Keep the private file offline and backed up;
          put the public file at src/CrioIce.Core/ThreatDataPublicKey.pem and rebuild CrioIce.

      crioice-data build --in <folder> --key <private file> --out <package> [--version <number>]
          Reads malware-sha256.txt, bad-signers.txt, vulnerable-drivers.txt and sources.txt
          from the folder and writes the signed package. The version defaults to the current
          UTC date and time (yyyyMMddHHmm) and must rise with every published package.

      crioice-data import-loldrivers --in <drivers.json> --out <vulnerable-drivers.txt>
          Rewrites the vulnerable-driver list from LOLDrivers' published data
          (https://www.loldrivers.io/api/drivers.json, Apache License 2.0).

      crioice-data info --in <package> [--key <public file>]
          Verifies the package (with the key built into this tool unless one is given)
          and prints its version, date, sources and counts.
    """;

if (args.Length == 0)
{
    Console.WriteLine(Usage);
    return 0;
}

var options = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
for (var i = 1; i < args.Length; i += 2)
{
    if (!args[i].StartsWith("--", StringComparison.Ordinal) || i + 1 >= args.Length)
    {
        return Fail($"Unexpected argument '{args[i]}'.", usage: true);
    }

    options[args[i][2..]] = args[i + 1];
}

try
{
    return args[0].ToLowerInvariant() switch
    {
        "keygen" => KeyGen(),
        "build" => Build(),
        "info" => Info(),
        "import-loldrivers" => ImportLolDrivers(),
        _ => Fail($"Unknown command '{args[0]}'.", usage: true),
    };
}
catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or InvalidDataException or FormatException or System.Text.Json.JsonException)
{
    return Fail(ex.Message);
}

int KeyGen()
{
    if (!options.TryGetValue("private", out var privateFile) || !options.TryGetValue("public", out var publicFile))
    {
        return Fail("keygen needs --private and --public.", usage: true);
    }

    if (File.Exists(privateFile))
    {
        return Fail($"{privateFile} already exists. A private key is never overwritten: losing it means every PC needs a new build.");
    }

    using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    File.WriteAllText(privateFile, key.ExportPkcs8PrivateKeyPem() + Environment.NewLine);
    File.WriteAllText(publicFile, key.ExportSubjectPublicKeyInfoPem() + Environment.NewLine);
    Console.WriteLine($"Private key: {Path.GetFullPath(privateFile)}  (keep it offline and backed up; never commit it)");
    Console.WriteLine($"Public key:  {Path.GetFullPath(publicFile)}");
    return 0;
}

int Build()
{
    if (!options.TryGetValue("in", out var folder) || !options.TryGetValue("key", out var keyFile) || !options.TryGetValue("out", out var output))
    {
        return Fail("build needs --in, --key and --out.", usage: true);
    }

    var version = long.Parse(DateTime.UtcNow.ToString("yyyyMMddHHmm", CultureInfo.InvariantCulture), CultureInfo.InvariantCulture);
    if (options.TryGetValue("version", out var given) && (!long.TryParse(given, NumberStyles.None, CultureInfo.InvariantCulture, out version) || version <= 0))
    {
        return Fail("--version must be a positive whole number.", usage: true);
    }

    var builder = new ThreatDataBuilder();
    var rejected = 0;
    rejected += ReadList(folder, "malware-sha256.txt", builder.AddMalware);
    rejected += ReadList(folder, "bad-signers.txt", builder.AddBadSigner);
    rejected += ReadList(folder, "vulnerable-drivers.txt", builder.AddVulnerableDriver);
    if (rejected > 0)
    {
        return Fail($"{rejected} line(s) were not understood. Nothing was written.");
    }

    var sources = Path.Combine(folder, "sources.txt");
    if (File.Exists(sources))
    {
        foreach (var line in File.ReadLines(sources).Select(l => l.Trim()).Where(l => l.Length > 0 && l[0] != '#'))
        {
            var parts = line.Split('|', StringSplitOptions.TrimEntries);
            if (parts.Length != 3)
            {
                return Fail($"sources.txt: expected \"name | license | url\", got: {line}");
            }

            builder.AddSource(new ThreatSource(parts[0], parts[1], parts[2]));
        }
    }

    using var key = ECDsa.Create();
    key.ImportFromPem(File.ReadAllText(keyFile));
    var package = builder.Build(version, DateTime.UtcNow, key);

    // Read it back with the public half before calling it done.
    using var check = ECDsa.Create(key.ExportParameters(includePrivateParameters: false));
    Print(ThreatData.Load(package, check).Info);
    File.WriteAllBytes(output, package);
    Console.WriteLine($"Written: {Path.GetFullPath(output)} ({package.Length:N0} bytes)");
    return 0;
}

int Info()
{
    if (!options.TryGetValue("in", out var input))
    {
        return Fail("info needs --in.", usage: true);
    }

    using var key = options.TryGetValue("key", out var keyFile) ? ThreatDataKey.FromPem(File.ReadAllText(keyFile)) : ThreatDataKey.Publisher();
    if (key is null)
    {
        return Fail("No public key: give one with --key, or build this tool after putting the key at src/CrioIce.Core/ThreatDataPublicKey.pem.");
    }

    Print(ThreatData.Load(File.ReadAllBytes(input), key).Info);
    Console.WriteLine("The signature is valid.");
    return 0;
}

int ImportLolDrivers()
{
    if (!options.TryGetValue("in", out var input) || !options.TryGetValue("out", out var output))
    {
        return Fail("import-loldrivers needs --in and --out.", usage: true);
    }

    using var stream = File.OpenRead(input);
    var entries = LolDrivers.Read(stream);
    if (entries.Count < 100)
    {
        return Fail($"Only {entries.Count} drivers were found in {input}: that does not look like LOLDrivers' data. Nothing was written.");
    }

    using (var writer = new StreamWriter(output))
    {
        writer.NewLine = "\n";
        writer.WriteLine("# Vulnerable or malicious drivers, by SHA-256. Format: <sha256> <name>");
        writer.WriteLine("#");
        writer.WriteLine("# From LOLDrivers (https://www.loldrivers.io, https://github.com/magicsword-io/LOLDrivers),");
        writer.WriteLine($"# Apache License 2.0, imported {DateTime.UtcNow:yyyy-MM-dd}. Refresh with: crioice-data import-loldrivers");
        writer.WriteLine("# A name starting with \"Malicious driver\" is malware; \"Vulnerable driver\" is a legitimate driver with a flaw attackers abuse.");
        writer.WriteLine();
        foreach (var (hash, label) in entries.OrderBy(e => e.Key, StringComparer.Ordinal))
        {
            writer.WriteLine($"{hash} {label}");
        }
    }

    Console.WriteLine($"Written: {Path.GetFullPath(output)} ({entries.Count:N0} drivers, {entries.Count(e => e.Value.StartsWith(DriverInventory.MaliciousPrefix, StringComparison.Ordinal)):N0} of them malicious)");
    return 0;
}

static int ReadList(string folder, string name, Func<string, string, bool> add)
{
    var file = Path.Combine(folder, name);
    if (!File.Exists(file))
    {
        return 0;
    }

    using var reader = new StreamReader(file);
    var rejected = ThreatDataBuilder.ReadList(reader, add);
    foreach (var line in rejected.Take(10))
    {
        Console.Error.WriteLine($"{name}: not understood: {line}");
    }

    return rejected.Count;
}

static void Print(ThreatDataInfo info)
{
    Console.WriteLine($"Version:            {info.Version}");
    Console.WriteLine($"Built (UTC):        {info.BuiltUtc:yyyy-MM-dd HH:mm}");
    Console.WriteLine($"Known malware:      {info.MalwareHashes:N0}");
    Console.WriteLine($"Bad signers:        {info.BadSigners:N0}");
    Console.WriteLine($"Vulnerable drivers: {info.VulnerableDrivers:N0}");
    foreach (var source in info.Sources)
    {
        Console.WriteLine($"Source:             {source.Name} ({source.License}) {source.Url}");
    }
}

int Fail(string message, bool usage = false)
{
    Console.Error.WriteLine(message);
    if (usage)
    {
        Console.Error.WriteLine();
        Console.Error.WriteLine(Usage);
    }

    return usage ? 2 : 1;
}
