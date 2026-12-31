using System.Text.Json;

namespace CrioIce.Core;

/// <summary>
/// Reads LOLDrivers' published list (https://www.loldrivers.io/api/drivers.json, Apache License
/// 2.0): an array of drivers, each with a Category ("vulnerable driver" or "malicious") and its
/// KnownVulnerableSamples, each with a SHA256 and file names. Used by CrioSoft's data tool only.
/// </summary>
public static class LolDrivers
{
    /// <summary>SHA-256 (lower-case hex) to label, for every sample that has a SHA-256.</summary>
    public static IReadOnlyDictionary<string, string> Read(Stream json)
    {
        ArgumentNullException.ThrowIfNull(json);
        var entries = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        using var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 64 });
        if (document.RootElement.ValueKind != JsonValueKind.Array)
        {
            throw new InvalidDataException("LOLDrivers data is expected to be a list of drivers.");
        }

        foreach (var driver in document.RootElement.EnumerateArray())
        {
            if (driver.ValueKind != JsonValueKind.Object
                || !driver.TryGetProperty("KnownVulnerableSamples", out var samples) || samples.ValueKind != JsonValueKind.Array)
            {
                continue;
            }

            var malicious = Text(driver, "Category").Contains("malicious", StringComparison.OrdinalIgnoreCase);
            var kind = malicious ? DriverInventory.MaliciousPrefix : "Vulnerable driver";
            var tag = driver.TryGetProperty("Tags", out var tags) && tags.ValueKind == JsonValueKind.Array && tags.GetArrayLength() > 0
                && tags[0].ValueKind == JsonValueKind.String ? tags[0].GetString() ?? string.Empty : string.Empty;
            foreach (var sample in samples.EnumerateArray())
            {
                if (sample.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                var hash = Text(sample, "SHA256").Trim().ToLowerInvariant();
                if (ThreatData.ParseHex(hash, ThreatData.Sha256Bytes) is null)
                {
                    continue;
                }

                var name = Text(sample, "OriginalFilename") is { Length: > 0 } original ? original
                    : Text(sample, "Filename") is { Length: > 0 } file ? file
                    : tag;
                name = string.Concat(name.Where(c => c is >= ' ' and <= '~').Take(60)).Trim();
                entries.TryAdd(hash, name.Length > 0 ? $"{kind}: {name}" : kind);
            }
        }

        return entries;
    }

    private static string Text(JsonElement element, string property) =>
        element.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() ?? string.Empty : string.Empty;
}
