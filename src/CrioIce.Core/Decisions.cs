using System.Text.Json;
using System.Text.Json.Serialization;

namespace CrioIce.Core;

/// <summary>What an administrator decided about a program file on this PC.</summary>
public enum DecisionKind
{
    /// <summary>Do not judge it suspicious or malicious, and do not alert on it.</summary>
    Allow,

    /// <summary>Treat it as malicious: CrioIce ends it whenever it starts.</summary>
    Block,
}

/// <summary>A decision about one exact file, identified by its SHA-256: a changed file is a different file.</summary>
/// <param name="By">The account (SID) that decided.</param>
public sealed record Decision(string Sha256, DecisionKind Kind, string Name, string? Path, DateTime MadeUtc, string? By = null);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, UseStringEnumConverter = true, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(List<Decision>))]
internal sealed partial class DecisionJsonContext : JsonSerializerContext
{
}

/// <summary>
/// The allow and block lists of this PC, kept in a file when one is given. At most
/// <see cref="MaxDecisions"/> entries; a damaged file means starting empty, never failing.
/// </summary>
public sealed class DecisionStore(string? file = null)
{
    public const int MaxDecisions = 10_000;

    private readonly Lock _gate = new();
    private readonly Dictionary<string, Decision> _decisions = new(StringComparer.OrdinalIgnoreCase);
    private bool _loaded;

    /// <summary>True for 64 hexadecimal digits.</summary>
    public static bool IsSha256(string? text) => text is { Length: 64 } && text.All(char.IsAsciiHexDigit);

    public IReadOnlyList<Decision> All()
    {
        lock (_gate)
        {
            Load();
            return [.. _decisions.Values.OrderByDescending(d => d.MadeUtc)];
        }
    }

    public Decision? Find(string? sha256)
    {
        if (sha256 is null)
        {
            return null;
        }

        lock (_gate)
        {
            Load();
            return _decisions.GetValueOrDefault(sha256);
        }
    }

    /// <summary>Adds a decision, replacing an earlier one about the same file. False when the list is full.</summary>
    public bool Set(Decision decision)
    {
        ArgumentNullException.ThrowIfNull(decision);
        if (!IsSha256(decision.Sha256))
        {
            throw new ArgumentException("A decision needs the file's SHA-256.", nameof(decision));
        }

        lock (_gate)
        {
            Load();
            if (_decisions.Count >= MaxDecisions && !_decisions.ContainsKey(decision.Sha256))
            {
                return false;
            }

            _decisions[decision.Sha256] = decision;
        }

        Save();
        return true;
    }

    public bool Remove(string sha256)
    {
        bool removed;
        lock (_gate)
        {
            Load();
            removed = _decisions.Remove(sha256);
        }

        if (removed)
        {
            Save();
        }

        return removed;
    }

    /// <summary>The verdict of a process whose file an administrator has decided about. Pure logic.</summary>
    public static ProcessRecord Apply(ProcessRecord process, Decision decision)
    {
        ArgumentNullException.ThrowIfNull(process);
        ArgumentNullException.ThrowIfNull(decision);
        if (decision.Kind == DecisionKind.Block)
        {
            return process with
            {
                Verdict = Verdict.Malicious,
                FileVerdict = process.Verdict,
                Reasons = [new Reason(ReasonCodes.BlockedHere, "An administrator blocked this program on this PC."), .. process.Reasons],
            };
        }

        // Allowed: what the threat data or the rules say no longer counts; what the file is stays visible.
        var calm = process.Verdict is Verdict.Suspicious or Verdict.Malicious
            ? process.Signature is { IsValid: true } ? Verdict.SignedUnknownPublisher : Verdict.Unsigned
            : process.Verdict;
        return process with
        {
            Verdict = calm,
            FileVerdict = calm == process.Verdict ? null : process.Verdict,
            Reasons = [new Reason(ReasonCodes.AllowedHere, "An administrator allowed this program on this PC."), .. process.Reasons],
        };
    }

    private void Load()
    {
        if (_loaded)
        {
            return;
        }

        _loaded = true;
        if (file is null)
        {
            return;
        }

        try
        {
            var info = new FileInfo(file);
            if (!info.Exists || info.Length > 16 * 1024 * 1024)
            {
                return;
            }

            using var stream = File.OpenRead(file);
            foreach (var decision in (JsonSerializer.Deserialize(stream, DecisionJsonContext.Default.ListDecision) ?? []).Take(MaxDecisions))
            {
                if (decision is not null && IsSha256(decision.Sha256) && decision.Name is not null)
                {
                    _decisions[decision.Sha256] = decision;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
        }
    }

    private void Save()
    {
        if (file is null)
        {
            return;
        }

        try
        {
            List<Decision> copy;
            lock (_gate)
            {
                copy = [.. _decisions.Values];
            }

            var fresh = file + ".new";
            File.WriteAllBytes(fresh, JsonSerializer.SerializeToUtf8Bytes(copy, DecisionJsonContext.Default.ListDecision));
            File.Move(fresh, file, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Kept in memory; written with the next change.
        }
    }
}
