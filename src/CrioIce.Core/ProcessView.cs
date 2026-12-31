namespace CrioIce.Core;

/// <summary>A process placed in the parent-child tree: <paramref name="Depth"/> 0 is a root.</summary>
public sealed record TreeRow(ProcessRecord Process, int Depth);

/// <summary>Orders processes as a tree, each parent followed by its children. Pure logic, unit-tested.</summary>
public static class ProcessTree
{
    private const int MaxDepth = 64;

    public static IReadOnlyList<TreeRow> Order(IReadOnlyList<ProcessRecord> processes)
    {
        ArgumentNullException.ThrowIfNull(processes);
        var byPid = new Dictionary<int, ProcessRecord>();
        foreach (var process in processes)
        {
            byPid.TryAdd(process.Pid, process);
        }

        var children = new Dictionary<string, List<ProcessRecord>>(StringComparer.Ordinal);
        var roots = new List<ProcessRecord>();
        foreach (var process in processes)
        {
            if (ParentOf(process, byPid) is { } parent)
            {
                if (!children.TryGetValue(parent.Key, out var list))
                {
                    children[parent.Key] = list = [];
                }

                list.Add(process);
            }
            else
            {
                roots.Add(process);
            }
        }

        var rows = new List<TreeRow>(processes.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var root in Sorted(roots))
        {
            Add(root, 0, children, rows, seen);
        }

        // Anything left is in a loop of parents (possible only with inconsistent data): list it flat.
        foreach (var process in Sorted(processes.Where(p => !seen.Contains(p.Key))))
        {
            Add(process, 0, children, rows, seen);
        }

        return rows;
    }

    /// <summary>
    /// The process's parent, if it is still running. Windows reuses PIDs, so a "parent" that
    /// started after its child is a different, later process that only inherited the number.
    /// </summary>
    public static ProcessRecord? ParentOf(ProcessRecord process, IReadOnlyDictionary<int, ProcessRecord> byPid)
    {
        ArgumentNullException.ThrowIfNull(process);
        ArgumentNullException.ThrowIfNull(byPid);
        if (process.ParentPid == process.Pid || !byPid.TryGetValue(process.ParentPid, out var parent) || ReferenceEquals(parent, process))
        {
            return null;
        }

        return parent.StartUtc is { } parentStart && process.StartUtc is { } childStart && parentStart > childStart ? null : parent;
    }

    private static void Add(ProcessRecord process, int depth, Dictionary<string, List<ProcessRecord>> children, List<TreeRow> rows, HashSet<string> seen)
    {
        if (!seen.Add(process.Key))
        {
            return;
        }

        rows.Add(new TreeRow(process, depth));
        if (depth < MaxDepth && children.TryGetValue(process.Key, out var list))
        {
            foreach (var child in Sorted(list))
            {
                Add(child, depth + 1, children, rows, seen);
            }
        }
    }

    private static IEnumerable<ProcessRecord> Sorted(IEnumerable<ProcessRecord> processes) =>
        processes.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ThenBy(p => p.Pid);
}

/// <summary>Filters processes for the list views. Pure logic, unit-tested.</summary>
public static class ProcessFilter
{
    /// <summary>
    /// True when every word of <paramref name="search"/> is found in the process's name, path,
    /// PID, publisher, company, product, account or SHA-256. An empty search matches everything.
    /// </summary>
    public static bool Matches(ProcessRecord process, string? search)
    {
        ArgumentNullException.ThrowIfNull(process);
        if (string.IsNullOrWhiteSpace(search))
        {
            return true;
        }

        string?[] fields =
        [
            process.Name,
            process.Path,
            process.Pid.ToString(System.Globalization.CultureInfo.InvariantCulture),
            process.Signature?.Signer,
            process.Signature?.Organization,
            process.File?.Company,
            process.File?.Product,
            process.User,
            process.File?.Sha256,
        ];
        foreach (var word in search.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!fields.Any(f => f is not null && f.Contains(word, StringComparison.OrdinalIgnoreCase)))
            {
                return false;
            }
        }

        return true;
    }

    /// <param name="verdict">Only this verdict, or null for any.</param>
    /// <param name="unsafeOnly">Only processes that are not from a safe source (anything but System and Trusted).</param>
    public static IEnumerable<ProcessRecord> Apply(IEnumerable<ProcessRecord> processes, Verdict? verdict, bool unsafeOnly, string? search)
    {
        ArgumentNullException.ThrowIfNull(processes);
        return processes.Where(p =>
            (verdict is null || p.Verdict == verdict)
            && (!unsafeOnly || !Classification.IsSafeSource(p.Verdict))
            && Matches(p, search));
    }

    /// <summary>How urgently a verdict needs a look: Malicious first, System last. "Not inspected" sits with the unknowns.</summary>
    public static int Severity(Verdict? verdict) => verdict is { } v ? (int)v : (int)Verdict.SignedUnknownPublisher;
}
