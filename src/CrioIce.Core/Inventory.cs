using System.Diagnostics;
using System.Globalization;

namespace CrioIce.Core;

/// <summary>
/// One running process with everything CrioIce knows about it: what Windows reports, what its
/// program file is, who signed it, where it came from, and the verdict with its reasons.
/// </summary>
/// <param name="Key">PID plus start time. Windows reuses PIDs, so the PID alone does not name a process.</param>
/// <param name="Verdict">Null when the process could not be inspected.</param>
public sealed record ProcessRecord(
    string Key,
    int Pid,
    int ParentPid,
    string Name,
    string? Path,
    string? CommandLine,
    string? UserSid,
    string? User,
    int? SessionId,
    IntegrityLevel Integrity,
    bool? Elevated,
    DateTime? StartUtc,
    FileFacts? File,
    SignatureInfo? Signature,
    LocationClass Location,
    ZoneInfo? Zone,
    Verdict? Verdict,
    IReadOnlyList<Reason> Reasons)
{
    public static string KeyOf(int pid, DateTime? startUtc) =>
        string.Create(CultureInfo.InvariantCulture, $"{pid}-{startUtc?.Ticks ?? 0}");
}

/// <summary>The result of one pass over the running processes.</summary>
public sealed record Inventory(IReadOnlyList<ProcessRecord> Processes, DateTime TakenUtc, int DurationMs)
{
    public static Inventory Empty { get; } = new([], DateTime.MinValue, 0);

    /// <summary>How many processes have each verdict, by the verdict's name.</summary>
    public IReadOnlyDictionary<string, int> Counts() =>
        Processes.Where(p => p.Verdict is not null)
            .GroupBy(p => p.Verdict!.Value)
            .OrderBy(g => g.Key)
            .ToDictionary(g => g.Key.ToString(), g => g.Count(), StringComparer.Ordinal);

    public int NotInspected => Processes.Count(p => p.Verdict is null);
}

/// <summary>Builds an inventory: lists the processes, inspects each program file once, and classifies.</summary>
public sealed class ProcessInventory(IProcessSource source, IFileInspector files, LocationClassifier locations, TrustClassifier classifier)
{
    public Inventory Build(DateTime nowUtc)
    {
        var watch = Stopwatch.StartNew();
        var records = new List<ProcessRecord>();
        foreach (var process in source.Snapshot())
        {
            records.Add(Describe(process));
        }

        return new Inventory(records, nowUtc, (int)watch.ElapsedMilliseconds);
    }

    public ProcessRecord Describe(RawProcess process)
    {
        ArgumentNullException.ThrowIfNull(process);
        var report = string.IsNullOrEmpty(process.Path) ? null : files.Inspect(process.Path);
        var location = locations.Classify(process.Path);
        var classification = classifier.Classify(process, report, location);
        return new ProcessRecord(
            ProcessRecord.KeyOf(process.Pid, process.StartUtc),
            process.Pid,
            process.ParentPid,
            process.Name,
            process.Path,
            process.CommandLine,
            process.UserSid,
            process.User,
            process.SessionId,
            process.Integrity,
            process.Elevated,
            process.StartUtc,
            report?.File,
            report?.Signature,
            location,
            report?.Zone,
            classification.Verdict,
            classification.Reasons);
    }
}

/// <summary>Holds the newest inventory for the API to read while the next one is being built.</summary>
public sealed class InventoryStore
{
    private Inventory _current = Inventory.Empty;

    public DateTime StartedUtc { get; } = DateTime.UtcNow;

    public Inventory Current => Volatile.Read(ref _current);

    public void Set(Inventory inventory)
    {
        ArgumentNullException.ThrowIfNull(inventory);
        Volatile.Write(ref _current, inventory);
    }

    private IReadOnlyList<DriverRecord> _drivers = [];

    /// <summary>The running kernel drivers, as of the last look (they change rarely, so they are read less often).</summary>
    public IReadOnlyList<DriverRecord> Drivers => Volatile.Read(ref _drivers);

    public void SetDrivers(IReadOnlyList<DriverRecord> drivers)
    {
        ArgumentNullException.ThrowIfNull(drivers);
        Volatile.Write(ref _drivers, drivers);
    }
}
