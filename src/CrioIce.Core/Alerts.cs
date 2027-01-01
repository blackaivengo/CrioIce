using System.Text.Json;
using System.Text.Json.Serialization;

namespace CrioIce.Core;

/// <summary>How urgent an alert is.</summary>
public enum AlertSeverity
{
    /// <summary>Worth a look: a suspicious process, or a vulnerable driver.</summary>
    Medium,

    /// <summary>Several warning signs together, or one that is rarely innocent.</summary>
    High,

    /// <summary>Known malware.</summary>
    Critical,
}

/// <summary>What an alert is about.</summary>
public enum AlertKind
{
    Process,
    Driver,
}

/// <summary>
/// Something CrioIce wants the user to see: raised once per process (or driver file), and kept
/// after the process has ended. An alert carries no command line: alerts are shown to every user
/// of the PC, and command lines can hold secrets.
/// </summary>
/// <param name="Action">What CrioIce did about it by itself, in a sentence; null when it only alerted.</param>
/// <param name="Subject">What identifies the subject: a process's key, or a driver file's SHA-256.</param>
public sealed record Alert(
    long Id,
    DateTime RaisedUtc,
    AlertSeverity Severity,
    AlertKind Kind,
    string Title,
    string Subject,
    string Name,
    int? Pid,
    string? Path,
    string? Sha256,
    int Risk,
    IReadOnlyList<string> Details,
    string? Action = null);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, UseStringEnumConverter = true, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(List<Alert>))]
internal sealed partial class AlertJsonContext : JsonSerializerContext
{
}

/// <summary>
/// Raises and keeps alerts. Each pass over the processes and drivers is handed in; anything
/// Suspicious or Malicious that has not been alerted on yet gets an alert. The newest
/// <see cref="MaxAlerts"/> are kept, in a file when one is given, so they survive a restart.
/// </summary>
public sealed class AlertStore(string? file = null)
{
    public const int MaxAlerts = 500;

    private readonly Lock _gate = new();
    private readonly List<Alert> _alerts = [];
    private readonly HashSet<string> _subjects = new(StringComparer.Ordinal);
    private long _lastId;
    private bool _loaded;

    /// <summary>Raised (on the thread that found it) for every new alert.</summary>
    public event Action<Alert>? Raised;

    /// <summary>The alerts, newest first.</summary>
    public IReadOnlyList<Alert> All()
    {
        lock (_gate)
        {
            Load();
            return [.. _alerts.AsEnumerable().Reverse()];
        }
    }

    public int Count
    {
        get
        {
            lock (_gate)
            {
                Load();
                return _alerts.Count;
            }
        }
    }

    /// <summary>Looks at processes (a whole pass, or one that just started) and alerts on the new bad ones.</summary>
    public IReadOnlyList<Alert> Consider(IEnumerable<ProcessRecord> processes, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(processes);
        var raised = new List<Alert>();
        foreach (var process in processes)
        {
            if (process.Verdict is not (Verdict.Suspicious or Verdict.Malicious))
            {
                continue;
            }

            var severity = process.Verdict == Verdict.Malicious ? AlertSeverity.Critical
                : process.Risk >= Heuristics.HighAt ? AlertSeverity.High : AlertSeverity.Medium;
            var title = process.Verdict == Verdict.Malicious ? $"Known malware is running: {process.Name}" : $"Suspicious process: {process.Name}";
            Add(raised, new Alert(
                0, nowUtc, severity, AlertKind.Process, title, process.Key, process.Name, process.Pid, process.Path, process.File?.Sha256,
                process.Risk, [.. process.Reasons.Select(r => r.Text)]));
        }

        return Publish(raised);
    }

    /// <summary>Looks at the running drivers and alerts on the vulnerable and malicious ones not alerted on yet.</summary>
    public IReadOnlyList<Alert> Consider(IEnumerable<DriverRecord> drivers, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(drivers);
        var raised = new List<Alert>();
        foreach (var driver in drivers)
        {
            if (driver.Flag is not (DriverFlag.Vulnerable or DriverFlag.Malicious))
            {
                continue;
            }

            var malicious = driver.Flag == DriverFlag.Malicious;
            Add(raised, new Alert(
                0, nowUtc, malicious ? AlertSeverity.Critical : AlertSeverity.Medium, AlertKind.Driver,
                malicious ? $"Known malicious driver is loaded: {driver.Name}" : $"Known vulnerable driver is loaded: {driver.Name}",
                "driver:" + (driver.File?.Sha256 ?? driver.Name), driver.Name, null, driver.Path, driver.File?.Sha256, 0,
                driver.Finding is null ? [] : [driver.Finding]));
        }

        return Publish(raised);
    }

    /// <summary>Notes on an alert what CrioIce did about it.</summary>
    public void SetAction(long id, string action)
    {
        lock (_gate)
        {
            Load();
            var at = _alerts.FindIndex(a => a.Id == id);
            if (at < 0)
            {
                return;
            }

            _alerts[at] = _alerts[at] with { Action = action };
        }

        Save();
    }

    private void Add(List<Alert> raised, Alert alert)
    {
        lock (_gate)
        {
            Load();
            if (!_subjects.Add(alert.Subject))
            {
                return;   // already alerted on this process or driver
            }

            var stored = alert with { Id = ++_lastId };
            _alerts.Add(stored);
            raised.Add(stored);
            if (_alerts.Count > MaxAlerts)
            {
                _alerts.RemoveRange(0, _alerts.Count - MaxAlerts);
            }
        }
    }

    private List<Alert> Publish(List<Alert> raised)
    {
        if (raised.Count > 0)
        {
            Save();
            foreach (var alert in raised)
            {
                Raised?.Invoke(alert);
            }
        }

        return raised;
    }

    /// <summary>Reads the kept alerts once. A missing or damaged file means starting empty, never failing.</summary>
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
            var kept = JsonSerializer.Deserialize(stream, AlertJsonContext.Default.ListAlert);
            foreach (var alert in (kept ?? []).Where(a => a?.Subject is not null && a.Title is not null && a.Name is not null).TakeLast(MaxAlerts))
            {
                _alerts.Add(alert with { Details = alert.Details ?? [] });
                _subjects.Add(alert.Subject);
                _lastId = Math.Max(_lastId, alert.Id);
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
            List<Alert> copy;
            lock (_gate)
            {
                copy = [.. _alerts];
            }

            var fresh = file + ".new";
            File.WriteAllBytes(fresh, JsonSerializer.SerializeToUtf8Bytes(copy, AlertJsonContext.Default.ListAlert));
            File.Move(fresh, file, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The alerts stay in memory and are written with the next one.
        }
    }
}
