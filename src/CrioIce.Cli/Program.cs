using CrioIce.Cli;
using CrioIce.Core;
using CrioIce.Core.Api;

// crioice.exe: reads CrioIce's view of the running processes. By default it asks the service
// over \\.\pipe\crioice and needs no administrator rights; --local inspects directly instead.
// Exit codes: 0 fine, 1 the request failed, 2 wrong usage, 3 the service is not running.
var options = CommandLine.Parse(args);
switch (options.Command)
{
    case CliCommand.Help:
        if (options.Error is not null)
        {
            Console.Error.WriteLine(options.Error);
            Console.Error.WriteLine();
            Console.Error.WriteLine(CommandLine.Usage);
            return 2;
        }

        Console.WriteLine(CommandLine.Usage);
        return 0;

    case CliCommand.Version:
        Console.WriteLine(ApiHandler.ProductVersion);
        return 0;
}

var request = options.Command switch
{
    CliCommand.Status => new ApiRequest(ApiCommands.Status),
    CliCommand.Inspect => new ApiRequest(ApiCommands.Inspect, options.Pid),
    CliCommand.Drivers => new ApiRequest(ApiCommands.Drivers),
    CliCommand.Alerts => new ApiRequest(ApiCommands.Alerts),
    CliCommand.Held => new ApiRequest(ApiCommands.Held),
    CliCommand.Quarantined => new ApiRequest(ApiCommands.Quarantined),
    CliCommand.Decisions => new ApiRequest(ApiCommands.Decisions),
    CliCommand.Suspend => new ApiRequest(ApiCommands.Suspend, options.Pid),
    CliCommand.Resume => new ApiRequest(ApiCommands.Resume, options.Pid),
    CliCommand.End => new ApiRequest(ApiCommands.End, options.Pid),
    CliCommand.Quarantine => new ApiRequest(ApiCommands.Quarantine, options.Pid),
    CliCommand.Restore => new ApiRequest(ApiCommands.Restore, Id: options.Id),
    CliCommand.DeleteQuarantined => new ApiRequest(ApiCommands.DeleteQuarantined, Id: options.Id),
    CliCommand.Allow => new ApiRequest(ApiCommands.Allow, options.Pid, Sha256: options.Sha256),
    CliCommand.Block => new ApiRequest(ApiCommands.Block, options.Pid, Sha256: options.Sha256),
    CliCommand.Unlist => new ApiRequest(ApiCommands.Unlist, Sha256: options.Sha256),
    _ => new ApiRequest(ApiCommands.List),
};

ApiResponse response;
if (options.Local)
{
    response = Local.Answer(request);
}
else
{
    using var client = CrioIceClient.TryConnect();
    if (client is null)
    {
        Console.Error.WriteLine("The CrioIce service is not running. Start it, or add --local to inspect directly with your own rights.");
        return 3;
    }

    try
    {
        response = client.Send(request);
    }
    catch (IOException ex)
    {
        Console.Error.WriteLine(ex.Message);
        return 1;
    }
}

if (response.Processes is { } all && (options.UnsafeOnly || options.Verdict is not null))
{
    response = response with
    {
        Processes = [.. all.Where(p =>
            (!options.UnsafeOnly || !Classification.IsSafeSource(p.Verdict))
            && (options.Verdict is null || p.Verdict == options.Verdict))],
    };
}

if (response.Drivers is { } allDrivers && options.UnsafeOnly)
{
    response = response with { Drivers = [.. allDrivers.Where(d => d.Flag != DriverFlag.None)] };
}

if (options.Json)
{
    Console.WriteLine(ApiJson.SerializeIndented(response));
    return response.Ok ? 0 : 1;
}

if (!response.Ok)
{
    Console.Error.WriteLine(response.Error ?? "The request failed.");
    return 1;
}

if (response.Message is { } message)
{
    Console.WriteLine(message);
}
else if (response.Quarantined is { } quarantined)
{
    Output.Quarantined(quarantined);
}
else if (response.Decisions is { } decisions)
{
    Output.Decisions(decisions);
}
else if (response.Status is { } status)
{
    Output.Status(status, options.Local);
}
else if (response.Process is { } process)
{
    Output.Details(process);
}
else if (response.Processes is { } processes)
{
    Output.Table(processes);
}
else if (response.Drivers is { } drivers)
{
    Output.Drivers(drivers);
}
else if (response.Alerts is { } alerts)
{
    Output.Alerts(alerts);
}

return 0;

/// <summary>Answers a request by inspecting this PC directly, with the rights of whoever runs the tool.</summary>
internal static class Local
{
    public static ApiResponse Answer(ApiRequest request)
    {
        var (inventory, client, threats, drivers) = LocalInspection.Create();
        var store = new InventoryStore();
        var alerts = new AlertStore();
        store.Set(inventory.Build(DateTime.UtcNow));
        alerts.Consider(store.Current.Processes, DateTime.UtcNow);
        if (request.Command is ApiCommands.Drivers or ApiCommands.Status or ApiCommands.Alerts)
        {
            store.SetDrivers(drivers.Build());
            alerts.Consider(store.Drivers, DateTime.UtcNow);
        }

        return new ApiHandler(store, threats, alerts).Handle(request, client);
    }
}

/// <summary>Prints answers for people.</summary>
internal static class Output
{
    public static void Status(ServiceStatus status, bool local)
    {
        Console.WriteLine(local ? "CrioIce (direct inspection, no service)" : "CrioIce service: running");
        Console.WriteLine($"  Version       {status.Version}");
        if (!local)
        {
            Console.WriteLine($"  Started       {status.StartedUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}");
        }

        Console.WriteLine(status.LastScanUtc is { } scan
            ? $"  Last pass     {scan.ToLocalTime():yyyy-MM-dd HH:mm:ss} ({status.ScanMs} ms)"
            : "  Last pass     not finished yet");
        Console.WriteLine($"  Processes     {status.Total}");
        foreach (var verdict in Enum.GetValues<Verdict>())
        {
            if (status.Counts.TryGetValue(verdict.ToString(), out var count) && count > 0)
            {
                Write(verdict, $"  {CommandLine.Label(verdict),-26}{count}");
            }
        }

        if (status.NotInspected > 0)
        {
            Console.WriteLine($"  {CommandLine.Label(null),-26}{status.NotInspected}");
        }

        if (!local)
        {
            Console.WriteLine($"  Live events   {status.LiveEvents ?? "starting"}");
            Console.WriteLine($"  Alerts        {status.Alerts}{(status.Alerts > 0 ? " (see: crioice alerts)" : string.Empty)}");
            Console.WriteLine($"  Response      {status.Mode ?? "Monitor"}{(status.Held > 0 ? $", {status.Held} suspended and waiting (see: crioice held)" : string.Empty)}");
            Console.WriteLine($"  Quarantine    {status.Quarantined} files");
        }

        Console.WriteLine(status.FlaggedDrivers > 0
            ? $"  Drivers       {status.Drivers} running, {status.FlaggedDrivers} flagged (see: crioice drivers --flagged)"
            : $"  Drivers       {status.Drivers} running, none flagged");
        Console.WriteLine(status.ThreatData is { } data
            ? $"  Threat data   version {data.Version} of {data.BuiltUtc.ToLocalTime():yyyy-MM-dd} ({data.MalwareHashes:N0} malware files, {data.BadSigners:N0} signers, {data.VulnerableDrivers:N0} drivers)"
            : $"  Threat data   none: {status.ThreatDataState ?? "known malware is not recognised"}");
    }

    public static void Table(IReadOnlyList<ProcessRecord> processes)
    {
        Console.WriteLine($"{"Verdict",-26} {"PID",7}  {"Name",-28} {"Publisher",-30} Path");
        foreach (var p in processes.OrderByDescending(x => Rank(x.Verdict)).ThenBy(x => x.Name, StringComparer.OrdinalIgnoreCase))
        {
            var publisher = p.Signature is { IsValid: true, Signer: { } signer } ? signer : string.Empty;
            Write(p.Verdict, $"{CommandLine.Label(p.Verdict),-26} {p.Pid,7}  {Fit(p.Name, 28),-28} {Fit(publisher, 30),-30} {Printable(p.Path ?? string.Empty)}");
        }

        Console.WriteLine();
        Console.WriteLine($"{processes.Count} processes.");
    }

    public static void Quarantined(IReadOnlyList<QuarantinedFile> files)
    {
        if (files.Count == 0)
        {
            Console.WriteLine("The quarantine is empty.");
            return;
        }

        foreach (var f in files)
        {
            Console.WriteLine($"{f.Id}  {f.WhenUtc.ToLocalTime():yyyy-MM-dd HH:mm}  {Printable(f.OriginalPath)}");
            Console.WriteLine($"    {Printable(f.Reason)}");
            Console.WriteLine($"    SHA-256 {f.Sha256}, {f.Size:N0} bytes");
        }

        Console.WriteLine();
        Console.WriteLine($"{files.Count} files. Restore one with: crioice restore <id>");
    }

    public static void Decisions(IReadOnlyList<Decision> decisions)
    {
        if (decisions.Count == 0)
        {
            Console.WriteLine("No program is allowed or blocked on this PC.");
            return;
        }

        foreach (var d in decisions)
        {
            Console.WriteLine($"{(d.Kind == DecisionKind.Allow ? "Allowed" : "Blocked"),-8} {d.MadeUtc.ToLocalTime():yyyy-MM-dd HH:mm}  {Printable(d.Name)}  {Printable(d.Path ?? string.Empty)}");
            Console.WriteLine($"    SHA-256 {d.Sha256}");
        }
    }

    public static void Alerts(IReadOnlyList<Alert> alerts)
    {
        if (alerts.Count == 0)
        {
            Console.WriteLine("No alerts.");
            return;
        }

        foreach (var a in alerts)
        {
            Write(
                a.Severity switch { AlertSeverity.Critical => Verdict.Malicious, AlertSeverity.High => Verdict.Suspicious, _ => Verdict.Unsigned },
                $"{a.RaisedUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}  {a.Severity,-8}  {Printable(a.Title)}");
            if (!string.IsNullOrEmpty(a.Path))
            {
                Console.WriteLine($"    {Printable(a.Path)}{(a.Pid is { } pid ? $"  (PID {pid})" : string.Empty)}");
            }

            foreach (var detail in a.Details)
            {
                Console.WriteLine($"    - {Printable(detail)}");
            }

            if (a.Action is not null)
            {
                Console.WriteLine($"    => {Printable(a.Action)}");
            }
        }

        Console.WriteLine();
        Console.WriteLine($"{alerts.Count} alerts, newest first.");
    }

    public static void Drivers(IReadOnlyList<DriverRecord> drivers)
    {
        Console.WriteLine($"{"Finding",-18} {"Name",-24} {"Publisher",-34} Path");
        foreach (var d in drivers.OrderByDescending(x => x.Flag).ThenBy(x => x.Name, StringComparer.OrdinalIgnoreCase))
        {
            var finding = d.Flag switch
            {
                DriverFlag.Malicious => "Malicious",
                DriverFlag.Vulnerable => "Vulnerable",
                DriverFlag.NotSigned => "Not signed",
                _ => "-",
            };
            var publisher = d.Signature is { IsValid: true, Signer: { } signer } ? signer : string.Empty;
            Write(
                d.Flag switch { DriverFlag.Malicious => Verdict.Malicious, DriverFlag.Vulnerable => Verdict.Suspicious, DriverFlag.NotSigned => Verdict.Unsigned, _ => null },
                $"{finding,-18} {Fit(d.Name, 24),-24} {Fit(publisher, 34),-34} {Printable(d.Path ?? string.Empty)}");
            if (d.Finding is not null)
            {
                Console.WriteLine($"{string.Empty,-18} {Printable(d.Finding)}");
            }
        }

        Console.WriteLine();
        Console.WriteLine($"{drivers.Count} drivers.");
    }

    public static void Details(ProcessRecord p)
    {
        Write(p.Verdict, $"{p.Name} (PID {p.Pid}): {CommandLine.Label(p.Verdict)}");
        foreach (var reason in p.Reasons)
        {
            Console.WriteLine($"  - {reason.Text}");
        }

        Console.WriteLine();
        Row("Path", p.Path);
        Row("Command line", p.CommandLine);
        Row("Risk score", p.Risk > 0 ? p.Risk.ToString(System.Globalization.CultureInfo.InvariantCulture) : null);
        Row("Parent PID", p.ParentPid.ToString(System.Globalization.CultureInfo.InvariantCulture));
        Row("User", p.User ?? p.UserSid);
        Row("Session", p.SessionId?.ToString(System.Globalization.CultureInfo.InvariantCulture));
        Row("Integrity", p.Integrity == IntegrityLevel.Unknown ? null : p.Integrity.ToString());
        Row("Elevated", p.Elevated is { } elevated ? (elevated ? "yes" : "no") : null);
        Row("Started", p.StartUtc?.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture));
        Row("Location", p.Location == LocationClass.Unknown ? null : p.Location.ToString());
        if (p.File is { } file)
        {
            Row("SHA-256", file.Sha256);
            Row("Size", file.Exists ? $"{file.Size:N0} bytes" : null);
            Row("Company", file.Company);
            Row("Product", file.Product);
            Row("File version", file.FileVersion);
            Row("Original name", file.OriginalFileName);
        }

        if (p.Signature is { } signature)
        {
            Row("Signature", signature.Kind == SignatureKind.None ? signature.State.ToString() : $"{signature.State} ({signature.Kind})");
            Row("Signer", signature.Signer);
            Row("Issuer", signature.Issuer);
            Row("Certificate", signature.Thumbprint);
            Row("Catalog", signature.CatalogFile);
        }

        if (p.Zone is { } zone)
        {
            Row("Web zone", zone.ZoneId.ToString(System.Globalization.CultureInfo.InvariantCulture));
            Row("Downloaded from", zone.HostUrl);
        }
    }

    private static void Row(string label, string? value)
    {
        if (!string.IsNullOrEmpty(value))
        {
            Console.WriteLine($"  {label,-16}{Printable(value)}");
        }
    }

    /// <summary>Paths, command lines and version texts come from other programs: no control characters reach the console.</summary>
    private static string Printable(string value) =>
        value.Any(char.IsControl) ? string.Concat(value.Select(c => char.IsControl(c) ? ' ' : c)) : value;

    private static string Fit(string value, int width)
    {
        var text = Printable(value);
        return text.Length <= width ? text : string.Concat(text.AsSpan(0, width - 1), "~");
    }

    private static int Rank(Verdict? verdict) => verdict is { } v ? (int)v : 2;

    private static void Write(Verdict? verdict, string line)
    {
        if (Console.IsOutputRedirected)
        {
            Console.WriteLine(line);
            return;
        }

        var before = Console.ForegroundColor;
        Console.ForegroundColor = verdict switch
        {
            Verdict.System => ConsoleColor.Cyan,
            Verdict.Trusted => ConsoleColor.Blue,
            Verdict.Unsigned => ConsoleColor.Yellow,
            Verdict.Suspicious => ConsoleColor.DarkYellow,
            Verdict.Malicious => ConsoleColor.Red,
            _ => ConsoleColor.Gray,
        };
        Console.WriteLine(line);
        Console.ForegroundColor = before;
    }
}
