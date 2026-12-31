using System.Text;
using System.Text.RegularExpressions;

namespace CrioIce.Core;

/// <summary>One heuristic rule that a process matched.</summary>
/// <param name="Rule">The rule's stable code.</param>
/// <param name="Points">What it adds to the process's risk score.</param>
/// <param name="Text">What was seen, for people. It never repeats the command line.</param>
/// <param name="Technique">The MITRE ATT&amp;CK technique it corresponds to, for reports.</param>
public sealed record RuleHit(string Rule, int Points, string Text, string Technique);

/// <summary>The codes of the heuristic rules. Stable: reports and translations key on them.</summary>
public static class RuleCodes
{
    public const string RiskyLocation = "risky-location";
    public const string FreshDownload = "fresh-unsigned-download";
    public const string NameMismatch = "renamed-program";
    public const string DoubleExtension = "double-extension";
    public const string DocumentSpawnsShell = "document-spawns-shell";
    public const string EncodedPowerShell = "encoded-powershell";
    public const string DownloadWithSystemTool = "system-tool-download";
    public const string DeletesBackups = "deletes-backups";
    public const string DisablesProtection = "disables-protection";
}

/// <summary>
/// Scores what a process is and does. Each rule adds points; the sum, not any one rule, decides
/// whether the process is raised to Suspicious. Pure logic: the same facts always give the same
/// hits, so every rule is unit-tested, in both directions (what must match and what must not).
/// The point values are starting values, to be tuned against real PCs before a release.
/// </summary>
public static partial class Heuristics
{
    /// <summary>From this score a process is judged Suspicious and an alert is raised.</summary>
    public const int AlertAt = 30;

    /// <summary>From this score the alert is of high severity.</summary>
    public const int HighAt = 60;

    private static readonly HashSet<string> DocumentPrograms = new(StringComparer.OrdinalIgnoreCase)
    {
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe", "onenote.exe", "visio.exe",
        "acrord32.exe", "acrobat.exe", "foxitreader.exe", "foxitpdfreader.exe", "wordpad.exe",
    };

    private static readonly HashSet<string> Shells = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
        "certutil.exe", "bitsadmin.exe", "msiexec.exe", "wmic.exe",
    };

    /// <summary>The rules this process matches. <paramref name="parent"/> is the process that started it, when known.</summary>
    public static IReadOnlyList<RuleHit> Evaluate(ProcessRecord process, ProcessRecord? parent, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(process);
        var hits = new List<RuleHit>();
        var name = process.Name;
        var vouchedFor = Classification.IsSafeSource(process.Verdict);   // System or Trusted: origin rules do not apply
        var command = Normalize(process.CommandLine);

        // Where it comes from.
        if (!vouchedFor && process.Location is LocationClass.Temp or LocationClass.Downloads or LocationClass.Removable)
        {
            hits.Add(new RuleHit(RuleCodes.RiskyLocation, 15, process.Location switch
            {
                LocationClass.Temp => "Runs from a temporary folder.",
                LocationClass.Downloads => "Runs straight from a Downloads folder.",
                _ => "Runs from a removable drive.",
            }, "T1204"));
        }

        if (process.Zone is { FromInternet: true } && process.Signature is not { IsValid: true }
            && process.File?.CreatedUtc is { } created && nowUtc - created < TimeSpan.FromHours(24) && nowUtc >= created)
        {
            hits.Add(new RuleHit(RuleCodes.FreshDownload, 20, "Downloaded from the internet within the last day and not signed.", "T1204.002"));
        }

        // What it claims to be.
        if (!vouchedFor && process.File?.OriginalFileName is { Length: > 0 } original && Renamed(name, original))
        {
            hits.Add(new RuleHit(RuleCodes.NameMismatch, 20, $"The file was built as {Printable(original)} and has been renamed.", "T1036.003"));
        }

        if (DoubleExtension().IsMatch(name))
        {
            hits.Add(new RuleHit(RuleCodes.DoubleExtension, 20, "Its name ends like a document followed by a program extension, a common disguise.", "T1036.007"));
        }

        // Who started it.
        if (parent is not null && DocumentPrograms.Contains(parent.Name) && Shells.Contains(name))
        {
            hits.Add(new RuleHit(RuleCodes.DocumentSpawnsShell, 35, $"Started by {parent.Name}: a document program starting a script or command tool.", "T1204.002"));
        }

        // What it was told to do.
        if (command.Length > 0)
        {
            if (IsPowerShell(name) && (EncodedCommand().IsMatch(command) || (command.Contains("frombase64string", StringComparison.Ordinal) && RunsText().IsMatch(command))))
            {
                hits.Add(new RuleHit(RuleCodes.EncodedPowerShell, 30, "Runs PowerShell with an encoded or hidden command.", "T1027"));
            }

            if (DownloadsWithSystemTool(name, command))
            {
                hits.Add(new RuleHit(RuleCodes.DownloadWithSystemTool, 30, "Uses a built-in Windows tool to download or run content from the internet.", "T1105"));
            }

            if (DeletesBackups().IsMatch(command))
            {
                hits.Add(new RuleHit(RuleCodes.DeletesBackups, 60, "Deletes Windows' backup copies or switches recovery off, as ransomware does before encrypting.", "T1490"));
            }

            if (DisablesProtection().IsMatch(command))
            {
                hits.Add(new RuleHit(RuleCodes.DisablesProtection, 45, "Switches security software off, adds an exclusion to it, or clears Windows' event logs.", "T1562"));
            }
        }

        return hits;
    }

    /// <summary>
    /// The verdict after the rules: a score of <see cref="AlertAt"/> or more raises anything calmer
    /// to Suspicious. A score never lowers a verdict.
    /// </summary>
    public static Verdict? Raise(Verdict? verdict, int risk) =>
        risk >= AlertAt && verdict is not (Verdict.Suspicious or Verdict.Malicious) ? Verdict.Suspicious : verdict;

    /// <summary>
    /// A command line made comparable: lower case, one space between words, and without the quotes
    /// and carets that are sprinkled in to slip past simple matching ("po^wer""shell").
    /// </summary>
    public static string Normalize(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return string.Empty;
        }

        var text = new StringBuilder(Math.Min(commandLine.Length, 8192));
        var space = false;
        foreach (var c in commandLine.AsSpan(0, Math.Min(commandLine.Length, 8192)))
        {
            if (c is '"' or '^' or '`' or '\'')
            {
                continue;
            }

            if (char.IsWhiteSpace(c))
            {
                space = text.Length > 0;
                continue;
            }

            if (space)
            {
                text.Append(' ');
                space = false;
            }

            text.Append(char.ToLowerInvariant(c));
        }

        return text.ToString();
    }

    private static bool IsPowerShell(string name) =>
        name.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase) || name.Equals("pwsh.exe", StringComparison.OrdinalIgnoreCase);

    private static bool Renamed(string name, string original)
    {
        static string Stem(string file)
        {
            var text = file.Trim();
            foreach (var ending in new[] { ".mui", ".exe", ".dll", ".com", ".scr" })
            {
                if (text.EndsWith(ending, StringComparison.OrdinalIgnoreCase))
                {
                    text = text[..^ending.Length];
                }
            }

            return text;
        }

        var now = Stem(name);
        var then = Stem(original);

        // Installers and updaters are renamed all the time ("setup.exe" -> "Tool-1.2-setup.exe"): only a
        // complete change of name counts, where neither name contains the other.
        return now.Length > 0 && then.Length > 0
            && !now.Contains(then, StringComparison.OrdinalIgnoreCase) && !then.Contains(now, StringComparison.OrdinalIgnoreCase);
    }

    private static bool DownloadsWithSystemTool(string name, string command)
    {
        var web = command.Contains("http://", StringComparison.Ordinal) || command.Contains("https://", StringComparison.Ordinal)
            || command.Contains("ftp://", StringComparison.Ordinal) || command.Contains(@"\\", StringComparison.Ordinal);
        return name.ToLowerInvariant() switch
        {
            "certutil.exe" => web && (command.Contains("urlcache", StringComparison.Ordinal) || command.Contains("verifyctl", StringComparison.Ordinal)),
            "bitsadmin.exe" => command.Contains("/transfer", StringComparison.Ordinal) || command.Contains("/addfile", StringComparison.Ordinal),
            "mshta.exe" => web || command.Contains("javascript:", StringComparison.Ordinal) || command.Contains("vbscript:", StringComparison.Ordinal),
            "regsvr32.exe" => command.Contains("/i:http", StringComparison.Ordinal) || command.Contains("scrobj.dll", StringComparison.Ordinal),
            "rundll32.exe" => command.Contains("javascript:", StringComparison.Ordinal) || (web && command.Contains("url.dll", StringComparison.Ordinal)),
            "msiexec.exe" => (command.Contains("http://", StringComparison.Ordinal) || command.Contains("https://", StringComparison.Ordinal)) && command.Contains("/q", StringComparison.Ordinal),
            "powershell.exe" or "pwsh.exe" => PowerShellDownloadAndRun().IsMatch(command),
            _ => false,
        };
    }

    private static string Printable(string value) =>
        string.Concat(value.Where(c => !char.IsControl(c)).Take(80));

    [GeneratedRegex(@"\.(pdf|docx?|xlsx?|pptx?|rtf|txt|jpe?g|png|gif|zip|mp3|mp4)\.(exe|scr|com|pif|bat|cmd)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DoubleExtension();

    // -e, -ec, -enc, -encodedcommand (any unambiguous shortening) followed by a long run of Base64.
    [GeneratedRegex(@"\s[-/]e(c|n|nc|nco|ncod|ncode|ncoded|ncodedc|ncodedco|ncodedcom|ncodedcomm|ncodedcomma|ncodedcomman|ncodedcommand)?\s+[a-z0-9+/=]{40,}", RegexOptions.CultureInvariant)]
    private static partial Regex EncodedCommand();

    [GeneratedRegex(@"\b(iex|invoke-expression)\b", RegexOptions.CultureInvariant)]
    private static partial Regex RunsText();

    [GeneratedRegex(@"(downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|\bcurl\b|\bwget\b|invoke-restmethod|\birm\b|start-bitstransfer).*(\biex\b|invoke-expression|start-process|\bsaps\b|&\s*\$)|(\biex\b|invoke-expression).*(downloadstring|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b)", RegexOptions.CultureInvariant)]
    private static partial Regex PowerShellDownloadAndRun();

    [GeneratedRegex(@"vssadmin(\.exe)?\s.*delete\s+shadows|shadowcopy\s.*delete|wbadmin(\.exe)?\s.*delete\s+(catalog|systemstatebackup|backup)|bcdedit(\.exe)?\s.*(recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)|win32_shadowcopy.*(delete|remove-wmiobject|remove-ciminstance)", RegexOptions.CultureInvariant)]
    private static partial Regex DeletesBackups();

    [GeneratedRegex(@"set-mppreference\s.*-disable\w+\s+(\$?true|1)|add-mppreference\s.*-exclusion|\b(sc|sc\.exe)\s+(stop|delete|config)\s+(windefend|sense|wscsvc|mpssvc|wdnissvc|crioice|criofire)\b|\bnet1?(\.exe)?\s+stop\s+(windefend|sense|wscsvc|mpssvc|wdnissvc|crioice|criofire)\b|wevtutil(\.exe)?\s+(cl|clear-log)\s|clear-eventlog|netsh(\.exe)?\s+advfirewall\s+set\s+\w+\s+state\s+off", RegexOptions.CultureInvariant)]
    private static partial Regex DisablesProtection();
}
