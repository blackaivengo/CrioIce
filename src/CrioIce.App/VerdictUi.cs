using System.Windows;
using System.Windows.Media;
using CrioIce.Core;

namespace CrioIce.App;

/// <summary>How verdicts and other facts are worded and colored in the app.</summary>
internal static class VerdictUi
{
    /// <summary>The verdicts in the order the app lists them, calm to alarming.</summary>
    public static IReadOnlyList<Verdict> All { get; } =
    [
        Verdict.System, Verdict.Trusted, Verdict.SignedUnknownPublisher, Verdict.Unsigned, Verdict.Suspicious, Verdict.Malicious,
    ];

    public static string Label(Verdict? verdict) => verdict switch
    {
        Verdict.System => "System",
        Verdict.Trusted => "Trusted",
        Verdict.SignedUnknownPublisher => "Signed, unknown publisher",
        Verdict.Unsigned => "Unsigned",
        Verdict.Suspicious => "Suspicious",
        Verdict.Malicious => "Malicious",
        _ => "Not inspected",
    };

    public static string Describe(Verdict? verdict) => verdict switch
    {
        Verdict.System => "Part of Windows",
        Verdict.Trusted => "Signed by a known publisher",
        Verdict.SignedUnknownPublisher => "Validly signed, publisher not rated yet",
        Verdict.Unsigned => "No valid signature",
        Verdict.Suspicious => "Something about the file is wrong",
        Verdict.Malicious => "Known malware",
        _ => "Needs administrator rights to read",
    };

    /// <summary>The verdict's color in the current theme.</summary>
    public static Brush BrushOf(Verdict? verdict)
    {
        var key = verdict switch
        {
            Verdict.System => "VerdictSystemBrush",
            Verdict.Trusted => "VerdictTrustedBrush",
            Verdict.SignedUnknownPublisher => "VerdictUnknownBrush",
            Verdict.Unsigned => "VerdictUnsignedBrush",
            Verdict.Suspicious => "VerdictSuspiciousBrush",
            Verdict.Malicious => "VerdictMaliciousBrush",
            _ => "VerdictNoneBrush",
        };
        return Application.Current.TryFindResource(key) as Brush ?? Brushes.Gray;
    }

    /// <summary>A faint tint of the verdict's color, for the chip behind its word.</summary>
    public static Brush ChipOf(Verdict? verdict)
    {
        if (ThemeManager.IsHighContrast || BrushOf(verdict) is not SolidColorBrush solid)
        {
            return Brushes.Transparent;
        }

        var tint = new SolidColorBrush(Color.FromArgb(38, solid.Color.R, solid.Color.G, solid.Color.B));
        tint.Freeze();
        return tint;
    }

    public static string Location(LocationClass location) => location switch
    {
        LocationClass.Windows => "Windows folder",
        LocationClass.ProgramFiles => "Program Files",
        LocationClass.StoreApp => "Store app",
        LocationClass.ProgramData => "ProgramData",
        LocationClass.UserProfile => "User profile",
        LocationClass.Downloads => "Downloads",
        LocationClass.Temp => "Temporary folder",
        LocationClass.Removable => "Removable drive",
        LocationClass.Network => "Network",
        LocationClass.Other => "Other folder",
        _ => string.Empty,
    };

    public static string Signature(SignatureInfo? signature) => signature switch
    {
        null => string.Empty,
        { State: SignatureState.Valid, Kind: SignatureKind.Catalog } => "Signed (Windows catalog)",
        { State: SignatureState.Valid } => "Signed",
        { State: SignatureState.NotSigned } => "Not signed",
        { State: SignatureState.Tampered } => "Changed after signing",
        { State: SignatureState.Expired } => "Expired",
        { State: SignatureState.Revoked } => "Revoked",
        { State: SignatureState.UntrustedRoot } => "Untrusted certificate",
        { State: SignatureState.Distrusted } => "Distrusted",
        _ => "Not verifiable",
    };

    /// <summary>The verified signer; failing that, the company the file claims, marked as unverified.</summary>
    public static string Publisher(ProcessRecord process)
    {
        if (process.Signature is { IsValid: true, Signer: { } signer })
        {
            return signer;
        }

        return process.File?.Company is { } company ? $"{company} (unverified)" : string.Empty;
    }

    public static string Integrity(IntegrityLevel level) => level switch
    {
        IntegrityLevel.Untrusted => "Untrusted",
        IntegrityLevel.Low => "Low",
        IntegrityLevel.Medium => "Medium",
        IntegrityLevel.MediumPlus => "Medium plus",
        IntegrityLevel.High => "High",
        IntegrityLevel.System => "System",
        IntegrityLevel.Protected => "Protected",
        _ => string.Empty,
    };
}

/// <summary>One alert as a row of a list. Its severity is shown with the same badge as a verdict.</summary>
internal sealed class AlertRow(Alert alert)
{
    private static Verdict ColorOf(AlertSeverity severity) => severity switch
    {
        AlertSeverity.Critical => Verdict.Malicious,
        AlertSeverity.High => Verdict.Suspicious,
        _ => Verdict.Unsigned,
    };

    public Alert Alert { get; } = alert;

    public string When { get; } = alert.RaisedUtc.ToLocalTime().ToString("g", System.Globalization.CultureInfo.CurrentCulture);

    public string Title { get; } = alert.Title;

    public string Path { get; } = alert.Path ?? string.Empty;

    public string Why { get; } = alert.Details.Count > 0 ? alert.Details[0] : string.Empty;

    /// <summary>What CrioIce did about it by itself.</summary>
    public string Action { get; } = alert.Action ?? "Alerted";

    /// <summary>Every reason, one per line, for the tooltip.</summary>
    public string Everything { get; } = string.Join(Environment.NewLine, alert.Action is null ? alert.Details : [.. alert.Details, alert.Action]);

    public string VerdictLabel { get; } = alert.Severity switch
    {
        AlertSeverity.Critical => "Critical",
        AlertSeverity.High => "High",
        _ => "Medium",
    };

    public Brush VerdictBrush { get; } = VerdictUi.BrushOf(ColorOf(alert.Severity));

    public Brush ChipBrush { get; } = VerdictUi.ChipOf(ColorOf(alert.Severity));
}

/// <summary>One driver as a row of a list. Its finding is shown with the same badge as a verdict.</summary>
internal sealed class DriverRow(DriverRecord driver)
{
    private static Verdict ColorOf(DriverFlag flag) => flag switch
    {
        DriverFlag.Malicious => Verdict.Malicious,
        DriverFlag.Vulnerable => Verdict.Suspicious,
        DriverFlag.NotSigned => Verdict.Unsigned,
        _ => Verdict.Trusted,
    };

    public DriverRecord Driver { get; } = driver;

    public string Name { get; } = driver.Name;

    public string Description { get; } = driver.DisplayName ?? string.Empty;

    public string Publisher { get; } = driver.Signature is { IsValid: true, Signer: { } signer } ? signer
        : driver.File?.Company is { } company ? $"{company} (unverified)" : string.Empty;

    public string Path { get; } = driver.Path ?? string.Empty;

    public string Finding { get; } = driver.Finding ?? string.Empty;

    public string VerdictLabel { get; } = driver.Flag switch
    {
        DriverFlag.Malicious => "Malicious",
        DriverFlag.Vulnerable => "Vulnerable",
        DriverFlag.NotSigned => "Not signed",
        _ => "No finding",
    };

    public Brush VerdictBrush { get; } = VerdictUi.BrushOf(ColorOf(driver.Flag));

    public Brush ChipBrush { get; } = VerdictUi.ChipOf(ColorOf(driver.Flag));
}

/// <summary>One process as a row of a list: texts and colors ready to show.</summary>
internal sealed class ProcessRow(ProcessRecord process, int depth = 0)
{
    public ProcessRecord Process { get; } = process;

    public string Name { get; } = process.Name;

    public int Pid { get; } = process.Pid;

    public string Publisher { get; } = VerdictUi.Publisher(process);

    public string SignatureText { get; } = VerdictUi.Signature(process.Signature);

    public string LocationText { get; } = VerdictUi.Location(process.Location);

    public string User { get; } = process.User ?? process.UserSid ?? string.Empty;

    public string Path { get; } = process.Path ?? string.Empty;

    public string VerdictLabel { get; } = VerdictUi.Label(process.Verdict);

    public Brush VerdictBrush { get; } = VerdictUi.BrushOf(process.Verdict);

    public Brush ChipBrush { get; } = VerdictUi.ChipOf(process.Verdict);

    /// <summary>The first reason: why it has this verdict.</summary>
    public string Why { get; } = process.Reasons.Count > 0 ? process.Reasons[0].Text : string.Empty;

    /// <summary>Indents the name in the tree view.</summary>
    public Thickness Indent { get; } = new(depth * 18, 0, 0, 0);
}
