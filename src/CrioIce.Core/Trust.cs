namespace CrioIce.Core;

/// <summary>CrioIce's judgement of a process, from calm to alarming.</summary>
public enum Verdict
{
    /// <summary>Part of Windows.</summary>
    System,

    /// <summary>Signed by a known publisher, nothing suspicious.</summary>
    Trusted,

    /// <summary>Validly signed, but by a publisher CrioIce has no opinion on yet.</summary>
    SignedUnknownPublisher,

    /// <summary>No valid signature.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1720:Identifier contains type name", Justification = "\"Unsigned\" here means a file without a signature, the word users know.")]
    Unsigned,

    /// <summary>Something about the file or its signature is wrong.</summary>
    Suspicious,

    /// <summary>Known bad: the file or its signing certificate is in the threat data.</summary>
    Malicious,
}

/// <summary>One piece of evidence behind a verdict: a stable code for programs, a sentence for people.</summary>
public sealed record Reason(string Code, string Text);

/// <summary>A verdict and the evidence for it. Verdict is null when the process could not be inspected.</summary>
public sealed record Classification(Verdict? Verdict, IReadOnlyList<Reason> Reasons)
{
    /// <summary>True for the verdicts that mean "from a safe source": System and Trusted.</summary>
    public static bool IsSafeSource(Verdict? verdict) => verdict is global::CrioIce.Core.Verdict.System or global::CrioIce.Core.Verdict.Trusted;
}

/// <summary>The codes of the reasons CrioIce gives. Stable: scripts and translations key on them.</summary>
public static class ReasonCodes
{
    public const string Kernel = "kernel";
    public const string NotInspected = "not-inspected";
    public const string NoImage = "no-image";
    public const string FileMissing = "file-missing";
    public const string KnownMalware = "known-malware";
    public const string BlockedHere = "blocked-here";
    public const string AllowedHere = "allowed-here";
    public const string MalwareSigner = "malware-signer";
    public const string SignatureTampered = "signature-tampered";
    public const string SignatureRevoked = "signature-revoked";
    public const string SignatureDistrusted = "signature-distrusted";
    public const string SignatureExpired = "signature-expired";
    public const string SignatureUntrustedRoot = "signature-untrusted-root";
    public const string SignatureInvalid = "signature-invalid";
    public const string Impersonation = "windows-name-wrong-place";
    public const string WindowsSigned = "windows-signed";
    public const string WindowsSignedElsewhere = "windows-signed-elsewhere";
    public const string TrustedPublisher = "trusted-publisher";
    public const string UnknownPublisher = "unknown-publisher";
    public const string StorePackage = "store-package";
    public const string NotSigned = "not-signed";
    public const string UserWritableLocation = "user-writable-location";
    public const string FromInternet = "from-internet";
}

/// <summary>
/// Publishers whose valid signature earns the Trusted verdict. This starter list is compiled in;
/// from phase 3 it comes from the signed threat-data package, and administrators can add to it.
/// Matching is by the certificate's subject name for now. Phase 3 pins publishers by certificate
/// chain as well, because a name alone can be imitated by a certificate issued elsewhere.
/// </summary>
public sealed class TrustedPublishers(IEnumerable<string> names)
{
    private readonly HashSet<string> _names = new(names, StringComparer.OrdinalIgnoreCase);

    /// <summary>The names Windows itself signs with.</summary>
    public static IReadOnlyList<string> WindowsSigners { get; } =
    [
        "Microsoft Windows",
        "Microsoft Windows Publisher",
    ];

    public static TrustedPublishers Default { get; } = new(
    [
        .. WindowsSigners,
        "Microsoft Corporation",
        "Microsoft Windows Hardware Compatibility Publisher",
        "Microsoft 3rd Party Application Component",
        "CrioSoft LLC",
        "Google LLC",
        "Mozilla Corporation",
        "Apple Inc.",
        "Adobe Inc.",
        "Intel Corporation",
        "NVIDIA Corporation",
        "Advanced Micro Devices, Inc.",
        "Oracle America, Inc.",
        "Valve Corp.",
        "Zoom Video Communications, Inc.",
        "GitHub, Inc.",
        "JetBrains s.r.o.",
        "Brave Software, Inc.",
        "Spotify AB",
        "Docker Inc",
        "Dell Inc",
        "HP Inc.",
        "Lenovo",
        "Logitech Inc",
        "Realtek Semiconductor Corp.",
        "Anthropic, PBC",
    ]);

    public bool IsTrusted(string? signer) => !string.IsNullOrEmpty(signer) && _names.Contains(signer);

    public static bool IsWindows(string? signer) =>
        !string.IsNullOrEmpty(signer) && WindowsSigners.Contains(signer, StringComparer.OrdinalIgnoreCase);

    /// <summary>Windows' own signers, or Microsoft's general one (a few Windows programs carry it).</summary>
    public static bool IsMicrosoft(string? signer) =>
        IsWindows(signer) || string.Equals(signer, "Microsoft Corporation", StringComparison.OrdinalIgnoreCase);
}

/// <summary>Names that belong to Windows, used to spot look-alikes and the processes that have no program file.</summary>
public static class WindowsNames
{
    /// <summary>
    /// Core Windows programs that malware likes to be mistaken for. Each lives in the Windows
    /// folder and is signed by Windows; the same name anywhere else is an impersonation.
    /// </summary>
    public static IReadOnlySet<string> CoreBinaries { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe",
        "wininit.exe", "explorer.exe", "dwm.exe", "taskhostw.exe", "conhost.exe", "rundll32.exe",
        "spoolsv.exe", "sihost.exe", "fontdrvhost.exe", "dllhost.exe", "ctfmon.exe",
        "RuntimeBroker.exe", "SearchIndexer.exe", "lsaiso.exe", "userinit.exe", "taskmgr.exe",
    };

    /// <summary>Processes the kernel runs that have no program file of their own.</summary>
    private static readonly HashSet<string> Fileless = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "[System Process]", "Registry", "Memory Compression", "Secure System",
        "vmmem", "vmmemWSL", "vmmemCmZygote",
    };

    /// <summary>
    /// True for the idle process (PID 0), the kernel (PID 4) and the kernel's file-less helpers.
    /// Only asked about processes for which Windows reports no program path at all: an ordinary
    /// program that merely calls itself "Registry" has a path and is judged by its file.
    /// </summary>
    public static bool IsKernelProcess(int pid, string name) => pid is 0 or 4 || Fileless.Contains(name);
}

/// <summary>
/// Turns the facts about a process into one of six verdicts, with the reasons. Pure logic: the
/// same facts always give the same verdict, so every rule here is unit-tested.
/// </summary>
/// <param name="fullRights">
/// True when the reader can open every process (the service, or an elevated administrator).
/// Without full rights a process that gives no path is "not inspected" rather than suspicious.
/// </param>
/// <param name="threats">The threat data; null (or empty) means nothing is known to be malware.</param>
public sealed class TrustClassifier(TrustedPublishers publishers, bool fullRights = true, IThreatLookup? threats = null)
{
    public Classification Classify(RawProcess process, FileReport? report, LocationClass location)
    {
        ArgumentNullException.ThrowIfNull(process);

        if (string.IsNullOrEmpty(process.Path) || report is null)
        {
            if (WindowsNames.IsKernelProcess(process.Pid, process.Name))
            {
                return Is(Verdict.System, ReasonCodes.Kernel, "Part of the Windows kernel; it has no program file.");
            }

            return fullRights
                ? Is(Verdict.Suspicious, ReasonCodes.NoImage, "Windows reports no program file for this process.")
                : new Classification(null, [new Reason(ReasonCodes.NotInspected, "Not inspected: reading this process needs administrator rights or the CrioIce service.")]);
        }

        if (!report.File.Exists)
        {
            return Is(Verdict.Suspicious, ReasonCodes.FileMissing, "The program file it was started from is no longer on disk.");
        }

        var signature = report.Signature;

        // Known bad beats everything else: a match is a fact about this exact file or certificate.
        if (threats?.Malware(report.File.Sha256) is { } malware)
        {
            return Is(Verdict.Malicious, ReasonCodes.KnownMalware, malware.Label.Length > 0
                ? $"Its file is known malware: {malware.Label}."
                : "Its file is known malware.");
        }

        if (threats?.BadSigner(signature.Thumbprint) is { } signer)
        {
            return Is(Verdict.Malicious, ReasonCodes.MalwareSigner, signer.Label.Length > 0
                ? $"Signed with a certificate known to sign malware: {signer.Label}."
                : "Signed with a certificate known to sign malware.");
        }

        var reasons = new List<Reason>();
        var verdict = signature.State switch
        {
            SignatureState.Tampered => Add(reasons, Verdict.Suspicious, ReasonCodes.SignatureTampered, "The file was changed after it was signed."),
            SignatureState.Revoked => Add(reasons, Verdict.Suspicious, ReasonCodes.SignatureRevoked, "Its signing certificate was revoked."),
            SignatureState.Distrusted => Add(reasons, Verdict.Suspicious, ReasonCodes.SignatureDistrusted, "Its publisher or certificate is explicitly distrusted on this PC."),
            SignatureState.Expired => Add(reasons, Verdict.Unsigned, ReasonCodes.SignatureExpired, "Its signature expired and carries no time stamp."),
            SignatureState.UntrustedRoot => Add(reasons, Verdict.Unsigned, ReasonCodes.SignatureUntrustedRoot, "Signed with a certificate Windows does not trust (self-signed, for example)."),
            SignatureState.Invalid => Add(reasons, Verdict.Unsigned, ReasonCodes.SignatureInvalid, "It has a signature, but Windows could not verify it."),
            SignatureState.NotSigned => NotSigned(reasons, location),
            _ => Signed(reasons, signature, location),
        };

        // A core Windows name anywhere but the Windows folder, or not signed by Windows, is a disguise.
        var fileName = FileName(process.Path);
        if (WindowsNames.CoreBinaries.Contains(fileName)
            && !(location == LocationClass.Windows && signature.IsValid && TrustedPublishers.IsMicrosoft(signature.Signer)))
        {
            verdict = Verdict.Suspicious;
            reasons.Insert(0, new Reason(
                ReasonCodes.Impersonation,
                $"Named like the Windows program {fileName}, but it is not the Microsoft-signed file in the Windows folder."));
        }

        // Notes that do not change the verdict in phase 1; the heuristics engine (phase 4) scores them.
        if (!LocationClassifier.IsProtected(location) && location != LocationClass.Unknown)
        {
            reasons.Add(new Reason(ReasonCodes.UserWritableLocation, $"Runs from a place ordinary programs can write to ({Describe(location)})."));
        }

        if (report.Zone is { FromInternet: true })
        {
            reasons.Add(new Reason(ReasonCodes.FromInternet, "The file was downloaded from the internet."));
        }

        return new Classification(verdict, reasons);
    }

    private Verdict Signed(List<Reason> reasons, SignatureInfo signature, LocationClass location)
    {
        var how = signature.Kind == SignatureKind.Catalog ? "through a Windows catalog" : "in the file";
        if (TrustedPublishers.IsWindows(signature.Signer))
        {
            return location == LocationClass.Windows
                ? Add(reasons, Verdict.System, ReasonCodes.WindowsSigned, $"Signed by {signature.Signer} ({how}) and in the Windows folder.")
                : Add(reasons, Verdict.Trusted, ReasonCodes.WindowsSignedElsewhere, $"Signed by {signature.Signer} ({how}), but running from outside the Windows folder.");
        }

        // Some publishers sign under a product name (Microsoft's ".NET"): the certificate's organization names them.
        if (publishers.IsTrusted(signature.Signer))
        {
            return Add(reasons, Verdict.Trusted, ReasonCodes.TrustedPublisher, $"Signed by {signature.Signer} ({how}), a known publisher.");
        }

        return publishers.IsTrusted(signature.Organization)
            ? Add(reasons, Verdict.Trusted, ReasonCodes.TrustedPublisher, $"Signed by {signature.Signer} of {signature.Organization} ({how}), a known publisher.")
            : Add(reasons, Verdict.SignedUnknownPublisher, ReasonCodes.UnknownPublisher, $"Validly signed by {signature.Signer ?? "an unnamed publisher"} ({how}); CrioIce has no rating for this publisher yet.");
    }

    private static Verdict NotSigned(List<Reason> reasons, LocationClass location) =>
        location == LocationClass.StoreApp
            ? Add(reasons, Verdict.SignedUnknownPublisher, ReasonCodes.StorePackage, "A Microsoft Store app. Store packages are signed as a whole; CrioIce does not check package signatures yet.")
            : Add(reasons, Verdict.Unsigned, ReasonCodes.NotSigned, "The file has no signature.");

    private static Verdict Add(List<Reason> reasons, Verdict verdict, string code, string text)
    {
        reasons.Add(new Reason(code, text));
        return verdict;
    }

    private static Classification Is(Verdict verdict, string code, string text) => new(verdict, [new Reason(code, text)]);

    private static string FileName(string path)
    {
        var cut = path.LastIndexOfAny(['\\', '/']);
        return cut < 0 ? path : path[(cut + 1)..];
    }

    private static string Describe(LocationClass location) => location switch
    {
        LocationClass.ProgramData => "ProgramData",
        LocationClass.UserProfile => "a user's profile",
        LocationClass.Downloads => "a Downloads folder",
        LocationClass.Temp => "a temporary folder",
        LocationClass.Removable => "a removable drive",
        LocationClass.Network => "a network location",
        _ => "outside the protected folders",
    };
}
