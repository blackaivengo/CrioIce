using CrioIce.Core;

namespace CrioIce.App;

/// <summary>
/// Made-up processes covering every verdict. The build opens every page with them (so a mistake
/// in a page shows without a real PC behind it) and takes its screenshots from them.
/// </summary>
internal static class SampleData
{
    private const string User = "S-1-5-21-1000-1000-1000-1001";
    private const string Sys = "S-1-5-18";

    public static Inventory Create()
    {
        var start = new DateTime(2026, 12, 31, 8, 0, 0, DateTimeKind.Utc);
        var windows = Signed("Microsoft Windows Publisher", "Microsoft Corporation", SignatureKind.Catalog);
        List<ProcessRecord> list =
        [
            new(ProcessRecord.KeyOf(4, null), 4, 0, "System", null, null, null, null, 0, IntegrityLevel.Unknown, null, null, null, null,
                LocationClass.Unknown, null, Verdict.System, [new Reason(ReasonCodes.Kernel, "Part of the Windows kernel; it has no program file.")]),
            Make(612, 4, "smss.exe", @"C:\Windows\System32\smss.exe", Sys, 0, windows, LocationClass.Windows, Verdict.System, "Microsoft Corporation",
                "Signed by Microsoft Windows Publisher (through a Windows catalog) and in the Windows folder."),
            Make(980, 612, "services.exe", @"C:\Windows\System32\services.exe", Sys, 1, windows, LocationClass.Windows, Verdict.System, "Microsoft Corporation",
                "Signed by Microsoft Windows Publisher (through a Windows catalog) and in the Windows folder."),
            Make(1204, 980, "svchost.exe", @"C:\Windows\System32\svchost.exe", Sys, 2, windows, LocationClass.Windows, Verdict.System, "Microsoft Corporation",
                "Signed by Microsoft Windows Publisher (through a Windows catalog) and in the Windows folder."),
            Make(1388, 980, "svchost.exe", @"C:\Windows\System32\svchost.exe", Sys, 2, windows, LocationClass.Windows, Verdict.System, "Microsoft Corporation",
                "Signed by Microsoft Windows Publisher (through a Windows catalog) and in the Windows folder."),
            Make(5120, 4990, "explorer.exe", @"C:\Windows\explorer.exe", User, 5, Signed("Microsoft Windows", "Microsoft Corporation"), LocationClass.Windows, Verdict.System, "Microsoft Corporation",
                "Signed by Microsoft Windows (in the file) and in the Windows folder."),
            Make(6200, 5120, "chrome.exe", @"C:\Program Files\Google\Chrome\Application\chrome.exe", User, 12, Signed("Google LLC", "Google LLC"), LocationClass.ProgramFiles, Verdict.Trusted, "Google LLC",
                "Signed by Google LLC (in the file), a known publisher."),
            Make(6312, 6200, "chrome.exe", @"C:\Program Files\Google\Chrome\Application\chrome.exe", User, 12, Signed("Google LLC", "Google LLC"), LocationClass.ProgramFiles, Verdict.Trusted, "Google LLC",
                "Signed by Google LLC (in the file), a known publisher."),
            Make(7044, 5120, "devenv.exe", @"C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\devenv.exe", User, 20, Signed("Microsoft Corporation", "Microsoft Corporation"), LocationClass.ProgramFiles, Verdict.Trusted, "Microsoft Corporation",
                "Signed by Microsoft Corporation (in the file), a known publisher."),
            Make(7400, 5120, "notesync.exe", @"C:\Program Files\NoteSync\notesync.exe", User, 25, Signed("Northwind Software GmbH", "Northwind Software GmbH"), LocationClass.ProgramFiles, Verdict.SignedUnknownPublisher, "Northwind Software GmbH",
                "Validly signed by Northwind Software GmbH (in the file); CrioIce has no rating for this publisher yet."),
            Make(8120, 5120, "portable-editor.exe", @"C:\Users\ann\Tools\portable-editor.exe", User, 31, SignatureInfo.NotSigned, LocationClass.UserProfile, Verdict.Unsigned, "Example Tools",
                "The file has no signature.", "Runs from a place ordinary programs can write to (a user's profile)."),
            Make(8344, 6200, "setup-helper.exe", @"C:\Users\ann\Downloads\setup-helper.exe", User, 40, SignatureInfo.NotSigned, LocationClass.Downloads, Verdict.Unsigned, null,
                "The file has no signature.", "Runs from a place ordinary programs can write to (a Downloads folder).", "The file was downloaded from the internet."),
            Make(9012, 8344, "svchost.exe", @"C:\Users\ann\AppData\Roaming\svchost.exe", User, 41, SignatureInfo.NotSigned, LocationClass.UserProfile, Verdict.Suspicious, null,
                "Named like the Windows program svchost.exe, but it is not the Microsoft-signed file in the Windows folder.", "The file has no signature.", "Runs from a place ordinary programs can write to (a user's profile)."),
            Make(9300, 9012, "updater.exe", @"C:\Users\ann\AppData\Local\Temp\updater.exe", User, 42, SignatureInfo.NotSigned, LocationClass.Temp, Verdict.Malicious, null,
                "Its fingerprint matches known malware (sample data: the threat database arrives in a later version).", "Runs from a place ordinary programs can write to (a temporary folder)."),
        ];
        return new Inventory(list, DateTime.UtcNow, 184);

        ProcessRecord Make(int pid, int parent, string name, string path, string sid, int minute, SignatureInfo signature, LocationClass location, Verdict verdict, string? company, params string[] reasons)
        {
            var started = start.AddMinutes(minute);
            return new ProcessRecord(
                ProcessRecord.KeyOf(pid, started), pid, parent, name, path,
                sid == User ? $"\"{path}\"" : null,
                sid, sid == User ? @"DESKTOP-ICE\ann" : @"NT AUTHORITY\SYSTEM", sid == User ? 1 : 0,
                sid == User ? IntegrityLevel.Medium : IntegrityLevel.System, sid != User, started,
                new FileFacts(path, true, 1_482_752 + (pid * 16), started.AddDays(-40), started.AddDays(-90),
                    Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(path))),
                    company, company is null ? null : name[..^4], "1.4.2.0", name, null),
                signature, location,
                location == LocationClass.Downloads ? new ZoneInfo(3, "https://downloads.example.com/setup-helper.exe") : null,
                verdict,
                [.. reasons.Select((text, index) => new Reason($"sample-{index}", text))]);
        }
    }

    private static SignatureInfo Signed(string signer, string organization, SignatureKind kind = SignatureKind.Embedded) =>
        new(SignatureState.Valid, kind, 0, signer, organization, "Example Code Signing CA",
            new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc), new DateTime(2027, 1, 1, 0, 0, 0, DateTimeKind.Utc),
            "0123456789ABCDEF0123456789ABCDEF01234567",
            kind == SignatureKind.Catalog ? @"C:\Windows\System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\Microsoft-Windows-Client.cat" : null);
}
