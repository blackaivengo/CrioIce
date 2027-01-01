using System.Security.AccessControl;
using System.Security.Principal;

namespace CrioIce.Core;

/// <summary>
/// CrioIce's data folder, %ProgramData%\CrioIce. The service acts on what it keeps there (which
/// programs are allowed, what is in quarantine), so nobody but SYSTEM and administrators may
/// write to it. Windows lets any user create folders under %ProgramData%, so a folder that is
/// already there is not trusted: it is taken over and everything in it is reset.
/// </summary>
public static class DataFolder
{
    /// <summary>%ProgramData%\CrioIce.</summary>
    public static string Root { get; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "CrioIce");

    /// <summary>
    /// Creates the folder, or takes an existing one over: owner Administrators, full control for
    /// SYSTEM and administrators only, and everything inside inherits exactly that. Links inside
    /// are removed, not followed. Throws when the folder cannot be secured; it must then not be used.
    /// </summary>
    /// <param name="usersMayRead">Whether ordinary users may read what is kept here.</param>
    public static void Secure(string folder, bool usersMayRead)
    {
        ArgumentException.ThrowIfNullOrEmpty(folder);
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        const InheritanceFlags Inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, Inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(administrators, FileSystemRights.FullControl, Inherit, PropagationFlags.None, AccessControlType.Allow));
        if (usersMayRead)
        {
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.ReadAndExecute, Inherit, PropagationFlags.None, AccessControlType.Allow));
        }

        security.SetOwner(administrators);

        var info = new DirectoryInfo(folder);
        if (!info.Exists)
        {
            info.Create(security);
            return;
        }

        if (info.Attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            throw new IOException($"{folder} is a link to another place, not a folder. Remove it and start CrioIce again.");
        }

        info.SetAccessControl(security);
        ResetChildren(info, administrators, depth: 0);
    }

    private static void ResetChildren(DirectoryInfo folder, SecurityIdentifier owner, int depth)
    {
        foreach (var entry in folder.EnumerateFileSystemInfos())
        {
            if (entry.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                entry.Delete();   // the link itself, never what it points to
                continue;
            }

            try
            {
                if (entry is DirectoryInfo directory)
                {
                    var plain = new DirectorySecurity();
                    plain.SetOwner(owner);
                    plain.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);
                    directory.SetAccessControl(plain);
                    if (depth < 8)
                    {
                        ResetChildren(directory, owner, depth + 1);
                    }
                    else
                    {
                        directory.Delete(recursive: true);   // nothing of CrioIce's is this deep
                    }
                }
                else
                {
                    var plain = new FileSecurity();
                    plain.SetOwner(owner);
                    plain.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);
                    ((FileInfo)entry).SetAccessControl(plain);
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or InvalidOperationException or IOException)
            {
                // Something planted here that will not be taken over: it goes, or the folder is not used.
                if (entry is DirectoryInfo directory)
                {
                    directory.Delete(recursive: true);
                }
                else
                {
                    entry.Delete();
                }
            }
        }
    }
}
