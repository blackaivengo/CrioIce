using System.IO;

namespace CrioIce.App;

/// <summary>
/// This user's choices for the app, kept in %LocalAppData%\CrioIce\ui.txt as name=value lines.
/// Losing the file only loses the choices, so every problem reading or writing it is ignored.
/// </summary>
internal static class Prefs
{
    private static readonly string File = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CrioIce", "ui.txt");

    public static string Theme { get; set; } = ThemeManager.FollowWindows;

    public static void Load()
    {
        try
        {
            if (!System.IO.File.Exists(File))
            {
                return;
            }

            foreach (var line in System.IO.File.ReadLines(File).Take(100))
            {
                var parts = line.Split('=', 2, StringSplitOptions.TrimEntries);
                if (parts is ["theme", var theme])
                {
                    Theme = theme;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    public static void Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(File)!);
            System.IO.File.WriteAllText(File, $"theme={Theme}{Environment.NewLine}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }
}
