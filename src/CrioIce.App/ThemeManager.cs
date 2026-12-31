using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using Microsoft.Win32;

namespace CrioIce.App;

/// <summary>
/// Light / dark / follow-Windows theme, the same way CrioFire does it. Swaps the theme dictionary
/// at index 0 of the app's resources (every color is a DynamicResource, so the whole UI restyles
/// live), matches the Windows title bar, and remembers the choice. While a Windows contrast theme
/// is on, the HighContrast dictionary (the contrast theme's own colors) replaces both.
/// </summary>
internal static class ThemeManager
{
    public const string FollowWindows = "system";
    public const string Light = "light";
    public const string Dark = "dark";

    public static string Choice { get; private set; } = FollowWindows;

    public static bool IsDark { get; private set; } = true;

    /// <summary>A Windows contrast theme is on: its colors are used, whatever the choice.</summary>
    public static bool IsHighContrast => SystemParameters.HighContrast;

    /// <summary>Glow and shadows are drawn now.</summary>
    public static bool HasGlow { get; private set; } = true;

    public static event EventHandler? Changed;

    /// <param name="forThisRun">"light" or "dark" from the command line: used without being saved.</param>
    public static void Initialize(string? forThisRun = null)
    {
        Apply(forThisRun ?? Prefs.Theme, save: false);
        ApplyGlow();
        RenderCapability.TierChanged += (_, _) => Application.Current?.Dispatcher.BeginInvoke(() => ApplyGlow());
        SystemEvents.SessionSwitch += (_, _) => Application.Current?.Dispatcher.BeginInvoke(() => ApplyGlow());   // Remote Desktop began or ended
        SystemEvents.UserPreferenceChanged += (_, e) =>
        {
            if (Choice == FollowWindows && e.Category == UserPreferenceCategory.General)
            {
                Application.Current?.Dispatcher.BeginInvoke(() => Apply(FollowWindows, save: false));
            }
        };
        SystemParameters.StaticPropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(SystemParameters.HighContrast))
            {
                Application.Current?.Dispatcher.BeginInvoke(() => Apply(Choice, save: false));
            }
        };
    }

    /// <summary>
    /// Leaves glow and shadows out where Windows draws on the processor: without a graphics card
    /// (most servers), or over Remote Desktop. There they make every change on screen slow.
    /// </summary>
    public static void ApplyGlow()
    {
        var glow = RenderCapability.Tier >> 16 >= 2 && !SystemParameters.IsRemoteSession && !IsHighContrast;
        if (glow != HasGlow)
        {
            HasGlow = glow;
            Application.Current.Resources.MergedDictionaries[2] = new ResourceDictionary { Source = new Uri($"pack://application:,,,/Themes/{(glow ? "Glow" : "NoGlow")}.xaml") };
        }
    }

    public static void Toggle() => Apply(IsDark ? Light : Dark);

    public static void Apply(string choice, bool save = true)
    {
        Choice = choice is Light or Dark ? choice : FollowWindows;
        IsDark = Choice switch
        {
            Light => false,
            Dark => true,
            _ => WindowsUsesDarkApps(),
        };

        var name = IsHighContrast ? "HighContrast" : IsDark ? "Dark" : "Light";
        Application.Current.Resources.MergedDictionaries[0] = new ResourceDictionary { Source = new Uri($"pack://application:,,,/Themes/{name}.xaml") };

        foreach (Window window in Application.Current.Windows)
        {
            TitleBar.Apply(window, IsDark);
        }

        if (save)
        {
            Prefs.Theme = Choice;
            Prefs.Save();
        }

        Changed?.Invoke(null, EventArgs.Empty);
    }

    private static bool WindowsUsesDarkApps()
    {
        using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
        return key?.GetValue("AppsUseLightTheme") is int light && light == 0;
    }
}

/// <summary>Dark or light Windows title bar to match the theme (Windows 10 20H1+; caption color on Windows 11).</summary>
internal static partial class TitleBar
{
    private const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
    private const int DWMWA_CAPTION_COLOR = 35;
    private const int DWMWA_COLOR_DEFAULT = unchecked((int)0xFFFFFFFF);

    public static void Attach(Window window)
    {
        window.SourceInitialized += (_, _) => Apply(window, ThemeManager.IsDark);
    }

    public static void Apply(Window window, bool dark)
    {
        var hwnd = new WindowInteropHelper(window).Handle;
        if (hwnd == 0 || window.WindowStyle == WindowStyle.None)
        {
            return;
        }

        // A contrast theme draws its own title bar: undo ours.
        var contrast = ThemeManager.IsHighContrast;
        var value = dark && !contrast ? 1 : 0;
        _ = DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ref value, sizeof(int));
        var caption = contrast ? DWMWA_COLOR_DEFAULT
            : dark ? 0x00160C07 : 0x00F9F1E9;   // COLORREF 0x00BBGGRR of the window background
        _ = DwmSetWindowAttribute(hwnd, DWMWA_CAPTION_COLOR, ref caption, sizeof(int));
    }

    [LibraryImport("dwmapi.dll")]
    private static partial int DwmSetWindowAttribute(nint hwnd, int attribute, ref int value, int size);
}
