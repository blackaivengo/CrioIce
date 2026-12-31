using System.Windows;

namespace CrioIce.App;

/// <summary>
/// crioice-ui.exe: the CrioIce desktop app. It shows what the service found; it needs no
/// administrator rights and changes nothing on the PC.
/// </summary>
public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        var options = AppOptions.Parse(e.Args);
        if (options.CheckReport is not null)
        {
            BuildChecks.CheckPages(this, options);
            return;
        }

        Prefs.Load();
        ThemeManager.Initialize(options.Theme);
        var window = new MainWindow(options);
        MainWindow = window;
        window.Show();
        if (options.Screenshot is not null)
        {
            BuildChecks.Screenshot(this, window, options);
        }
    }
}
