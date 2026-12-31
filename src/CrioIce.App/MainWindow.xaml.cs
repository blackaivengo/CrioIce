using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using CrioIce.App.Pages;
using CrioIce.Core;

namespace CrioIce.App;

/// <summary>The app's window: navigation on the left, one page on the right.</summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1001:Types that own disposable fields should be disposable",
    Justification = "The model is disposed when the window closes.")]
public partial class MainWindow : Window
{
    private readonly AppModel _model;
    private readonly DashboardPage _dashboard;
    private readonly ProcessesPage _processes;
    private readonly DriversPage _driversPage;
    private readonly AlertsPage _alertsPage;

    internal MainWindow(AppOptions options)
    {
        InitializeComponent();
        TitleBar.Attach(this);
        _model = new AppModel(options.Mode, Dispatcher);
        _dashboard = new DashboardPage(this);
        _processes = new ProcessesPage(this);
        _driversPage = new DriversPage();
        _alertsPage = new AlertsPage(this);
        _model.Updated += (_, _) => ShowData();
        ThemeManager.Changed += OnThemeChanged;
        Closed += (_, _) =>
        {
            ThemeManager.Changed -= OnThemeChanged;
            _model.Dispose();
        };

        ShowThemeIcon();
        if (options.Page == "processes")
        {
            NavProcesses.IsChecked = true;
        }
        else if (options.Page == "drivers")
        {
            NavDrivers.IsChecked = true;
        }
        else if (options.Page == "alerts")
        {
            NavAlerts.IsChecked = true;
        }
        else
        {
            NavDashboard.IsChecked = true;
        }

        _model.Start();
    }

    internal AppModel Model => _model;

    /// <summary>Opens the Processes page showing one verdict, or everything not from a safe source.</summary>
    internal void ShowProcesses(Verdict? verdict, bool unsafeOnly)
    {
        _processes.SetFilter(verdict, unsafeOnly);
        NavProcesses.IsChecked = true;
    }

    /// <summary>Opens the details of the process an alert is about, if it is still running. False when it has ended.</summary>
    internal bool ShowAlertProcess(Alert alert)
    {
        if (alert.Kind == AlertKind.Driver)
        {
            ShowFlaggedDrivers();
            return true;
        }

        if (_model.Inventory.Processes.FirstOrDefault(p => p.Key == alert.Subject) is not { } process)
        {
            return false;
        }

        ShowDetails(process);
        return true;
    }

    /// <summary>Opens the Drivers page showing the drivers with a finding.</summary>
    internal void ShowFlaggedDrivers()
    {
        _driversPage.ShowFlaggedOnly(true);
        NavDrivers.IsChecked = true;
    }

    /// <summary>Opens the details of one process in its own window.</summary>
    internal ProcessDetailsWindow ShowDetails(ProcessRecord process)
    {
        var window = new ProcessDetailsWindow(process, _model.Inventory, this) { Owner = this };
        window.Show();
        return window;
    }

    /// <summary>Opens every page once with data, so a mistake in a page shows. Used by the build's page check.</summary>
    internal void OpenEveryPage()
    {
        ShowData();
        NavProcesses.IsChecked = true;
        _processes.ShowTree(true);
        _processes.ShowTree(false);
        NavAlerts.IsChecked = true;
        NavDrivers.IsChecked = true;
        _driversPage.ShowFlaggedOnly(true);
        _driversPage.ShowFlaggedOnly(false);
        NavDashboard.IsChecked = true;
        UpdateLayout();
        foreach (var process in _model.Inventory.Processes)
        {
            var details = ShowDetails(process);
            details.UpdateLayout();
            details.Close();
        }
    }

    private void OnNav(object sender, RoutedEventArgs e)
    {
        if (_dashboard is null || _processes is null || _driversPage is null || _alertsPage is null)
        {
            return;   // raised while the window is still being built
        }

        if (ReferenceEquals(sender, NavProcesses))
        {
            PageHost.Content = _processes;
            PageTitle.Text = "Processes";
        }
        else if (ReferenceEquals(sender, NavDrivers))
        {
            PageHost.Content = _driversPage;
            PageTitle.Text = "Drivers";
        }
        else if (ReferenceEquals(sender, NavAlerts))
        {
            PageHost.Content = _alertsPage;
            PageTitle.Text = "Alerts";
        }
        else
        {
            PageHost.Content = _dashboard;
            PageTitle.Text = "Dashboard";
        }

        ShowData();
    }

    private void ShowData()
    {
        var inventory = _model.Inventory;
        var offline = _model.Mode == DataMode.Service && _model.Loaded && !_model.Connected;
        OfflineBanner.Visibility = offline ? Visibility.Visible : Visibility.Collapsed;

        SourceCaption.Text = _model.Mode == DataMode.Service ? "Service" : "Source";
        (SourceText.Text, var dot) = _model.Mode switch
        {
            DataMode.Sample => ("Sample data", "Text3Brush"),
            DataMode.Local when !_model.Loaded => ("Inspecting...", "Text3Brush"),
            DataMode.Local => ("Direct inspection", "IceBrush"),
            _ when !_model.Loaded => ("Connecting...", "Text3Brush"),
            _ when _model.Connected => ("Running", "IceBrush"),
            _ => ("Not running", "FireBrush"),
        };
        SourceDot.SetResourceReference(System.Windows.Shapes.Shape.FillProperty, dot);
        SourceNote.Text = _model.Mode switch
        {
            DataMode.Local when _model.Limited => "Without administrator rights, other accounts' processes cannot be read.",
            DataMode.Local => "A one-off look with your rights. The service is what watches continuously.",
            DataMode.Sample => "Made-up processes, not this PC.",
            _ => string.Empty,
        };
        SourceNote.Visibility = SourceNote.Text.Length > 0 ? Visibility.Visible : Visibility.Collapsed;

        NavAlerts.Content = _model.Alerts.Count > 0 ? $"Alerts ({_model.Alerts.Count})" : "Alerts";
        PageSubtitle.Text = !_model.Loaded ? "Reading the running processes..."
            : inventory.TakenUtc == DateTime.MinValue ? "No inventory yet."
            : $"{inventory.Processes.Count} processes, checked at {inventory.TakenUtc.ToLocalTime():T}";

        if (ReferenceEquals(PageHost.Content, _processes))
        {
            _processes.Show(inventory);
        }
        else if (ReferenceEquals(PageHost.Content, _driversPage))
        {
            _driversPage.Show(_model.Drivers, _model.Loaded);
        }
        else if (ReferenceEquals(PageHost.Content, _alertsPage))
        {
            _alertsPage.Show(_model.Alerts, _model.Loaded);
        }
        else
        {
            _dashboard.Show(inventory, _model.Loaded);
        }
    }

    private void OnThemeChanged(object? sender, EventArgs e)
    {
        ShowThemeIcon();
        ShowData();   // rows carry their verdict colors: build them again in the new theme's
    }

    private void ShowThemeIcon() =>
        ThemeButton.Content = (Geometry)FindResource(ThemeManager.IsDark ? "IconSun" : "IconMoon");

    private void OnToggleTheme(object sender, RoutedEventArgs e) => ThemeManager.Toggle();

    private void OnRefresh(object sender, RoutedEventArgs e) => _model.Refresh();

    private void OnUseLocal(object sender, RoutedEventArgs e) => _model.UseLocal();
}
