using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using CrioIce.Core;

namespace CrioIce.App.Pages;

/// <summary>The overview: one sentence on how the PC looks, a count per verdict, and what to look at first.</summary>
public partial class DashboardPage : UserControl
{
    private const int MaxAttention = 8;

    private readonly MainWindow _window;

    internal DashboardPage(MainWindow window)
    {
        InitializeComponent();
        _window = window;
        ProcessMenu.Attach(AttentionList, window);

        // The short list never scrolls by itself: let the mouse wheel over it scroll the page.
        AttentionList.PreviewMouseWheel += (_, e) =>
        {
            e.Handled = true;
            AttentionCard.RaiseEvent(new MouseWheelEventArgs(e.MouseDevice, e.Timestamp, e.Delta) { RoutedEvent = MouseWheelEvent });
        };
    }

    internal void Show(Inventory inventory, bool loaded)
    {
        ThreatDataText.Text = _window.Model.Mode == DataMode.Sample ? "Threat data: sample."
            : _window.Model.ThreatData is not { } data ? "Threat data: none installed yet, so known malware is not recognised by its fingerprint."
            : DateTime.UtcNow - data.BuiltUtc > TimeSpan.FromDays(7)
                ? $"Threat data: version {data.Version} of {data.BuiltUtc.ToLocalTime():d} with {data.MalwareHashes:N0} known-malware fingerprints. It is more than 7 days old."
                : $"Threat data: version {data.Version} of {data.BuiltUtc.ToLocalTime():d} with {data.MalwareHashes:N0} known-malware fingerprints.";

        var drivers = _window.Model.Drivers;
        var badDrivers = drivers.Count(d => d.Flag is DriverFlag.Malicious);
        var weakDrivers = drivers.Count(d => d.Flag is DriverFlag.Vulnerable or DriverFlag.NotSigned);
        DriverAlert.Visibility = badDrivers + weakDrivers > 0 ? Visibility.Visible : Visibility.Collapsed;
        DriverAlertText.Text = badDrivers > 0
            ? (badDrivers == 1 ? "A known malicious kernel driver is running." : $"{badDrivers} known malicious kernel drivers are running.")
            : (weakDrivers == 1 ? "1 running kernel driver is known vulnerable or not signed." : $"{weakDrivers} running kernel drivers are known vulnerable or not signed.");

        var counts = inventory.Processes.Where(p => p.Verdict is not null).GroupBy(p => p.Verdict!.Value).ToDictionary(g => g.Key, g => g.Count());
        int Count(Verdict verdict) => counts.GetValueOrDefault(verdict);

        TotalNumber.Text = inventory.Processes.Count.ToString(System.Globalization.CultureInfo.CurrentCulture);
        var tiles = VerdictUi.All.Select(v => new VerdictTile(v, Count(v))).ToList();
        if (inventory.NotInspected > 0)
        {
            tiles.Add(new VerdictTile(null, inventory.NotInspected));
        }

        Tiles.ItemsSource = tiles;

        var unsafeProcesses = inventory.Processes.Where(p => !Classification.IsSafeSource(p.Verdict))
            .OrderByDescending(p => ProcessFilter.Severity(p.Verdict))
            .ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
        AttentionList.ItemsSource = unsafeProcesses.Take(MaxAttention).Select(p => new ProcessRow(p)).ToList();
        AttentionList.Visibility = unsafeProcesses.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        AttentionEmpty.Visibility = loaded && unsafeProcesses.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        ShowAllButton.Visibility = unsafeProcesses.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        AttentionMore.Text = $"and {unsafeProcesses.Count - MaxAttention} more";
        AttentionMore.Visibility = unsafeProcesses.Count > MaxAttention ? Visibility.Visible : Visibility.Collapsed;

        var malicious = Count(Verdict.Malicious);
        var suspicious = Count(Verdict.Suspicious);
        var unrated = Count(Verdict.Unsigned) + Count(Verdict.SignedUnknownPublisher);
        Verdict? worst;
        if (!loaded)
        {
            (StatusTitle.Text, StatusText.Text, worst) = ("Reading the running processes...", string.Empty, null);
        }
        else if (inventory.Processes.Count == 0)
        {
            (StatusTitle.Text, StatusText.Text, worst) = ("No inventory yet", "Waiting for the first look at the running processes.", null);
        }
        else if (malicious > 0)
        {
            (StatusTitle.Text, StatusText.Text, worst) = (
                malicious == 1 ? "Known malware is running" : $"{malicious} known-malware processes are running",
                "Open the process to see where it is and what started it.", Verdict.Malicious);
        }
        else if (suspicious > 0)
        {
            (StatusTitle.Text, StatusText.Text, worst) = (
                suspicious == 1 ? "1 process looks suspicious" : $"{suspicious} processes look suspicious",
                "Something about the file or its signature is wrong. Open it to see why.", Verdict.Suspicious);
        }
        else if (unrated > 0)
        {
            (StatusTitle.Text, StatusText.Text, worst) = (
                "Nothing suspicious found",
                unrated == 1 ? "1 process is not from a known safe source. That is common, and worth a look." : $"{unrated} processes are not from a known safe source. That is common, and worth a look.",
                Verdict.Unsigned);
        }
        else
        {
            (StatusTitle.Text, StatusText.Text, worst) = ("Everything running is from a safe source", "Each process is part of Windows or signed by a known publisher.", Verdict.System);
        }

        StatusDot.Fill = worst is null && !loaded ? (Brush)FindResource("Text3Brush") : VerdictUi.BrushOf(worst ?? Verdict.System);
    }

    private void OnTile(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is VerdictTile tile)
        {
            // "Not inspected" has no verdict to filter by: show everything not from a safe source.
            _window.ShowProcesses(tile.Verdict, unsafeOnly: tile.Verdict is null);
        }
    }

    private void OnShowDrivers(object sender, RoutedEventArgs e) => _window.ShowFlaggedDrivers();

    private void OnShowUnsafe(object sender, RoutedEventArgs e) => _window.ShowProcesses(null, unsafeOnly: true);

    private void OnOpen(object sender, MouseButtonEventArgs e) => OpenSelected();

    private void OnListKey(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            OpenSelected();
            e.Handled = true;
        }
    }

    private void OpenSelected()
    {
        if (AttentionList.SelectedItem is ProcessRow row)
        {
            _window.ShowDetails(row.Process);
        }
    }
}

/// <summary>A verdict and how many processes have it, for a dashboard tile.</summary>
internal sealed class VerdictTile(Verdict? verdict, int count)
{
    public Verdict? Verdict { get; } = verdict;

    public int Count { get; } = count;

    public string VerdictLabel { get; } = VerdictUi.Label(verdict);

    public string Description { get; } = VerdictUi.Describe(verdict);

    public Brush VerdictBrush { get; } = VerdictUi.BrushOf(verdict);

    /// <summary>The count is colored only when it is not zero and the verdict is a warning.</summary>
    public Brush CountBrush { get; } = count > 0 && verdict is Core.Verdict.Unsigned or Core.Verdict.Suspicious or Core.Verdict.Malicious
        ? VerdictUi.BrushOf(verdict)
        : (Brush)Application.Current.FindResource("TextBrush");

    public string Hint { get; } = $"Show the {VerdictUi.Label(verdict).ToLowerInvariant()} processes";

    public string Accessible { get; } = $"{VerdictUi.Label(verdict)}: {count}";
}
