using System.Windows;
using System.Windows.Controls;
using CrioIce.Core;

namespace CrioIce.App.Pages;

/// <summary>The running kernel drivers, those with a finding first.</summary>
public partial class DriversPage : UserControl
{
    private IReadOnlyList<DriverRecord> _drivers = [];
    private bool _loaded;

    internal DriversPage()
    {
        InitializeComponent();
    }

    /// <summary>Shows only the drivers with a finding (or all of them).</summary>
    internal void ShowFlaggedOnly(bool flagged)
    {
        (flagged ? ShowFlagged : ShowAll).IsChecked = true;
        Rebuild();
    }

    internal void Show(IReadOnlyList<DriverRecord> drivers, bool loaded)
    {
        _drivers = drivers;
        _loaded = loaded;
        Rebuild();
    }

    private void Rebuild()
    {
        var flaggedOnly = ShowFlagged.IsChecked == true;
        var selected = (Table.SelectedItem as DriverRow)?.Driver.Name;
        var rows = _drivers
            .Where(d => !flaggedOnly || d.Flag != DriverFlag.None)
            .OrderByDescending(d => d.Flag)
            .ThenBy(d => d.Name, StringComparer.OrdinalIgnoreCase)
            .Select(d => new DriverRow(d))
            .ToList();
        Table.ItemsSource = rows;
        if (selected is not null && rows.FirstOrDefault(r => r.Driver.Name == selected) is { } again)
        {
            Table.SelectedItem = again;
        }

        var flagged = _drivers.Count(d => d.Flag != DriverFlag.None);
        Empty.Text = !_loaded ? "Reading the running drivers..."
            : _drivers.Count == 0 ? "No drivers were read yet."
            : "No running driver has a finding.";
        Empty.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        CountText.Text = flagged == 0
            ? $"{_drivers.Count} drivers, none with a finding"
            : $"{_drivers.Count} drivers, {flagged} with a finding";
    }

    private void OnFilter(object sender, RoutedEventArgs e) => Rebuild();
}
