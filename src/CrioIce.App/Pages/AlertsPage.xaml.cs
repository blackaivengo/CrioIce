using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using CrioIce.Core;

namespace CrioIce.App.Pages;

/// <summary>What CrioIce has alerted on, newest first.</summary>
public partial class AlertsPage : UserControl
{
    private readonly MainWindow _window;

    internal AlertsPage(MainWindow window)
    {
        InitializeComponent();
        _window = window;
    }

    internal void Show(IReadOnlyList<Alert> alerts, bool loaded)
    {
        var selected = (Table.SelectedItem as AlertRow)?.Alert.Id;
        var rows = alerts.Select(a => new AlertRow(a)).ToList();
        Table.ItemsSource = rows;
        if (selected is not null && rows.FirstOrDefault(r => r.Alert.Id == selected) is { } again)
        {
            Table.SelectedItem = again;
        }

        Empty.Text = loaded ? "No alerts. Nothing suspicious has been seen." : "Reading...";
        Empty.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        CountText.Text = rows.Count == 1 ? "1 alert" : $"{rows.Count} alerts";
    }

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
        if (Table.SelectedItem is AlertRow row && !_window.ShowAlertProcess(row.Alert))
        {
            MessageBox.Show(
                _window,
                $"{row.Alert.Name} is no longer running.\n\n{row.Everything}\n\n{row.Path}",
                row.Title, MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }
}
