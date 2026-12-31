using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using CrioIce.Core;

namespace CrioIce.App.Pages;

/// <summary>Every running process with its verdict: filtered, searched, as a list or as a parent-child tree.</summary>
public partial class ProcessesPage : UserControl
{
    private readonly MainWindow _window;
    private Inventory _inventory = Inventory.Empty;

    internal ProcessesPage(MainWindow window)
    {
        InitializeComponent();
        _window = window;
        ProcessMenu.Attach(Table, window);
    }

    /// <summary>Shows one verdict, or everything not from a safe source, or (null, false) everything.</summary>
    internal void SetFilter(Verdict? verdict, bool unsafeOnly)
    {
        var button = unsafeOnly ? FilterUnsafe : verdict switch
        {
            Verdict.System => FilterSystem,
            Verdict.Trusted => FilterTrusted,
            Verdict.SignedUnknownPublisher => FilterUnknown,
            Verdict.Unsigned => FilterUnsigned,
            Verdict.Suspicious => FilterSuspicious,
            Verdict.Malicious => FilterMalicious,
            _ => FilterAll,
        };
        button.IsChecked = true;
        SearchBox.Text = string.Empty;
        Rebuild();
    }

    internal void ShowTree(bool tree)
    {
        (tree ? ViewTree : ViewList).IsChecked = true;
        Rebuild();
    }

    internal void Show(Inventory inventory)
    {
        _inventory = inventory;
        Rebuild();
    }

    private (Verdict? Verdict, bool UnsafeOnly) Filter() =>
        FilterUnsafe.IsChecked == true ? (null, true)
        : FilterSystem.IsChecked == true ? (Verdict.System, false)
        : FilterTrusted.IsChecked == true ? (Verdict.Trusted, false)
        : FilterUnknown.IsChecked == true ? (Verdict.SignedUnknownPublisher, false)
        : FilterUnsigned.IsChecked == true ? (Verdict.Unsigned, false)
        : FilterSuspicious.IsChecked == true ? (Verdict.Suspicious, false)
        : FilterMalicious.IsChecked == true ? (Verdict.Malicious, false)
        : ((Verdict?)null, false);

    private void Rebuild()
    {
        var (verdict, unsafeOnly) = Filter();
        var selected = (Table.SelectedItem as ProcessRow)?.Process.Key;
        var matching = ProcessFilter.Apply(_inventory.Processes, verdict, unsafeOnly, SearchBox.Text).ToList();

        List<ProcessRow> rows;
        if (ViewTree.IsChecked == true)
        {
            // The tree keeps its shape: a process that does not match is left out, its children start a branch of their own.
            rows = [.. ProcessTree.Order(matching).Select(r => new ProcessRow(r.Process, r.Depth))];
        }
        else
        {
            rows = [.. matching
                .OrderByDescending(p => ProcessFilter.Severity(p.Verdict))
                .ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
                .ThenBy(p => p.Pid)
                .Select(p => new ProcessRow(p))];
        }

        Table.ItemsSource = rows;
        if (selected is not null && rows.FirstOrDefault(r => r.Process.Key == selected) is { } again)
        {
            Table.SelectedItem = again;   // the list is rebuilt every few seconds: keep the selection
        }

        Empty.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        CountText.Text = rows.Count == _inventory.Processes.Count
            ? $"{rows.Count} processes"
            : $"{rows.Count} of {_inventory.Processes.Count} processes";
    }

    private void OnFilter(object sender, RoutedEventArgs e) => Rebuild();

    private void OnView(object sender, RoutedEventArgs e) => Rebuild();

    private void OnSearchChanged(object sender, TextChangedEventArgs e)
    {
        SearchHint.Visibility = SearchBox.Text.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        if (IsLoaded)
        {
            Rebuild();
        }
    }

    private void OnDetails(object sender, RoutedEventArgs e) => OpenSelected();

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
        if (Table.SelectedItem is ProcessRow row)
        {
            _window.ShowDetails(row.Process);
        }
    }
}
