using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using CrioIce.Core;

namespace CrioIce.App;

/// <summary>
/// Everything CrioIce knows about one process, as it was when the window opened: the verdict and
/// its reasons, then who it is, what its file is, who signed it, where it came from, and its
/// parent and children.
/// </summary>
public partial class ProcessDetailsWindow : Window
{
    private readonly ProcessRecord _process;
    private readonly MainWindow _main;
    private readonly StringBuilder _text = new();

    internal ProcessDetailsWindow(ProcessRecord process, Inventory inventory, MainWindow main)
    {
        InitializeComponent();
        TitleBar.Attach(this);
        _process = process;
        _main = main;

        Title = $"{process.Name} (PID {process.Pid})";
        NameText.Text = process.Name;
        SubText.Text = $"PID {process.Pid}  ·  {VerdictUi.Describe(process.Verdict)}";
        Badge.Content = new ProcessRow(process);
        Reasons.ItemsSource = process.Reasons;
        _text.AppendLine(CultureInfo.InvariantCulture, $"{process.Name} (PID {process.Pid}): {VerdictUi.Label(process.Verdict)}");
        foreach (var reason in process.Reasons)
        {
            _text.AppendLine(CultureInfo.InvariantCulture, $"- {reason.Text}");
        }

        var file = process.File;
        var signature = process.Signature;
        Section("Process",
            ("Path", process.Path),
            ("Command line", process.CommandLine),
            ("Account", process.User ?? process.UserSid),
            ("Session", process.SessionId?.ToString(CultureInfo.CurrentCulture)),
            ("Integrity", VerdictUi.Integrity(process.Integrity)),
            ("Elevated", process.Elevated is { } elevated ? (elevated ? "Yes" : "No") : null),
            ("Started", process.StartUtc?.ToLocalTime().ToString("F", CultureInfo.CurrentCulture)));
        Section("File",
            ("SHA-256", file?.Sha256),
            ("Size", file is { Exists: true } ? $"{file.Size.ToString("N0", CultureInfo.CurrentCulture)} bytes" : null),
            ("Company", file?.Company is { } company ? $"{company} (claimed by the file)" : null),
            ("Product", file?.Product),
            ("Version", file?.FileVersion),
            ("Original name", file?.OriginalFileName),
            ("Description", file?.Description),
            ("Modified", file?.LastWriteUtc?.ToLocalTime().ToString("f", CultureInfo.CurrentCulture)),
            ("Created", file?.CreatedUtc?.ToLocalTime().ToString("f", CultureInfo.CurrentCulture)));
        Section("Signature",
            ("Status", VerdictUi.Signature(signature)),
            ("Signed by", signature?.Signer),
            ("Organization", signature?.Organization),
            ("Issued by", signature?.Issuer),
            ("Valid", signature is { ValidFromUtc: { } validFrom, ValidToUtc: { } validTo } ? $"{validFrom.ToLocalTime():d} to {validTo.ToLocalTime():d}" : null),
            ("Certificate", signature?.Thumbprint),
            ("Catalog", signature?.CatalogFile));
        Section("Origin",
            ("Location", VerdictUi.Location(process.Location)),
            ("Web zone", process.Zone is { } zone ? ZoneName(zone.ZoneId) : null),
            ("Downloaded from", process.Zone?.HostUrl),
            ("Linked from", process.Zone?.ReferrerUrl));

        var byPid = new Dictionary<int, ProcessRecord>();
        foreach (var other in inventory.Processes)
        {
            byPid.TryAdd(other.Pid, other);
        }

        var parent = ProcessTree.ParentOf(process, byPid);
        var children = inventory.Processes.Where(p => ReferenceEquals(ProcessTree.ParentOf(p, byPid), process)).ToList();
        Family(parent, children);

        CopyHashButton.IsEnabled = file?.Sha256 is not null;
        OpenFolderButton.IsEnabled = file is { Exists: true };
    }

    private static string ZoneName(int zone) => zone switch
    {
        0 => "This PC",
        1 => "Local intranet",
        2 => "Trusted sites",
        3 => "Internet",
        4 => "Restricted sites",
        _ => zone.ToString(CultureInfo.InvariantCulture),
    };

    /// <summary>A card of label and value rows; rows without a value are left out, and so is an empty card.</summary>
    private void Section(string title, params (string Label, string? Value)[] rows)
    {
        var shown = rows.Where(r => !string.IsNullOrWhiteSpace(r.Value)).ToList();
        if (shown.Count == 0)
        {
            return;
        }

        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(150) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        _text.AppendLine().AppendLine(title);
        foreach (var (label, value) in shown)
        {
            var row = grid.RowDefinitions.Count;
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var name = new TextBlock { Text = label, Margin = new Thickness(0, 5, 12, 5), FontSize = 13 };
            name.SetResourceReference(TextBlock.ForegroundProperty, "Text2Brush");
            Grid.SetRow(name, row);
            grid.Children.Add(name);

            // Paths, command lines and version texts come from other programs: shown as plain text, never interpreted.
            var text = new TextBox
            {
                Text = Printable(value!),
                IsReadOnly = true,
                BorderThickness = new Thickness(0),
                Background = Brushes.Transparent,
                TextWrapping = TextWrapping.Wrap,
                Padding = new Thickness(0),
                Margin = new Thickness(-2, 5, 0, 5),
                FontSize = 13,
                IsTabStop = false,
            };
            text.SetResourceReference(TextBox.ForegroundProperty, "TextBrush");
            System.Windows.Automation.AutomationProperties.SetName(text, label);
            Grid.SetRow(text, row);
            Grid.SetColumn(text, 1);
            grid.Children.Add(text);
            _text.AppendLine(CultureInfo.InvariantCulture, $"{label}: {Printable(value!)}");
        }

        AddCard(title, grid);
    }

    /// <summary>The parent and the children, each a link to its own details.</summary>
    private void Family(ProcessRecord? parent, List<ProcessRecord> children)
    {
        var panel = new StackPanel();
        if (parent is not null)
        {
            panel.Children.Add(Link("Started by", parent));
        }
        else if (_process.ParentPid > 0)
        {
            var gone = new TextBlock { Text = $"Started by PID {_process.ParentPid}, which is no longer running.", FontSize = 13, Margin = new Thickness(0, 3, 0, 3), TextWrapping = TextWrapping.Wrap };
            gone.SetResourceReference(TextBlock.ForegroundProperty, "Text2Brush");
            panel.Children.Add(gone);
        }

        foreach (var child in children.OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase).ThenBy(c => c.Pid).Take(40))
        {
            panel.Children.Add(Link("Started", child));
        }

        if (panel.Children.Count > 0)
        {
            AddCard("Family", panel);
        }
    }

    private DockPanel Link(string relation, ProcessRecord other)
    {
        var panel = new DockPanel { Margin = new Thickness(0, 2, 0, 2) };
        var label = new TextBlock { Text = relation, Width = 150, FontSize = 13, VerticalAlignment = VerticalAlignment.Center };
        label.SetResourceReference(TextBlock.ForegroundProperty, "Text2Brush");
        DockPanel.SetDock(label, Dock.Left);
        panel.Children.Add(label);

        var button = new Button
        {
            Content = $"{other.Name} (PID {other.Pid}), {VerdictUi.Label(other.Verdict).ToLowerInvariant()}",
            Style = (Style)FindResource("LinkButton"),
            HorizontalAlignment = HorizontalAlignment.Left,
            FontSize = 13,
        };
        button.Click += (_, _) => _main.ShowDetails(other);
        panel.Children.Add(button);
        return panel;
    }

    private void AddCard(string title, UIElement content)
    {
        var heading = new TextBlock { Text = title, Style = (Style)FindResource("H2"), Margin = new Thickness(0, 0, 0, 8) };
        var panel = new StackPanel();
        panel.Children.Add(heading);
        panel.Children.Add(content);
        Sections.Children.Add(new ContentControl { Style = (Style)FindResource("Card"), Margin = new Thickness(0, 0, 0, 18), Content = panel });
    }

    private static string Printable(string value) =>
        value.Any(char.IsControl) ? string.Concat(value.Select(c => char.IsControl(c) ? ' ' : c)) : value;

    private void OnCopyHash(object sender, RoutedEventArgs e) => Copy(_process.File?.Sha256);

    private void OnCopyAll(object sender, RoutedEventArgs e) => Copy(_text.ToString());

    private static void Copy(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return;
        }

        try
        {
            Clipboard.SetText(text);
        }
        catch (System.Runtime.InteropServices.ExternalException)
        {
            // Another program holds the clipboard: nothing to do but let the user try again.
        }
    }

    private void OnOpenFolder(object sender, RoutedEventArgs e)
    {
        // Only for a file that exists, by its full path, handed to Explorer as one argument: never run, only shown.
        if (_process.File is not { Exists: true, Path: { Length: > 0 } path } || path.Contains('"', StringComparison.Ordinal))
        {
            return;
        }

        try
        {
            using var explorer = Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = false });
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
        }
    }

    private void OnClose(object sender, RoutedEventArgs e) => Close();
}
