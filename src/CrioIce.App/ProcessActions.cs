using System.Diagnostics;
using System.Windows;
using CrioIce.Core;

namespace CrioIce.App;

/// <summary>What the user can do with a process, shared by the details window and the right-click menus.</summary>
internal static class ProcessActions
{
    private static readonly ProcessTerminator Terminator = new();

    /// <summary>Why "End process" is not offered for this process, or null when it is.</summary>
    public static string? EndRefusal(ProcessRecord process, AppModel model) =>
        model.Mode == DataMode.Sample
            ? "These are made-up sample processes: there is nothing to end."
            : TerminationGuard.Refusal(process, Environment.ProcessId);

    /// <summary>
    /// Ends a process after the user confirms. It is done with the user's own rights, so Windows
    /// decides whether it is allowed, as in Task Manager. Returns true when the process was ended.
    /// </summary>
    public static bool End(Window owner, ProcessRecord process, AppModel model)
    {
        if (EndRefusal(process, model) is { } refusal)
        {
            MessageBox.Show(owner, refusal, "CrioIce", MessageBoxButton.OK, MessageBoxImage.Information);
            return false;
        }

        var question =
            $"End {process.Name} (PID {process.Pid})?\n\n" +
            $"Verdict: {VerdictUi.Label(process.Verdict)}\n" +
            (string.IsNullOrEmpty(process.Path) ? string.Empty : $"File: {process.Path}\n") +
            "\nIt stops at once and anything it has not saved is lost. This cannot be undone. " +
            "The file stays on disk, so the program can start again.";
        if (MessageBox.Show(owner, question, "End process", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes)
        {
            return false;
        }

        var result = Terminator.Terminate(process);
        model.Refresh();
        if (!result.Ended)
        {
            MessageBox.Show(owner, result.Message, "CrioIce", MessageBoxButton.OK,
                result.Outcome == TerminationOutcome.Gone ? MessageBoxImage.Information : MessageBoxImage.Warning);
        }

        return result.Ended;
    }

    public static void CopyHash(ProcessRecord process) => Copy(process.File?.Sha256);

    public static void Copy(string? text)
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

    public static bool CanShowInFolder(ProcessRecord process) => process.File is { Exists: true, Path.Length: > 0 };

    /// <summary>Opens File Explorer with the program file selected. The file is shown, never run.</summary>
    public static void ShowInFolder(ProcessRecord process)
    {
        if (process.File is not { Exists: true, Path: { Length: > 0 } path } || path.Contains('"', StringComparison.Ordinal))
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
}

/// <summary>
/// The right-click menu of a process list: Details, End process, Copy SHA-256, Show in folder.
/// Built in code so both lists share it.
/// </summary>
internal static class ProcessMenu
{
    public static void Attach(System.Windows.Controls.ListView list, MainWindow window)
    {
        var details = Item("Details");
        var end = Item("End process...");
        end.SetResourceReference(System.Windows.Controls.Control.ForegroundProperty, "ChipFireTextBrush");
        var copy = Item("Copy SHA-256");
        var folder = Item("Show in folder");

        ProcessRecord? Selected() => (list.SelectedItem as ProcessRow)?.Process;
        details.Click += (_, _) => { if (Selected() is { } p) { window.ShowDetails(p); } };
        end.Click += (_, _) => { if (Selected() is { } p) { ProcessActions.End(window, p, window.Model); } };
        copy.Click += (_, _) => { if (Selected() is { } p) { ProcessActions.CopyHash(p); } };
        folder.Click += (_, _) => { if (Selected() is { } p) { ProcessActions.ShowInFolder(p); } };

        var menu = new System.Windows.Controls.ContextMenu();
        menu.Items.Add(details);
        menu.Items.Add(end);
        menu.Items.Add(new System.Windows.Controls.Separator());
        menu.Items.Add(copy);
        menu.Items.Add(folder);
        list.ContextMenu = menu;
        list.ContextMenuOpening += (_, e) =>
        {
            if (Selected() is not { } process)
            {
                e.Handled = true;   // right-click on empty space: no menu
                return;
            }

            var refusal = ProcessActions.EndRefusal(process, window.Model);
            end.IsEnabled = refusal is null;
            end.ToolTip = refusal;
            copy.IsEnabled = process.File?.Sha256 is not null;
            folder.IsEnabled = ProcessActions.CanShowInFolder(process);
        };
    }

    private static System.Windows.Controls.MenuItem Item(string header)
    {
        var item = new System.Windows.Controls.MenuItem { Header = header };
        System.Windows.Controls.ToolTipService.SetShowOnDisabled(item, true);
        return item;
    }
}
