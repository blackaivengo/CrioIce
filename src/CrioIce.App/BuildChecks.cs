using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace CrioIce.App;

/// <summary>
/// What the build asks of the app (build/check-app.ps1), with made-up processes instead of a real PC:
/// <c>--check-pages &lt;file&gt;</c> opens every page and every process's details once and writes
/// "ok" or the error to the file (mistakes in XAML compile, and show only when the page is
/// opened); <c>--screenshot &lt;png&gt;</c> saves a picture of a page so a person can look at it.
/// </summary>
internal static class BuildChecks
{
    public static async void CheckPages(App app, AppOptions options)
    {
        var report = options.CheckReport!;
        app.DispatcherUnhandledException += (_, e) =>
        {
            e.Handled = true;
            Finish(report, e.Exception);
        };

        try
        {
            // Windows close and open here: the app ends when the check says so, not with the last window.
            app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
            ThemeManager.Initialize(ThemeManager.Dark);
            foreach (var theme in new[] { ThemeManager.Dark, ThemeManager.Light })
            {
                ThemeManager.Apply(theme, save: false);
                var window = new MainWindow(options);
                app.MainWindow = window;
                window.Show();
                await WhenLoadedAsync(window);
                window.OpenEveryPage();
                BuildTemplates(window);
                await Idle(window.Dispatcher);
                window.Close();
            }

            Finish(report, null);
        }
        catch (Exception ex)
        {
            Finish(report, ex);
        }
    }

    public static async void Screenshot(App app, MainWindow window, AppOptions options)
    {
        var file = options.Screenshot!;
        app.DispatcherUnhandledException += (_, e) =>
        {
            e.Handled = true;
            Finish(file + ".error.txt", e.Exception);
        };

        try
        {
            await WhenLoadedAsync(window);
            Window subject = window;
            if (options.Page == "details")
            {
                // The most interesting process of the sample: the one with the worst verdict.
                var worst = window.Model.Inventory.Processes.OrderByDescending(p => Core.ProcessFilter.Severity(p.Verdict)).First();
                subject = window.ShowDetails(worst);
            }
            else if (options.Page is "drivers" or "alerts")
            {
                // The page is chosen at start; nothing more to do.
            }
            else if (options.Page == "tree")
            {
                window.ShowProcesses(null, unsafeOnly: false);
                ((Pages.ProcessesPage)window.PageHost.Content).ShowTree(true);
            }

            await Idle(subject.Dispatcher);
            await Task.Delay(400);   // fonts and effects settle
            await Idle(subject.Dispatcher);

            var root = (FrameworkElement)subject.Content;
            var dpi = VisualTreeHelper.GetDpi(root);
            var bitmap = new RenderTargetBitmap(
                (int)Math.Ceiling(root.ActualWidth * dpi.DpiScaleX), (int)Math.Ceiling(root.ActualHeight * dpi.DpiScaleY),
                dpi.PixelsPerInchX, dpi.PixelsPerInchY, PixelFormats.Pbgra32);
            bitmap.Render(root);
            var encoder = new PngBitmapEncoder();
            encoder.Frames.Add(BitmapFrame.Create(bitmap));
            using (var stream = File.Create(file))
            {
                encoder.Save(stream);
            }

            Environment.Exit(0);
        }
        catch (Exception ex)
        {
            Finish(file + ".error.txt", ex);
        }
    }

    /// <summary>Waits until the window has its first data: the model fetches on another thread.</summary>
    private static async Task WhenLoadedAsync(MainWindow window)
    {
        for (var i = 0; i < 200 && !window.Model.Loaded; i++)
        {
            await Task.Delay(50);
        }

        if (!window.Model.Loaded)
        {
            throw new TimeoutException("The app had no data after 10 seconds.");
        }

        await Idle(window.Dispatcher);
    }

    private static Task Idle(Dispatcher dispatcher) =>
        dispatcher.InvokeAsync(() => { }, DispatcherPriority.ApplicationIdle).Task;

    /// <summary>Builds one row of every list under <paramref name="root"/>, so a mistake in a row template shows.</summary>
    private static void BuildTemplates(DependencyObject root)
    {
        if (root is ItemsControl list)
        {
            list.ItemTemplate?.LoadContent();
        }

        if (root is FrameworkElement { ContextMenu: { } menu })
        {
            // A menu is built when it first opens: build it now, so a mistake in its look shows.
            menu.ApplyTemplate();
            foreach (var item in menu.Items.OfType<Control>())
            {
                item.ApplyTemplate();
            }
        }

        if (root is ListView { View: GridView view })
        {
            foreach (var column in view.Columns)
            {
                column.CellTemplate?.LoadContent();
            }
        }

        foreach (var child in LogicalTreeHelper.GetChildren(root).OfType<DependencyObject>())
        {
            BuildTemplates(child);
        }
    }

    private static void Finish(string report, Exception? problem)
    {
        File.WriteAllText(report, problem?.ToString() ?? "ok");
        Environment.Exit(problem is null ? 0 : 1);
    }
}
