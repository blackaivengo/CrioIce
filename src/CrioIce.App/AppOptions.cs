namespace CrioIce.App;

/// <summary>Where the app gets its processes from.</summary>
internal enum DataMode
{
    /// <summary>The CrioIce service, over its local API. The normal way.</summary>
    Service,

    /// <summary>Inspecting directly, with this user's rights: for a PC where the service is not installed.</summary>
    Local,

    /// <summary>Made-up processes covering every verdict: for the build's page check and screenshots.</summary>
    Sample,
}

/// <summary>
/// crioice-ui.exe's command line. Everything here is for development and the build; started
/// without arguments the app talks to the service.
/// </summary>
/// <param name="Theme">"light" or "dark" for this run only; null uses the saved choice.</param>
/// <param name="Page">"dashboard", "processes" or "details": the page to open.</param>
/// <param name="Screenshot">Save a picture of the window to this PNG file, then exit.</param>
/// <param name="CheckReport">Open every page once, write "ok" or the error to this file, then exit.</param>
internal sealed record AppOptions(
    DataMode Mode = DataMode.Service,
    string? Theme = null,
    string? Page = null,
    string? Screenshot = null,
    string? CheckReport = null)
{
    public static AppOptions Parse(IReadOnlyList<string> args)
    {
        var options = new AppOptions();
        for (var i = 0; i < args.Count; i++)
        {
            var next = i + 1 < args.Count ? args[i + 1] : null;
            switch (args[i].ToLowerInvariant())
            {
                case "--local":
                    options = options with { Mode = DataMode.Local };
                    break;
                case "--sample":
                    options = options with { Mode = DataMode.Sample };
                    break;
                case "--theme" when next is not null:
                    options = options with { Theme = next.ToLowerInvariant() };
                    i++;
                    break;
                case "--page" when next is not null:
                    options = options with { Page = next.ToLowerInvariant() };
                    i++;
                    break;
                case "--screenshot" when next is not null:
                    options = options with { Screenshot = next };
                    i++;
                    break;
                case "--check-pages" when next is not null:
                    options = options with { CheckReport = next, Mode = DataMode.Sample };
                    i++;
                    break;
            }
        }

        return options;
    }
}
