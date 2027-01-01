using CrioIce.Core;
using CrioIce.Core.Api;
using CrioIce.Service;

// crioice-svc.exe: the privileged Windows service (service name "crioice").
// InventoryWorker lists the running processes, inspects their program files and classifies them;
// ApiService serves the result on the local API, \\.\pipe\crioice, to crioice.exe and (from
// phase 2) the app. ThreatDataWorker loads CrioSoft's signed threat data when it is installed.
// Responder carries out response actions: what an elevated administrator asks for through the
// API, and, depending on Response:Mode, what the policy decides when an alert is raised.
var builder = Host.CreateApplicationBuilder(args);

// The service acts on what it keeps in its data folder, so the folder is secured before anything is read from it.
string? folderProblem = null;
var quarantineFolder = Path.Combine(DataFolder.Root, "Quarantine");
try
{
    DataFolder.Secure(DataFolder.Root, usersMayRead: true);
    DataFolder.Secure(quarantineFolder, usersMayRead: false);
}
catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.Security.SecurityException)
{
    folderProblem = ex.Message;
}

var secured = folderProblem is null;
builder.Services.AddWindowsService(options => options.ServiceName = "crioice");
builder.Services.AddSingleton<InventoryStore>();
builder.Services.AddSingleton(_ => new ThreatDataStore(ThreatDataKey.Publisher()));
builder.Services.AddSingleton<IFileInspector>(_ => new FileInspector(new AuthenticodeSignatures()));
builder.Services.AddSingleton(services => new DriverInventory(
    new WindowsDriverSource(),
    services.GetRequiredService<IFileInspector>(),
    services.GetRequiredService<ThreatDataStore>(),
    KnownFolders.Current().Windows));
builder.Services.AddSingleton<WindowsProcessSource>();
builder.Services.AddSingleton(_ => new AlertStore(secured ? Path.Combine(DataFolder.Root, "alerts.json") : null));
builder.Services.AddSingleton(_ => new DecisionStore(secured ? Path.Combine(DataFolder.Root, "decisions.json") : null));
builder.Services.AddSingleton<IProcessControl>(_ => new WindowsProcessControl(new ProcessTerminator()));
builder.Services.AddSingleton(services => new Responder(
    services.GetRequiredService<InventoryStore>(),
    services.GetRequiredService<IProcessControl>(),
    secured ? new QuarantineStore(quarantineFolder) : null,
    services.GetRequiredService<DecisionStore>(),
    services.GetRequiredService<AlertStore>())
{
    // Without a secured folder the allow list cannot be trusted, so nothing is done automatically.
    Mode = secured ? ResponsePolicy.ParseMode(builder.Configuration["Response:Mode"]) ?? ResponseMode.Monitor : ResponseMode.Monitor,
});
builder.Services.AddSingleton(services => new ProcessInventory(
    services.GetRequiredService<WindowsProcessSource>(),
    services.GetRequiredService<IFileInspector>(),
    new LocationClassifier(KnownFolders.Current()),
    new TrustClassifier(TrustedPublishers.Default, fullRights: true, services.GetRequiredService<ThreatDataStore>()),
    services.GetRequiredService<DecisionStore>()));
builder.Services.AddSingleton(services => new ApiHandler(
    services.GetRequiredService<InventoryStore>(), services.GetRequiredService<ThreatDataStore>(), services.GetRequiredService<AlertStore>(),
    services.GetRequiredService<Responder>()));
builder.Services.AddHostedService<ThreatDataWorker>();
builder.Services.AddHostedService<InventoryWorker>();
builder.Services.AddHostedService<DriverWorker>();
builder.Services.AddHostedService<ProcessEventWorker>();
builder.Services.AddHostedService<ApiService>();

var host = builder.Build();
if (folderProblem is not null)
{
#pragma warning disable CA1848, CA2254 // One line at start-up; a generated logging method would be more code than it saves.
    host.Services.GetRequiredService<ILoggerFactory>().CreateLogger("CrioIce.Service.DataFolder")
        .LogError("The data folder could not be secured, so alerts and decisions are kept in memory only and the quarantine is off: {Problem}", folderProblem);
#pragma warning restore CA1848, CA2254
}

host.Run();
