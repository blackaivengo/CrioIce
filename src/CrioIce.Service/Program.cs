using CrioIce.Core;
using CrioIce.Core.Api;
using CrioIce.Service;

// crioice-svc.exe: the privileged Windows service (service name "crioice").
// InventoryWorker lists the running processes, inspects their program files and classifies them;
// ApiService serves the result on the local API, \\.\pipe\crioice, to crioice.exe and (from
// phase 2) the app. ThreatDataWorker loads CrioSoft's signed threat data when it is installed.
// The service only reads: nothing here suspends, stops or changes a process.
var builder = Host.CreateApplicationBuilder(args);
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
builder.Services.AddSingleton(_ => new AlertStore(Path.Combine(Path.GetDirectoryName(ThreatDataStore.DefaultFile)!, "alerts.json")));
builder.Services.AddSingleton(services => new ProcessInventory(
    services.GetRequiredService<WindowsProcessSource>(),
    services.GetRequiredService<IFileInspector>(),
    new LocationClassifier(KnownFolders.Current()),
    new TrustClassifier(TrustedPublishers.Default, fullRights: true, services.GetRequiredService<ThreatDataStore>())));
builder.Services.AddSingleton(services => new ApiHandler(
    services.GetRequiredService<InventoryStore>(), services.GetRequiredService<ThreatDataStore>(), services.GetRequiredService<AlertStore>()));
builder.Services.AddHostedService<ThreatDataWorker>();
builder.Services.AddHostedService<InventoryWorker>();
builder.Services.AddHostedService<DriverWorker>();
builder.Services.AddHostedService<ProcessEventWorker>();
builder.Services.AddHostedService<ApiService>();

var host = builder.Build();
host.Run();
