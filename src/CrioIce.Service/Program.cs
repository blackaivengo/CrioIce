using CrioIce.Core;
using CrioIce.Core.Api;
using CrioIce.Service;

// crioice-svc.exe: the privileged Windows service (service name "crioice").
// InventoryWorker lists the running processes, inspects their program files and classifies them;
// ApiService serves the result on the local API, \\.\pipe\crioice, to crioice.exe and (from
// phase 2) the app. Phase 1 only reads: nothing here suspends, stops or changes a process.
var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "crioice");
builder.Services.AddSingleton<InventoryStore>();
builder.Services.AddSingleton(_ => new ProcessInventory(
    new WindowsProcessSource(),
    new FileInspector(new AuthenticodeSignatures()),
    new LocationClassifier(KnownFolders.Current()),
    new TrustClassifier(TrustedPublishers.Default, fullRights: true)));
builder.Services.AddSingleton<ApiHandler>();
builder.Services.AddHostedService<InventoryWorker>();
builder.Services.AddHostedService<ApiService>();

var host = builder.Build();
host.Run();
