using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using Santalla.Core.Config;
using Santalla.Host;
using Santalla.Protection;

// Servicio Windows de Santalla AV: protección en tiempo real, actualizaciones automáticas y canal con la GUI.
// Ejecución de prueba sin instalar:  SantallaService.exe --console
var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = "SantallaAV");
builder.Services.AddHostedService<ProtectionWorker>();
await builder.Build().RunAsync();

public sealed class ProtectionWorker(IHostApplicationLifetime lifetime) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var rt = new SantallaRuntime(SantallaPaths.Default(), RuntimeMode.Service);
        await using var host = new ProtectionHost(rt, WindowsServiceHelpers.IsWindowsService() ? "servicio" : "consola");
        host.Events.Published += e => Console.WriteLine($"{e.At.ToLocalTime():HH:mm:ss} [{e.Severity}] {e.Title} {e.Path}");
        try
        {
            // El canal se abre antes de arrancar los monitores: cargar las firmas de clamd tarda de 20 s a varios minutos
            // y durante ese tiempo la GUI y la CLI deben poder consultar el estado (Running=false) y pedir operaciones.
            var ipc = ProtectionIpc.ServeAsync(host, rt, stoppingToken);
            await host.StartAsync(stoppingToken);
            Console.WriteLine($"Santalla AV: protección activa ({rt.Paths.Root}). Ctrl+C para detener.");
            await ipc;
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            rt.Log.Error("Servicio: error fatal", ex);
            // Código de salida distinto de 0 para que el gestor de servicios aplique la política de reinicio.
            Environment.ExitCode = 1;
            lifetime.StopApplication();
        }
    }
}
