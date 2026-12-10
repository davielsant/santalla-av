using System.Text;
using Santalla.Cli;
using Santalla.Core.Config;
using Santalla.Host;

Console.OutputEncoding = Encoding.UTF8;
var cli = new CliArgs(args);
if (cli.Opt("home") is { } home) Environment.SetEnvironmentVariable("SANTALLA_HOME", home);

var command = cli.At(0)?.ToLowerInvariant();
if (command is null or "help" or "-h" or "--help" || cli.Has("help"))
{
    Console.WriteLine(Commands.Help);
    return 0;
}

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

try
{
    var (rt, backend) = Santalla.Protection.ClientRuntime.Create();
    using var _ = rt;
    var cmds = new Commands(rt, backend, cli, cts.Token);
    return command switch
    {
        "status" => await cmds.StatusAsync(),
        "scan" => await cmds.ScanAsync(),
        "quarantine" => await cmds.QuarantineAsync(),
        "whitelist" => await cmds.WhitelistAsync(),
        "blacklist" => cmds.Blacklist(),
        "vt" => await cmds.VirusTotalAsync(),
        "abusech" => await cmds.AbuseChAsync(),
        "clamav" => await cmds.ClamAvAsync(),
        "feeds" => await cmds.FeedsAsync(),
        "protect" => await cmds.ProtectAsync(),
        "service" => await cmds.ServiceAsync(),
        "correlate" => cmds.Correlate(),
        "intel" => await new IntelCommands(rt, cli, cts.Token).RunAsync(),
        "update" => await cmds.UpdateAsync(),
        "history" => cmds.History(),
        "verify" => cmds.Verify(),
        "stats" => cmds.Stats(),
        "incidents" => await cmds.IncidentsAsync(),
        "yara" => await cmds.YaraAsync(),
        _ => Commands.Unknown(command),
    };
}
catch (Microsoft.Data.Sqlite.SqliteException ex) when (ex.SqliteErrorCode == 8)
{
    // SQLITE_READONLY: con el servicio instalado la CLI abre las bases en solo lectura.
    Console.Error.WriteLine("Error: esta orden modifica datos protegidos y con el servicio instalado solo puede hacerlo el servicio.");
    return 1;
}
catch (Microsoft.Data.Sqlite.SqliteException ex) when (ex.SqliteErrorCode == 14)
{
    // SQLITE_CANTOPEN: sin permiso para crear los archivos auxiliares de la base (servicio detenido en una instalación
    // anterior a 0.3.1, o datos movidos).
    Console.Error.WriteLine("Error: no se pueden abrir los datos de Santalla AV. Compruebe que el servicio \"Santalla AV\" está en marcha.");
    return 1;
}
catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException or ArgumentException or KeyNotFoundException)
{
    Console.Error.WriteLine("Error: " + ex.Message);
    return 1;
}
