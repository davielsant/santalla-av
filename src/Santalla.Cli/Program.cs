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
    using var rt = new SantallaRuntime(SantallaPaths.Default());
    var cmds = new Commands(rt, cli, cts.Token);
    return command switch
    {
        "status" => await cmds.StatusAsync(),
        "scan" => await cmds.ScanAsync(),
        "quarantine" => cmds.Quarantine(),
        "whitelist" => cmds.Whitelist(),
        "blacklist" => cmds.Blacklist(),
        "vt" => await cmds.VirusTotalAsync(),
        "abusech" => cmds.AbuseCh(),
        "clamav" => await cmds.ClamAvAsync(),
        "feeds" => await cmds.FeedsAsync(),
        "protect" => await cmds.ProtectAsync(),
        "service" => await cmds.ServiceAsync(),
        "correlate" => cmds.Correlate(),
        "intel" => await new IntelCommands(rt, cli, cts.Token).RunAsync(),
        "update" => await cmds.UpdateAsync(),
        "history" => cmds.History(),
        "incidents" => cmds.Incidents(),
        "yara" => await cmds.YaraAsync(),
        _ => Commands.Unknown(command),
    };
}
catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException or ArgumentException or KeyNotFoundException)
{
    Console.Error.WriteLine("Error: " + ex.Message);
    return 1;
}
