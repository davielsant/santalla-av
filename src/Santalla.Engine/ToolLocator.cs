using System.Diagnostics;
using System.Text;

namespace Santalla.Engine;

/// <summary>Localiza binarios de terceros (YARA, ClamAV) y los ejecuta de forma segura.</summary>
public static class ToolLocator
{
    /// <summary>
    /// Busca <paramref name="exe"/> en: directorio configurado → {app}\tools\{sub} →
    /// directorios padres\tools\{sub} (entorno de desarrollo).
    /// </summary>
    public static string? Find(string? configuredDir, string sub, string exe) => Trusted(FindAny(configuredDir, sub, exe));

    /// <summary>Binarios rechazados por no estar en una ubicación protegida (para diagnóstico).</summary>
    public static IReadOnlyCollection<string> Rejected => _rejected.Values.ToList();
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> _rejected = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Un proceso privilegiado (servicio SYSTEM, administrador elevado) solo ejecuta binarios que un usuario sin
    /// privilegios no puede sustituir: si no, cualquier usuario podría ejecutar código como SYSTEM.
    /// </summary>
    private static string? Trusted(string? exe)
    {
        if (exe is null || !Core.PathSecurity.IsPrivilegedProcess()) return exe;
        var why = Core.PathSecurity.Explain(exe);
        if (why is null) return exe;
        _rejected[exe] = $"{exe} rechazado: {why}";
        return null;
    }

    private static string? FindAny(string? configuredDir, string sub, string exe)
    {
        if (!string.IsNullOrWhiteSpace(configuredDir))
        {
            var p = Path.Combine(configuredDir, exe);
            return File.Exists(p) ? p : null;
        }
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var toolDir = Path.Combine(dir.FullName, "tools", sub);
            if (Directory.Exists(toolDir))
            {
                var found = Directory.EnumerateFiles(toolDir, exe, SearchOption.AllDirectories).FirstOrDefault();
                if (found is not null) return found;
            }
            dir = dir.Parent;
        }
        return null;
    }

    public sealed record ProcessResult(int ExitCode, string StdOut, string StdErr, bool TimedOut);

    /// <summary>Ejecuta un proceso sin ventana, con argumentos escapados por el runtime y tiempo límite.</summary>
    public static async Task<ProcessResult> RunAsync(string exe, IEnumerable<string> args, TimeSpan timeout, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            WorkingDirectory = Path.GetDirectoryName(exe)!,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);

        using var p = new Process { StartInfo = psi };
        var stdout = new StringBuilder();
        var stderr = new StringBuilder();
        p.OutputDataReceived += (_, e) => { if (e.Data is not null) lock (stdout) stdout.AppendLine(e.Data); };
        p.ErrorDataReceived += (_, e) => { if (e.Data is not null) lock (stderr) stderr.AppendLine(e.Data); };
        p.Start();
        try { p.PriorityClass = ProcessPriorityClass.BelowNormal; } catch (InvalidOperationException) { }
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        var timedOut = false;
        try
        {
            await p.WaitForExitAsync(cts.Token);
        }
        catch (OperationCanceledException)
        {
            timedOut = !ct.IsCancellationRequested;
            try { p.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            if (!timedOut) throw;
        }
        p.WaitForExit(2000);
        return new ProcessResult(p.HasExited ? p.ExitCode : -1, stdout.ToString(), stderr.ToString(), timedOut);
    }
}
