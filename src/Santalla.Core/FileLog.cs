using Santalla.Core.Abstractions;

namespace Santalla.Core;

/// <summary>Registro en archivo diario (logs\santalla-yyyyMMdd.log) + auditoría separada.</summary>
public sealed class FileLog : ISantallaLog
{
    private readonly string _dir;
    private readonly object _gate = new();

    /// <summary>Copia opcional de cada línea (consola, GUI).</summary>
    public event Action<string>? Line;

    /// <summary>Si <paramref name="dir"/> no admite escritura (cliente sin privilegios), se usa <paramref name="fallbackDir"/>.</summary>
    public FileLog(string dir, string? fallbackDir = null)
    {
        _dir = dir;
        try
        {
            Directory.CreateDirectory(dir);
            var probe = Path.Combine(dir, $".probe-{Guid.NewGuid():N}");
            File.WriteAllText(probe, "");
            File.Delete(probe);
        }
        catch (Exception ex) when (fallbackDir is not null && ex is IOException or UnauthorizedAccessException)
        {
            _dir = fallbackDir;
            Directory.CreateDirectory(fallbackDir);
        }
    }

    public string LogDirectory => _dir;

    public void Info(string message) => Write("INFO", message, "santalla");
    public void Warn(string message) => Write("WARN", message, "santalla");
    public void Error(string message, Exception? ex = null) =>
        Write("ERROR", ex is null ? message : $"{message} :: {Describe(ex)}", "santalla");

    /// <summary>Tipo y mensaje de la excepción y de sus causas internas (p. ej. el motivo real de una TypeInitializationException).</summary>
    public static string Describe(Exception ex)
    {
        var parts = new List<string>();
        for (var e = ex; e is not null && parts.Count < 5; e = e.InnerException) parts.Add($"{e.GetType().Name}: {e.Message}");
        return string.Join(" <- ", parts);
    }
    public void Audit(string action, string detail)
    {
        Write("AUDIT", $"{action} {detail}", "audit");
        Write("AUDIT", $"{action} {detail}", "santalla");
    }

    private void Write(string level, string message, string file)
    {
        var line = $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss.fff zzz} [{level}] {message}";
        lock (_gate)
        {
            try
            {
                File.AppendAllText(Path.Combine(_dir, $"{file}-{DateTime.Now:yyyyMMdd}.log"), line + Environment.NewLine);
            }
            catch (IOException)
            {
                // El registro nunca debe interrumpir un análisis.
            }
        }
        if (file == "santalla") Line?.Invoke(line);
    }
}

public sealed class NullLog : ISantallaLog
{
    public static readonly NullLog Instance = new();
    public void Info(string message) { }
    public void Warn(string message) { }
    public void Error(string message, Exception? ex = null) { }
    public void Audit(string action, string detail) { }
}
