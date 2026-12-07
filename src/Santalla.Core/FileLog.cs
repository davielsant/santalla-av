using Santalla.Core.Abstractions;

namespace Santalla.Core;

/// <summary>Registro en archivo diario (logs\santalla-yyyyMMdd.log) + auditoría separada.</summary>
public sealed class FileLog : ISantallaLog
{
    private readonly string _dir;
    private readonly object _gate = new();

    /// <summary>Copia opcional de cada línea (consola, GUI).</summary>
    public event Action<string>? Line;

    public FileLog(string dir)
    {
        _dir = dir;
        Directory.CreateDirectory(dir);
    }

    public void Info(string message) => Write("INFO", message, "santalla");
    public void Warn(string message) => Write("WARN", message, "santalla");
    public void Error(string message, Exception? ex = null) =>
        Write("ERROR", ex is null ? message : $"{message} :: {ex.GetType().Name}: {ex.Message}", "santalla");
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
