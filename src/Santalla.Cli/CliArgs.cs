namespace Santalla.Cli;

/// <summary>Analizador de argumentos mínimo: posicionales, --flag y --opcion valor.</summary>
public sealed class CliArgs
{
    private readonly List<string> _positional = [];
    private readonly Dictionary<string, string?> _options = new(StringComparer.OrdinalIgnoreCase);

    public CliArgs(IEnumerable<string> args)
    {
        var list = args.ToList();
        for (var i = 0; i < list.Count; i++)
        {
            var a = list[i];
            if (a.StartsWith("--"))
            {
                var name = a[2..];
                var eq = name.IndexOf('=');
                if (eq > 0) _options[name[..eq]] = name[(eq + 1)..];
                else if (i + 1 < list.Count && !list[i + 1].StartsWith("--") && ValueOptions.Contains(name)) _options[name] = list[++i];
                else _options[name] = null;
            }
            else _positional.Add(a);
        }
    }

    /// <summary>Opciones que llevan valor (el resto son interruptores).</summary>
    private static readonly HashSet<string> ValueOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "to", "out", "publish", "by", "limit", "sources", "state", "reason", "threat", "channel", "home", "max",
    };

    public IReadOnlyList<string> Positional => _positional;
    public string? At(int i) => i < _positional.Count ? _positional[i] : null;
    public bool Has(string flag) => _options.ContainsKey(flag);
    public string? Opt(string name) => _options.TryGetValue(name, out var v) ? v : null;
    public int Int(string name, int def) => int.TryParse(Opt(name), out var v) ? v : def;
}
