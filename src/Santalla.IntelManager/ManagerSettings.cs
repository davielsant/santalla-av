using System.Text.Json;
using Santalla.Core.Config;

namespace Santalla.IntelManager;

/// <summary>Configuración del Threat Intelligence Manager (manager.json en su directorio de datos).</summary>
public sealed class ManagerSettings
{
    /// <summary>Directorios de software legítimo para medir falsos positivos.</summary>
    public List<string> BenignCorpus { get; set; } = [@"C:\Windows\System32", @"C:\Program Files\Common Files"];
    public int BenignCorpusMaxFiles { get; set; } = 3000;
    /// <summary>Muestras de laboratorio (simuladas o reales, SOLO en entorno aislado) que las reglas deberían detectar.</summary>
    public List<string> LabCorpus { get; set; } = [];
    /// <summary>Confianza mínima de un hash para promoverlo a firma.</summary>
    public double MinHashConfidence { get; set; } = 0.8;
    public int UrlMaxAgeDays { get; set; } = 30;
    public int IpMaxAgeDays { get; set; } = 14;
    public int DomainMaxAgeDays { get; set; } = 60;
    /// <summary>Canal de publicación (carpeta local o UNC) donde se escriben paquetes y latest.json.</summary>
    public string? PublishChannel { get; set; }
    /// <summary>Paquete de YARA-Forge: "core" (pocas, muy precisas), "extended" o "full" (máxima cobertura; la validación filtra FP).</summary>
    public string YaraForgePackage { get; set; } = "full";

    public static ManagerSettings Load(string path)
    {
        if (!File.Exists(path))
        {
            var s = new ManagerSettings();
            File.WriteAllText(path, JsonSerializer.Serialize(s, SantallaSettings.JsonOptions));
            return s;
        }
        return JsonSerializer.Deserialize<ManagerSettings>(File.ReadAllText(path), SantallaSettings.JsonOptions) ?? new ManagerSettings();
    }
}
