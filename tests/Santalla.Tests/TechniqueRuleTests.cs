using System.Text;
using Santalla.Core.Models;
using Santalla.Engine;

namespace Santalla.Tests;

/// <summary>
/// Fase B4: reglas YARA propias de técnicas y familias sobre muestras sintéticas inofensivas (bytes y cadenas, sin
/// código ejecutable real). Si Microsoft Defender elimina una muestra al escribirla, la prueba lo indica en lugar de
/// fallar en silencio: no se desactiva Defender para probar.
/// </summary>
public class TechniqueRuleTests : IDisposable
{
    private readonly TestEnv _env = new();

    private static byte[] FakePe(params string[] strings)
    {
        var body = new List<byte> { (byte)'M', (byte)'Z' };
        body.AddRange(new byte[126]);
        foreach (var s in strings) body.AddRange(Encoding.ASCII.GetBytes(s + "\0"));
        return body.ToArray();
    }

    private async Task<string?> Threat(string name, byte[] content)
    {
        var path = _env.File(name, content);
        await Task.Delay(300);
        if (!File.Exists(path)) return "eliminado por Defender";
        using var rt = _env.Runtime();
        var s = await rt.Scanner.ScanAsync(new ScanRequest { Kind = ScanKind.Custom, Paths = [path], UseReputation = false }, null, CancellationToken.None);
        return s.Detections.FirstOrDefault()?.Assessment.Findings.FirstOrDefault(f => f.Category == FindingCategory.Yara)?.ThreatName;
    }

    [Fact]
    public async Task Family_and_technique_rules_match_synthetic_samples()
    {
        Assert.Equal("Ransom.Generic.RecoveryInhibit",
            await Threat("r.exe", FakePe("cmd /c vssadmin delete shadows /all /quiet", "bcdedit /set {default} recoveryenabled no")));
        Assert.Equal("Trojan.InfoStealer.Generic", await Threat("s.exe", FakePe(
            "\\Google\\Chrome\\User Data", "encrypted_key", "\\Exodus\\", "\\Electrum\\wallets", "\\Telegram Desktop\\tdata")));
        byte[] beacon = [0x00, 0x01, 0x00, 0x01, 0x00, 0x02, 0x12, 0x34, 0x00, 0x02, 0x00, 0x01, 0x00, 0x02, 0x00, 0x50, 0x00, 0x03, 0x00, 0x02, 0x00, 0x04, 0x00, 0x00, 0xEA, 0x60];
        Assert.Equal("Backdoor.CobaltStrike.Beacon", await Threat("cfg.bin", new byte[100].Concat(beacon).Concat(new byte[100]).ToArray()));
    }

    [Fact]
    public async Task Rules_do_not_fire_on_a_single_indicator()
    {
        Assert.Null(await Threat("backup.exe", FakePe("vssadmin list shadows")));
        Assert.Null(await Threat("browser-import.exe", FakePe("\\Google\\Chrome\\User Data", "Login Data")));
    }

    public void Dispose() => _env.Dispose();
}
