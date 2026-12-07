using Santalla.Core.Models;
using Santalla.Data;

namespace Santalla.Engine.Signatures;

/// <summary>Detección por hash: base de firmas (signatures.db) + lista negra local del usuario.</summary>
public sealed class HashSignatureEngine(SignatureStore signatures, OperationalStore operational) : PerFileEngine
{
    public override string Name => "HashSignatures";
    public override string ContentVersion => signatures.PackageVersion.ToString();

    protected override IReadOnlyList<Finding> Analyze(ScanTarget t, CancellationToken ct)
    {
        var list = new List<Finding>(1);
        if (operational.GetBlacklist(t.Hashes.Sha256) is { } bl)
        {
            list.Add(new Finding
            {
                Engine = Name,
                Category = FindingCategory.Blacklist,
                RuleId = "blacklist:" + t.Hashes.Sha256,
                Weight = 100,
                ThreatName = bl.ThreatName ?? "Blacklisted",
                Description = "Hash en la lista negra local",
                Evidence = bl.Reason,
            });
        }

        var sig = signatures.FindBySha256(t.Hashes.Sha256) ?? signatures.FindByMd5(t.Hashes.Md5);
        if (sig is not null)
        {
            list.Add(new Finding
            {
                Engine = Name,
                Category = FindingCategory.HashSignature,
                RuleId = "hash:" + sig.Sha256,
                Weight = sig.Severity,
                Confidence = sig.Confidence,
                ThreatName = sig.ThreatName,
                Description = $"Hash conocido como malicioso ({sig.Source})",
                Evidence = sig.Family,
            });
        }
        return list;
    }
}
