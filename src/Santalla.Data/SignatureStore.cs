using Santalla.Core.Models;
using static Santalla.Data.SqliteDb;

namespace Santalla.Data;

public sealed record HashSignature(string Sha256, string? Md5, string ThreatName, string? Family, string Source, double Confidence, int Severity);

/// <summary>A. Signature Database (signatures.db).</summary>
public sealed class SignatureStore(SqliteDb db)
{
    public SqliteDb Db => db;

    public HashSignature? FindBySha256(string sha256) => Find("h.Sha256 = $v", sha256);
    public HashSignature? FindByMd5(string md5) => Find("h.Md5 = $v", md5);

    private HashSignature? Find(string where, string value)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, $"""
            SELECT h.Sha256, h.Md5, h.Source, h.Confidence, t.Name, t.Family, t.Severity
            FROM Hashes h LEFT JOIN Threats t ON t.Id = h.ThreatId
            WHERE {where} AND h.Validation IN ({(int)ValidationState.Approved},{(int)ValidationState.Active}) LIMIT 1
            """, ("$v", value.ToLowerInvariant()));
        using var r = cmd.ExecuteReader();
        if (!r.Read()) return null;
        return new HashSignature(r.Str("Sha256")!, r.Str("Md5"), r.Str("Name") ?? "Malware.Generic",
            r.Str("Family"), r.Str("Source")!, r.Dbl("Confidence"), (int)r.Long("Severity"));
    }

    /// <summary>Inserta o actualiza firmas en una sola transacción. Devuelve (añadidas, actualizadas).</summary>
    /// <param name="severity">Gravedad de la amenaza (0..100) para las familias nuevas; null = 80.</param>
    public (int Added, int Updated) Upsert(IEnumerable<Indicator> indicators, ValidationState state = ValidationState.Active, int? severity = null)
    {
        int added = 0, updated = 0;
        using var c = db.Open();
        using var tx = c.BeginTransaction();
        var threatIds = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        var now = Now();

        foreach (var ind in indicators)
        {
            if (ind.Type != IndicatorType.Sha256) continue;
            var threatName = string.IsNullOrWhiteSpace(ind.Family) ? "Malware.Generic" : ind.Family.Contains('.') ? ind.Family : $"Malware.{ind.Family}";
            if (!threatIds.TryGetValue(threatName, out var tid))
            {
                using (var ins = Cmd(c, """
                    INSERT INTO Threats(Name, Family, Classification, Severity, Source, AddedAt, UpdatedAt)
                    VALUES($n,$f,$c,$sev,$s,$now,$now) ON CONFLICT(Name) DO UPDATE SET UpdatedAt=$now, Severity=COALESCE($sevu, Severity)
                    """, ("$n", threatName), ("$f", ind.Family), ("$c", ind.Classification), ("$sev", severity ?? 80), ("$sevu", severity), ("$s", ind.Source), ("$now", now)))
                {
                    ins.Transaction = tx;
                    ins.ExecuteNonQuery();
                }
                using var sel = Cmd(c, "SELECT Id FROM Threats WHERE Name=$n", ("$n", threatName));
                sel.Transaction = tx;
                tid = (long)sel.ExecuteScalar()!;
                threatIds[threatName] = tid;
            }

            using var exists = Cmd(c, "SELECT 1 FROM Hashes WHERE Sha256=$h", ("$h", ind.Value));
            exists.Transaction = tx;
            var isNew = exists.ExecuteScalar() is null;

            using var up = Cmd(c, """
                INSERT INTO Hashes(Sha256, ThreatId, Source, Confidence, Classification, Evidence, Validation, AddedAt, UpdatedAt)
                VALUES($h,$t,$s,$conf,$cls,$ev,$val,$now,$now)
                ON CONFLICT(Sha256) DO UPDATE SET ThreatId=$t, Source=$s, Confidence=MAX(Confidence,$conf),
                    Classification=$cls, Evidence=$ev, Validation=$val, UpdatedAt=$now
                """, ("$h", ind.Value), ("$t", tid), ("$s", ind.Source), ("$conf", ind.Confidence),
                ("$cls", ind.Classification), ("$ev", ind.Evidence), ("$val", (int)state), ("$now", now));
            up.Transaction = tx;
            up.ExecuteNonQuery();
            if (isNew) added++; else updated++;
        }
        tx.Commit();
        return (added, updated);
    }

    /// <summary>Marca una firma como falso positivo (deja de aplicarse sin perder el historial).</summary>
    public bool MarkFalsePositive(string sha256)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "UPDATE Hashes SET Validation=$v, UpdatedAt=$now WHERE Sha256=$h",
            ("$v", (int)ValidationState.FalsePositive), ("$now", Now()), ("$h", sha256.ToLowerInvariant()));
        return cmd.ExecuteNonQuery() > 0;
    }

    public long CountActive()
    {
        using var c = db.Open();
        return Scalar(c, $"SELECT COUNT(*) FROM Hashes WHERE Validation IN ({(int)ValidationState.Approved},{(int)ValidationState.Active})");
    }

    public long CountFamilies()
    {
        using var c = db.Open();
        return Scalar(c, "SELECT COUNT(*) FROM Threats");
    }

    public long PackageVersion
    {
        get
        {
            using var c = db.Open();
            using var cmd = Cmd(c, "SELECT Value FROM Meta WHERE Key='PackageVersion'");
            return cmd.ExecuteScalar() is string s && long.TryParse(s, out var v) ? v : 0;
        }
        set
        {
            using var c = db.Open();
            using var cmd = Cmd(c, "INSERT INTO Meta(Key,Value) VALUES('PackageVersion',$v) ON CONFLICT(Key) DO UPDATE SET Value=$v", ("$v", value.ToString()));
            cmd.ExecuteNonQuery();
        }
    }

    /// <summary>Exporta firmas activas (para el empaquetador). Formato: sha256, amenaza, familia, fuente, confianza.</summary>
    public IEnumerable<HashSignature> ExportActive()
    {
        using var c = db.Open();
        using var cmd = Cmd(c, $"""
            SELECT h.Sha256, h.Md5, h.Source, h.Confidence, t.Name, t.Family, t.Severity
            FROM Hashes h LEFT JOIN Threats t ON t.Id = h.ThreatId
            WHERE h.Validation IN ({(int)ValidationState.Approved},{(int)ValidationState.Active}) ORDER BY h.Sha256
            """);
        using var r = cmd.ExecuteReader();
        while (r.Read())
            yield return new HashSignature(r.Str("Sha256")!, r.Str("Md5"), r.Str("Name") ?? "Malware.Generic",
                r.Str("Family"), r.Str("Source")!, r.Dbl("Confidence"), (int)r.Long("Severity"));
    }

    public IEnumerable<string> ExportRevoked()
    {
        using var c = db.Open();
        using var cmd = Cmd(c, $"SELECT Sha256 FROM Hashes WHERE Validation IN ({(int)ValidationState.FalsePositive},{(int)ValidationState.Rejected})");
        using var r = cmd.ExecuteReader();
        while (r.Read()) yield return r.GetString(0);
    }
}
