using Santalla.Core.Models;
using static Santalla.Data.SqliteDb;

namespace Santalla.Data;

public sealed record CachedVerdict(Verdict Verdict, int Score, string? ThreatName, string? ContentVersion, DateTimeOffset LastScanned);
public sealed record IncidentRow(long Id, DateTimeOffset At, string Path, string Sha256, Verdict Verdict, int Score, string? ThreatName, string Action, string Status);
public sealed record ScanHistoryRow(long Id, string Kind, DateTimeOffset Started, DateTimeOffset? Finished, int Files, int Detections, int Errors, bool Cancelled);
public sealed record UpdateHistoryRow(DateTimeOffset At, string Component, long? From, long? To, string Kind, string Result, string? Details);

/// <summary>Base operacional del cliente (santalla.db).</summary>
public sealed class OperationalStore(SqliteDb db)
{
    public SqliteDb Db => db;

    // ---------------- Files (caché de veredictos) ----------------

    public CachedVerdict? GetCachedVerdict(string sha256)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "SELECT Verdict, Score, ThreatName, ContentVersion, LastScanned FROM Files WHERE Sha256=$h", ("$h", sha256));
        using var r = cmd.ExecuteReader();
        if (!r.Read()) return null;
        return new CachedVerdict((Verdict)r.GetInt64(0), (int)r.GetInt64(1), r.Str("ThreatName"), r.Str("ContentVersion"), r.Date("LastScanned") ?? default);
    }

    public void SaveFile(FileHashes h, string path, Assessment a, string contentVersion)
    {
        using var c = db.Open();
        var now = Now();
        using var cmd = Cmd(c, """
            INSERT INTO Files(Sha256, Md5, Sha1, Size, LastPath, FirstSeen, LastScanned, Verdict, Score, ThreatName, ContentVersion)
            VALUES($h,$md5,$sha1,$sz,$p,$now,$now,$v,$s,$t,$cv)
            ON CONFLICT(Sha256) DO UPDATE SET LastPath=$p, LastScanned=$now, Verdict=$v, Score=$s, ThreatName=$t, ContentVersion=$cv
            """, ("$h", h.Sha256), ("$md5", h.Md5), ("$sha1", h.Sha1), ("$sz", h.Size), ("$p", path), ("$now", now),
            ("$v", (int)a.Verdict), ("$s", a.Score), ("$t", a.ThreatName), ("$cv", contentVersion));
        cmd.ExecuteNonQuery();
    }

    // ---------------- Historial de análisis ----------------

    public long BeginScan(ScanKind kind, string targets)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "INSERT INTO ScanHistory(Kind, Targets, Started) VALUES($k,$t,$now) RETURNING Id",
            ("$k", kind.ToString()), ("$t", targets), ("$now", Now()));
        return (long)cmd.ExecuteScalar()!;
    }

    public void EndScan(long id, int files, int detections, int errors, bool cancelled)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "UPDATE ScanHistory SET Finished=$now, FilesScanned=$f, Detections=$d, Errors=$e, Cancelled=$c WHERE Id=$id",
            ("$now", Now()), ("$f", files), ("$d", detections), ("$e", errors), ("$c", cancelled ? 1 : 0), ("$id", id));
        cmd.ExecuteNonQuery();
    }

    /// <summary>Acumula contadores en una sesión abierta (protección en tiempo real).</summary>
    public void AddToSession(long id, int files, int detections, int errors)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "UPDATE ScanHistory SET FilesScanned=FilesScanned+$f, Detections=Detections+$d, Errors=Errors+$e, Finished=$now WHERE Id=$id",
            ("$f", files), ("$d", detections), ("$e", errors), ("$now", Now()), ("$id", id));
        cmd.ExecuteNonQuery();
    }

    public void AddProcessEvent(int pid, int parentPid, string? image, string? commandLine, string? sha256, Verdict? verdict, string? details)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, """
            INSERT INTO ProcessEvents(At, Pid, ParentPid, Image, CommandLine, Sha256, Verdict, Details)
            VALUES($now,$p,$pp,$i,$cl,$h,$v,$d)
            """, ("$now", Now()), ("$p", pid), ("$pp", parentPid), ("$i", image), ("$cl", Core.Validation.Clip(commandLine, 4000)),
            ("$h", sha256), ("$v", (int?)verdict), ("$d", Core.Validation.Clip(details, 2000)));
        cmd.ExecuteNonQuery();
        using var prune = Cmd(c, "DELETE FROM ProcessEvents WHERE Id < (SELECT MAX(Id) - 50000 FROM ProcessEvents)");
        prune.ExecuteNonQuery();
    }

    public IReadOnlyList<(DateTimeOffset At, int Pid, int ParentPid, string? Image, string? CommandLine, Verdict? Verdict, string? Details)> ProcessEvents(int max = 200)
    {
        var list = new List<(DateTimeOffset, int, int, string?, string?, Verdict?, string?)>();
        using var c = db.Open();
        using var cmd = Cmd(c, "SELECT * FROM ProcessEvents ORDER BY Id DESC LIMIT $m", ("$m", max));
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add((r.Date("At") ?? default, (int)r.Long("Pid"), (int)r.Long("ParentPid"), r.Str("Image"), r.Str("CommandLine"),
                r.IsDBNull(r.GetOrdinal("Verdict")) ? null : (Verdict)r.Long("Verdict"), r.Str("Details")));
        return list;
    }

    /// <summary>Última ruta conocida de un hash (para volver a analizar tras el enriquecimiento).</summary>
    public string? LastPathOf(string sha256)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "SELECT LastPath FROM Files WHERE Sha256=$h", ("$h", sha256));
        return cmd.ExecuteScalar() as string;
    }

    public IReadOnlyList<ScanHistoryRow> ScanHistory(int max = 50)
    {
        var list = new List<ScanHistoryRow>();
        using var c = db.Open();
        using var cmd = Cmd(c, "SELECT * FROM ScanHistory ORDER BY Id DESC LIMIT $m", ("$m", max));
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new ScanHistoryRow(r.Long("Id"), r.Str("Kind")!, r.Date("Started") ?? default, r.Date("Finished"),
                (int)r.Long("FilesScanned"), (int)r.Long("Detections"), (int)r.Long("Errors"), r.Long("Cancelled") == 1));
        return list;
    }

    // ---------------- Detecciones e incidentes ----------------

    public void SaveDetections(long? scanId, ScanResult result)
    {
        using var c = db.Open();
        using var tx = c.BeginTransaction();
        var now = Now();
        foreach (var f in result.Assessment.Findings.Where(f => f.Weight > 0))
        {
            using var cmd = Cmd(c, """
                INSERT INTO Detections(ScanId, At, Path, Sha256, Engine, Category, RuleId, ThreatName, Weight, Confidence, Evidence)
                VALUES($sid,$now,$p,$h,$e,$cat,$r,$t,$w,$conf,$ev)
                """, ("$sid", scanId), ("$now", now), ("$p", result.Target.LogicalPath), ("$h", result.Target.Hashes.Sha256),
                ("$e", f.Engine), ("$cat", f.Category.ToString()), ("$r", f.RuleId), ("$t", f.ThreatName), ("$w", f.Weight),
                ("$conf", f.Confidence), ("$ev", Core.Validation.Clip(f.Evidence, 1024)));
            cmd.Transaction = tx;
            cmd.ExecuteNonQuery();
        }
        tx.Commit();
    }

    public long AddIncident(long? scanId, ScanResult r, string action, string status)
    {
        using var c = db.Open();
        var engines = string.Join(",", r.Assessment.Findings.Where(f => f.Weight > 0).Select(f => f.Engine).Distinct());
        using var cmd = Cmd(c, """
            INSERT INTO Incidents(At, ScanId, Path, Sha256, Verdict, Score, ThreatName, Action, Status, Details, Engines, Severity)
            VALUES($now,$sid,$p,$h,$v,$s,$t,$a,$st,$d,$e,$sev) RETURNING Id
            """, ("$now", Now()), ("$sid", scanId), ("$p", r.Target.LogicalPath), ("$h", r.Target.Hashes.Sha256),
            ("$v", (int)r.Assessment.Verdict), ("$s", r.Assessment.Score), ("$t", r.Assessment.ThreatName),
            ("$a", action), ("$st", status), ("$d", string.Join(" | ", r.Assessment.Explanation)), ("$e", engines),
            ("$sev", (int)r.Assessment.Severity));
        return (long)cmd.ExecuteScalar()!;
    }

    /// <summary>Columnas añadidas después de la v0.2 (Fase B): se crean si faltan en bases existentes.</summary>
    public void Migrate()
    {
        using var c = db.Open();
        foreach (var (col, type) in new[] { ("Engines", "TEXT"), ("Severity", "INTEGER") })
        {
            using var check = Cmd(c, "SELECT COUNT(*) FROM pragma_table_info('Incidents') WHERE name=$n", ("$n", col));
            if (Convert.ToInt64(check.ExecuteScalar()) == 0) Exec(c, $"ALTER TABLE Incidents ADD COLUMN {col} {type}");
        }
    }

    public sealed record SourceStat(string Engine, int Detections, int Malicious, int Suspicious, int FalsePositives);

    /// <summary>
    /// Efectividad observada por motor/fuente en este equipo: detecciones, cuántas fueron maliciosas o sospechosas y
    /// cuántas acabó marcando el usuario como falso positivo (lista blanca). Mide uso real, no una tasa de detección.
    /// </summary>
    public IReadOnlyList<SourceStat> SourceStats(int days)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, """
            SELECT Engines, Verdict, Status FROM Incidents
            WHERE Engines IS NOT NULL AND Engines <> '' AND At >= $since
            """, ("$since", DateTimeOffset.UtcNow.AddDays(-days).ToString("O")));
        var stats = new Dictionary<string, int[]>(StringComparer.OrdinalIgnoreCase);
        using var rd = cmd.ExecuteReader();
        while (rd.Read())
        {
            var verdict = (Verdict)rd.GetInt32(1);
            var fp = rd.GetString(2) == "FalsePositive";
            foreach (var engine in rd.GetString(0).Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                if (!stats.TryGetValue(engine, out var s)) stats[engine] = s = new int[4];
                s[0]++;
                if (verdict == Verdict.Malicious) s[1]++;
                if (verdict == Verdict.Suspicious) s[2]++;
                if (fp) s[3]++;
            }
        }
        return stats.Select(kv => new SourceStat(kv.Key, kv.Value[0], kv.Value[1], kv.Value[2], kv.Value[3]))
            .OrderByDescending(s => s.Detections).ToList();
    }

    public void UpdateIncident(long id, string action, string status)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "UPDATE Incidents SET Action=$a, Status=$s WHERE Id=$id", ("$a", action), ("$s", status), ("$id", id));
        cmd.ExecuteNonQuery();
    }

    /// <summary>Cierra los incidentes abiertos de un archivo (tras cuarentena manual o marcarlo como falso positivo).</summary>
    public int ResolveIncidents(string sha256, string action, string status)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "UPDATE Incidents SET Action=$a, Status=$s WHERE Sha256=$h AND Status IN ('Open','Pending')",
            ("$a", action), ("$s", status), ("$h", sha256));
        return cmd.ExecuteNonQuery();
    }

    /// <summary>Cierra las alertas abiertas que no son archivos detectados (señuelos, persistencia, red) tras revisarlas.</summary>
    /// <param name="pathPrefix">Si se indica, solo las alertas cuya ruta empieza por ese prefijo (sin distinguir mayúsculas).</param>
    public int CloseOpenAlerts(string reviewer, string? pathPrefix = null)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "UPDATE Incidents SET Status='Reviewed', Action=Action || ' · revisada por ' || $r " +
                               "WHERE Status IN ('Open','Pending') AND ($p IS NULL OR lower(substr(Path, 1, length($p))) = lower($p))",
            ("$r", reviewer), ("$p", pathPrefix));
        return cmd.ExecuteNonQuery();
    }

    public IReadOnlyList<IncidentRow> Incidents(int max = 200)
    {
        var list = new List<IncidentRow>();
        using var c = db.Open();
        using var cmd = Cmd(c, "SELECT * FROM Incidents ORDER BY Id DESC LIMIT $m", ("$m", max));
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new IncidentRow(r.Long("Id"), r.Date("At") ?? default, r.Str("Path")!, r.Str("Sha256")!, (Verdict)r.Long("Verdict"),
                (int)r.Long("Score"), r.Str("ThreatName"), r.Str("Action")!, r.Str("Status")!));
        return list;
    }

    public long CountIncidents(Verdict minVerdict)
    {
        using var c = db.Open();
        // Un mismo archivo detectado en varios análisis cuenta una vez.
        return Scalar(c, "SELECT COUNT(DISTINCT Sha256) FROM Incidents WHERE Verdict >= $v", ("$v", (int)minVerdict));
    }

    // ---------------- Cuarentena ----------------

    public long AddQuarantine(QuarantineEntry e, string? acl)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, """
            INSERT INTO Quarantine(OriginalPath, Sha256, Size, BlobName, Reason, ThreatName, QuarantinedAt, State, Acl)
            VALUES($p,$h,$s,$b,$r,$t,$at,$st,$acl) RETURNING Id
            """, ("$p", e.OriginalPath), ("$h", e.Sha256), ("$s", e.Size), ("$b", e.BlobName), ("$r", e.Reason),
            ("$t", e.ThreatName), ("$at", e.QuarantinedAt.ToString("O")), ("$st", e.State), ("$acl", acl));
        return (long)cmd.ExecuteScalar()!;
    }

    public QuarantineEntry? GetQuarantine(long id) => ListQuarantine(true, id).FirstOrDefault();

    public IReadOnlyList<QuarantineEntry> ListQuarantine(bool includeAll, long? id = null)
    {
        var list = new List<QuarantineEntry>();
        using var c = db.Open();
        var where = id is not null ? "WHERE Id=$id" : includeAll ? "" : "WHERE State='Quarantined'";
        using var cmd = Cmd(c, $"SELECT * FROM Quarantine {where} ORDER BY Id DESC", ("$id", id));
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new QuarantineEntry
            {
                Id = r.Long("Id"),
                OriginalPath = r.Str("OriginalPath")!,
                Sha256 = r.Str("Sha256")!,
                Size = r.Long("Size"),
                BlobName = r.Str("BlobName")!,
                Reason = r.Str("Reason")!,
                ThreatName = r.Str("ThreatName"),
                QuarantinedAt = r.Date("QuarantinedAt") ?? default,
                State = r.Str("State")!,
                RestoredAt = r.Date("RestoredAt"),
            });
        return list;
    }

    public void SetQuarantineState(long id, string state)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "UPDATE Quarantine SET State=$s, RestoredAt=CASE WHEN $s='Restored' THEN $now ELSE RestoredAt END WHERE Id=$id",
            ("$s", state), ("$now", Now()), ("$id", id));
        cmd.ExecuteNonQuery();
    }

    // ---------------- Listas blanca/negra ----------------

    public bool IsWhitelisted(string sha256)
    {
        using var c = db.Open();
        return Scalar(c, "SELECT COUNT(*) FROM Whitelist WHERE Sha256=$h", ("$h", sha256)) > 0;
    }

    public (string? ThreatName, string? Reason)? GetBlacklist(string sha256)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "SELECT ThreatName, Reason FROM Blacklist WHERE Sha256=$h", ("$h", sha256));
        using var r = cmd.ExecuteReader();
        return r.Read() ? (r.Str("ThreatName"), r.Str("Reason")) : null;
    }

    public void AddWhitelist(string sha256, string reason, string source = "user")
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "INSERT OR REPLACE INTO Whitelist(Sha256, Reason, Source, AddedAt) VALUES($h,$r,$s,$now)",
            ("$h", sha256), ("$r", reason), ("$s", source), ("$now", Now()));
        cmd.ExecuteNonQuery();
        // Invalida el veredicto en caché.
        using var del = Cmd(c, "DELETE FROM Files WHERE Sha256=$h", ("$h", sha256));
        del.ExecuteNonQuery();
        ResolveIncidents(sha256, "Whitelist", "FalsePositive");
    }

    public void AddBlacklist(string sha256, string? threatName, string reason, string source = "user")
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "INSERT OR REPLACE INTO Blacklist(Sha256, ThreatName, Reason, Source, AddedAt) VALUES($h,$t,$r,$s,$now)",
            ("$h", sha256), ("$t", threatName), ("$r", reason), ("$s", source), ("$now", Now()));
        cmd.ExecuteNonQuery();
        using var del = Cmd(c, "DELETE FROM Files WHERE Sha256=$h", ("$h", sha256));
        del.ExecuteNonQuery();
    }

    public bool RemoveWhitelist(string sha256)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "DELETE FROM Whitelist WHERE Sha256=$h", ("$h", sha256));
        return cmd.ExecuteNonQuery() > 0;
    }

    public IReadOnlyList<(string Sha256, string? Reason, DateTimeOffset At)> Whitelist()
    {
        var list = new List<(string, string?, DateTimeOffset)>();
        using var c = db.Open();
        using var cmd = Cmd(c, "SELECT Sha256, Reason, AddedAt FROM Whitelist ORDER BY AddedAt DESC");
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add((r.GetString(0), r.Str("Reason"), r.Date("AddedAt") ?? default));
        return list;
    }

    // ---------------- Actualizaciones ----------------

    public void AddUpdateHistory(string component, long? from, long? to, string kind, string result, string? details)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, """
            INSERT INTO UpdateHistory(At, Component, FromVersion, ToVersion, Kind, Result, Details)
            VALUES($now,$c,$f,$t,$k,$r,$d)
            """, ("$now", Now()), ("$c", component), ("$f", from), ("$t", to), ("$k", kind), ("$r", result), ("$d", details));
        cmd.ExecuteNonQuery();
    }

    public IReadOnlyList<UpdateHistoryRow> UpdateHistory(int max = 50)
    {
        var list = new List<UpdateHistoryRow>();
        using var c = db.Open();
        using var cmd = Cmd(c, "SELECT * FROM UpdateHistory ORDER BY Id DESC LIMIT $m", ("$m", max));
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            long? from = r.IsDBNull(r.GetOrdinal("FromVersion")) ? null : r.Long("FromVersion");
            long? to = r.IsDBNull(r.GetOrdinal("ToVersion")) ? null : r.Long("ToVersion");
            list.Add(new UpdateHistoryRow(r.Date("At") ?? default, r.Str("Component")!, from, to, r.Str("Kind")!, r.Str("Result")!, r.Str("Details")));
        }
        return list;
    }

    public string? GetMeta(string key)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "SELECT Value FROM Meta WHERE Key=$k", ("$k", key));
        return cmd.ExecuteScalar() as string;
    }

    public void SetMeta(string key, string value)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "INSERT INTO Meta(Key,Value) VALUES($k,$v) ON CONFLICT(Key) DO UPDATE SET Value=$v", ("$k", key), ("$v", value));
        cmd.ExecuteNonQuery();
    }
}
