using Santalla.Core.Models;
using static Santalla.Data.SqliteDb;

namespace Santalla.Data;

public sealed record UpsertStats(int Added, int Updated);

/// <summary>B. Threat Intelligence Database (intel.db).</summary>
public sealed class IntelStore(SqliteDb db)
{
    public SqliteDb Db => db;

    /// <summary>
    /// Deduplica por (Tipo, Valor). Si el indicador ya existe desde otra fuente, se fusionan
    /// las fuentes y la confianza se combina como 1-(1-a)(1-b).
    /// </summary>
    public UpsertStats UpsertIndicators(IEnumerable<Indicator> indicators)
    {
        int added = 0, updated = 0;
        using var c = db.Open();
        using var tx = c.BeginTransaction();
        var now = Now();
        foreach (var i in indicators)
        {
            using var sel = Cmd(c, "SELECT Sources, Confidence, Validation, FirstSeen FROM Indicators WHERE Type=$t AND Value=$v",
                ("$t", (int)i.Type), ("$v", i.Value));
            sel.Transaction = tx;
            using var r = sel.ExecuteReader();
            if (r.Read())
            {
                var sources = r.GetString(0).Split(',', StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.OrdinalIgnoreCase);
                var conf = r.GetDouble(1);
                var validation = (ValidationState)r.GetInt64(2);
                r.Close();
                if (sources.Add(i.Source)) conf = 1 - (1 - conf) * (1 - i.Confidence);
                else conf = Math.Max(conf, i.Confidence);
                // Un falso positivo/rechazo confirmado no se reactiva por un feed.
                if (validation is not (ValidationState.FalsePositive or ValidationState.Rejected))
                    validation = (ValidationState)Math.Max((int)validation, (int)i.Validation);
                using var up = Cmd(c, """
                    UPDATE Indicators SET Sources=$s, Confidence=$c, LastSeen=$ls, UpdatedAt=$now, Validation=$val,
                        Family=COALESCE($f, Family), Classification=COALESCE($cl, Classification),
                        Evidence=COALESCE($e, Evidence), Reference=COALESCE($ref, Reference)
                    WHERE Type=$t AND Value=$v
                    """, ("$s", string.Join(',', sources)), ("$c", conf), ("$ls", i.LastSeen.ToString("O")), ("$now", now),
                    ("$val", (int)validation), ("$f", i.Family), ("$cl", i.Classification), ("$e", i.Evidence),
                    ("$ref", i.Reference), ("$t", (int)i.Type), ("$v", i.Value));
                up.Transaction = tx;
                up.ExecuteNonQuery();
                updated++;
            }
            else
            {
                r.Close();
                using var ins = Cmd(c, """
                    INSERT INTO Indicators(Type, Value, Sources, Family, Classification, Confidence, FirstSeen, LastSeen,
                        AddedAt, UpdatedAt, Evidence, Reference, Validation, Tags)
                    VALUES($t,$v,$s,$f,$cl,$c,$fs,$ls,$now,$now,$e,$ref,$val,$tags)
                    """, ("$t", (int)i.Type), ("$v", i.Value), ("$s", i.Source), ("$f", i.Family), ("$cl", i.Classification),
                    ("$c", i.Confidence), ("$fs", i.FirstSeen.ToString("O")), ("$ls", i.LastSeen.ToString("O")), ("$now", now),
                    ("$e", i.Evidence), ("$ref", i.Reference), ("$val", (int)i.Validation), ("$tags", string.Join(',', i.Tags)));
                ins.Transaction = tx;
                ins.ExecuteNonQuery();
                added++;
            }
        }
        tx.Commit();
        return new UpsertStats(added, updated);
    }

    /// <summary>Caduca IOC de red no vistos en <paramref name="maxAge"/>. Los hashes no caducan.</summary>
    public int ExpireNetworkIndicators(IndicatorType type, TimeSpan maxAge)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, $"""
            UPDATE Indicators SET Validation={(int)ValidationState.Expired}, UpdatedAt=$now
            WHERE Type=$t AND LastSeen < $limit AND Validation NOT IN ({(int)ValidationState.Expired},{(int)ValidationState.FalsePositive},{(int)ValidationState.Rejected})
            """, ("$t", (int)type), ("$limit", DateTimeOffset.UtcNow.Subtract(maxAge).ToString("O")), ("$now", Now()));
        return cmd.ExecuteNonQuery();
    }

    public IReadOnlyList<Indicator> Query(IndicatorType? type = null, ValidationState? minState = null, double minConfidence = 0, int limit = int.MaxValue, bool newestFirst = false)
    {
        var list = new List<Indicator>();
        using var c = db.Open();
        var where = new List<string> { "Confidence >= $minc" };
        if (type is not null) where.Add("Type = $t");
        if (minState is not null) where.Add($"Validation >= $ms AND Validation <= {(int)ValidationState.Active}");
        using var cmd = Cmd(c, $"""
            SELECT * FROM Indicators WHERE {string.Join(" AND ", where)}
            ORDER BY {(newestFirst ? "AddedAt DESC" : "Type, Value")} LIMIT $lim
            """, ("$minc", minConfidence), ("$t", (int?)type), ("$ms", (int?)minState), ("$lim", limit));
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(ReadIndicator(r));
        return list;
    }

    public Indicator? Find(IndicatorType type, string value)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "SELECT * FROM Indicators WHERE Type=$t AND Value=$v", ("$t", (int)type), ("$v", value));
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadIndicator(r) : null;
    }

    public int SetValidation(IndicatorType type, ValidationState from, ValidationState to, double minConfidence)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "UPDATE Indicators SET Validation=$to, UpdatedAt=$now WHERE Type=$t AND Validation=$from AND Confidence >= $mc",
            ("$to", (int)to), ("$now", Now()), ("$t", (int)type), ("$from", (int)from), ("$mc", minConfidence));
        return cmd.ExecuteNonQuery();
    }

    public bool SetValidation(IndicatorType type, string value, ValidationState to)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "UPDATE Indicators SET Validation=$to, UpdatedAt=$now WHERE Type=$t AND Value=$v",
            ("$to", (int)to), ("$now", Now()), ("$t", (int)type), ("$v", value));
        return cmd.ExecuteNonQuery() > 0;
    }

    private static Indicator ReadIndicator(Microsoft.Data.Sqlite.SqliteDataReader r) => new()
    {
        Type = (IndicatorType)r.Long("Type"),
        Value = r.Str("Value")!,
        Source = r.Str("Sources")!,
        Family = r.Str("Family"),
        Classification = r.Str("Classification"),
        Confidence = r.Dbl("Confidence"),
        FirstSeen = r.Date("FirstSeen") ?? DateTimeOffset.MinValue,
        LastSeen = r.Date("LastSeen") ?? DateTimeOffset.MinValue,
        Evidence = r.Str("Evidence"),
        Reference = r.Str("Reference"),
        Validation = (ValidationState)r.Long("Validation"),
        Tags = (r.Str("Tags") ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries),
    };

    public long CountIndicators(bool activeOnly = true)
    {
        using var c = db.Open();
        return Scalar(c, activeOnly
            ? $"SELECT COUNT(*) FROM Indicators WHERE Validation NOT IN ({(int)ValidationState.Expired},{(int)ValidationState.FalsePositive},{(int)ValidationState.Rejected})"
            : "SELECT COUNT(*) FROM Indicators");
    }

    // ---------------- Informes de reputación (VirusTotal y otros) ----------------

    public void SaveReport(ReputationReport rep, TimeSpan ttl)
    {
        using var c = db.Open();
        using var tx = c.BeginTransaction();
        using (var cmd = Cmd(c, """
            INSERT INTO VirusTotalReports(Sha256, Md5, Sha1, FileName, FileType, Size, Found, LastAnalysisDate, FirstSubmission,
                Malicious, Suspicious, Undetected, Harmless, Reputation, ThreatLabel, ThreatCategory, Family, Tags,
                Json, RetrievedAt, ExpiresAt, Source)
            VALUES($sha,$md5,$sha1,$fn,$ft,$sz,$found,$lad,$fsd,$m,$s,$u,$h,$rep,$tl,$tc,$fam,$tags,$json,$ret,$exp,$src)
            ON CONFLICT(Sha256, Source) DO UPDATE SET Md5=$md5, Sha1=$sha1, FileName=$fn, FileType=$ft, Size=$sz, Found=$found,
                LastAnalysisDate=$lad, FirstSubmission=$fsd, Malicious=$m, Suspicious=$s, Undetected=$u, Harmless=$h, Reputation=$rep,
                ThreatLabel=$tl, ThreatCategory=$tc, Family=$fam, Tags=$tags, Json=$json, RetrievedAt=$ret, ExpiresAt=$exp
            """,
            ("$sha", rep.Sha256), ("$md5", rep.Md5), ("$sha1", rep.Sha1), ("$fn", rep.FileName), ("$ft", rep.FileType),
            ("$sz", rep.Size), ("$found", rep.Found ? 1 : 0), ("$lad", rep.LastAnalysisDate?.ToString("O")), ("$fsd", rep.FirstSubmissionDate?.ToString("O")),
            ("$m", rep.Malicious), ("$s", rep.Suspicious), ("$u", rep.Undetected), ("$h", rep.Harmless),
            ("$rep", rep.Reputation), ("$tl", rep.ThreatLabel), ("$tc", rep.ThreatCategory), ("$fam", rep.Family),
            ("$tags", string.Join(',', rep.Tags)), ("$json", rep.RawJson), ("$ret", rep.RetrievedAt.ToString("O")),
            ("$exp", rep.RetrievedAt.Add(ttl).ToString("O")), ("$src", rep.Source)))
        {
            cmd.Transaction = tx;
            cmd.ExecuteNonQuery();
        }
        using (var del = Cmd(c, "DELETE FROM ReputationDetections WHERE Sha256=$h AND Source=$s", ("$h", rep.Sha256), ("$s", rep.Source)))
        {
            del.Transaction = tx;
            del.ExecuteNonQuery();
        }
        foreach (var (engine, result) in rep.EngineDetections)
        {
            using var ins = Cmd(c, "INSERT OR REPLACE INTO ReputationDetections(Sha256, Source, Engine, Result) VALUES($h,$s,$e,$r)",
                ("$h", rep.Sha256), ("$s", rep.Source), ("$e", engine), ("$r", result));
            ins.Transaction = tx;
            ins.ExecuteNonQuery();
        }
        tx.Commit();
    }

    /// <summary>Devuelve el informe en caché si no ha caducado (o cualquiera si <paramref name="includeExpired"/>).</summary>
    public ReputationReport? GetReport(string sha256, string source, bool includeExpired = false)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "SELECT * FROM VirusTotalReports WHERE Sha256=$h AND Source=$src" + (includeExpired ? "" : " AND ExpiresAt > $now"),
            ("$h", sha256), ("$src", source), ("$now", Now()));
        using var r = cmd.ExecuteReader();
        if (!r.Read()) return null;
        var rep = new ReputationReport
        {
            Source = source,
            Sha256 = r.Str("Sha256")!,
            Found = r.Long("Found") == 1,
            Md5 = r.Str("Md5"),
            Sha1 = r.Str("Sha1"),
            FileName = r.Str("FileName"),
            FileType = r.Str("FileType"),
            Size = r.Long("Size"),
            LastAnalysisDate = r.Date("LastAnalysisDate"),
            FirstSubmissionDate = r.Date("FirstSubmission"),
            Malicious = (int)r.Long("Malicious"),
            Suspicious = (int)r.Long("Suspicious"),
            Undetected = (int)r.Long("Undetected"),
            Harmless = (int)r.Long("Harmless"),
            Reputation = r.IsDBNull(r.GetOrdinal("Reputation")) ? null : (int)r.Long("Reputation"),
            ThreatLabel = r.Str("ThreatLabel"),
            ThreatCategory = r.Str("ThreatCategory"),
            Family = r.Str("Family"),
            Tags = (r.Str("Tags") ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries),
            RetrievedAt = r.Date("RetrievedAt") ?? DateTimeOffset.MinValue,
        };
        r.Close();
        var det = new Dictionary<string, string>();
        using var dc = Cmd(c, "SELECT Engine, Result FROM ReputationDetections WHERE Sha256=$h AND Source=$s", ("$h", sha256), ("$s", source));
        using var dr = dc.ExecuteReader();
        while (dr.Read()) det[dr.GetString(0)] = dr.IsDBNull(1) ? "" : dr.GetString(1);
        return rep with { EngineDetections = det };
    }

    // ---------------- Cola de consultas pendientes y cuotas ----------------

    public void EnqueueLookup(string sha256, string provider, string? error)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, """
            INSERT INTO PendingLookups(Sha256, Provider, QueuedAt, Attempts, LastError) VALUES($h,$p,$now,0,$e)
            ON CONFLICT(Sha256, Provider) DO UPDATE SET Attempts=Attempts+1, LastError=$e
            """, ("$h", sha256), ("$p", provider), ("$now", Now()), ("$e", error));
        cmd.ExecuteNonQuery();
    }

    public void DequeueLookup(string sha256, string provider)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "DELETE FROM PendingLookups WHERE Sha256=$h AND Provider=$p", ("$h", sha256), ("$p", provider));
        cmd.ExecuteNonQuery();
    }

    public IReadOnlyList<string> PendingLookups(string provider, int max)
    {
        var list = new List<string>();
        using var c = db.Open();
        using var cmd = Cmd(c, "SELECT Sha256 FROM PendingLookups WHERE Provider=$p AND Attempts < 10 ORDER BY QueuedAt LIMIT $m", ("$p", provider), ("$m", max));
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(r.GetString(0));
        return list;
    }

    public long CountPending(string provider)
    {
        using var c = db.Open();
        return Scalar(c, "SELECT COUNT(*) FROM PendingLookups WHERE Provider=$p", ("$p", provider));
    }

    public void RecordApiCall(string provider)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "INSERT INTO ApiUsage(Provider, At) VALUES($p,$now)", ("$p", provider), ("$now", Now()));
        cmd.ExecuteNonQuery();
        // Mantener solo 2 días de historial de cuotas.
        using var del = Cmd(c, "DELETE FROM ApiUsage WHERE At < $lim", ("$lim", DateTimeOffset.UtcNow.AddDays(-2).ToString("O")));
        del.ExecuteNonQuery();
    }

    public long CountApiCalls(string provider, TimeSpan window)
    {
        using var c = db.Open();
        return Scalar(c, "SELECT COUNT(*) FROM ApiUsage WHERE Provider=$p AND At >= $since",
            ("$p", provider), ("$since", DateTimeOffset.UtcNow.Subtract(window).ToString("O")));
    }

    public DateTimeOffset? OldestApiCall(string provider, TimeSpan window)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "SELECT MIN(At) FROM ApiUsage WHERE Provider=$p AND At >= $since",
            ("$p", provider), ("$since", DateTimeOffset.UtcNow.Subtract(window).ToString("O")));
        return ParseDate(cmd.ExecuteScalar());
    }

    // ---------------- Estado de fuentes, errores, historial de cambios ----------------

    public void RecordSourceResult(string source, bool ok, int count, string? error)
    {
        using var c = db.Open();
        var now = Now();
        using var cmd = Cmd(c, """
            INSERT INTO SourceStatus(Source, Enabled, LastSuccess, LastAttempt, LastError, LastCount)
            VALUES($s, 1, CASE WHEN $ok THEN $now END, $now, $e, $n)
            ON CONFLICT(Source) DO UPDATE SET LastAttempt=$now, LastError=$e,
                LastSuccess=CASE WHEN $ok THEN $now ELSE LastSuccess END,
                LastCount=CASE WHEN $ok THEN $n ELSE LastCount END
            """, ("$s", source), ("$ok", ok), ("$now", now), ("$e", error), ("$n", count));
        cmd.ExecuteNonQuery();
        if (!ok && error is not null) LogError(source, error);
    }

    public void LogError(string source, string message)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "INSERT INTO IntelErrors(At, Source, Message) VALUES($now,$s,$m)", ("$now", Now()), ("$s", source), ("$m", message));
        cmd.ExecuteNonQuery();
    }

    public void LogChange(string source, int added, int updated, int expired, int rejected)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "INSERT INTO ChangeLog(At, Source, Added, Updated, Expired, Rejected) VALUES($now,$s,$a,$u,$e,$r)",
            ("$now", Now()), ("$s", source), ("$a", added), ("$u", updated), ("$e", expired), ("$r", rejected));
        cmd.ExecuteNonQuery();
    }

    public IReadOnlyList<SourceStatus> SourceStatuses()
    {
        var list = new List<SourceStatus>();
        using var c = db.Open();
        using var cmd = Cmd(c, "SELECT * FROM SourceStatus ORDER BY Source");
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new SourceStatus
            {
                Source = r.Str("Source")!,
                Enabled = r.Long("Enabled") == 1,
                LastSuccess = r.Date("LastSuccess"),
                LastAttempt = r.Date("LastAttempt"),
                LastError = r.Str("LastError"),
                LastCount = (int)r.Long("LastCount"),
            });
        return list;
    }

    public IReadOnlyList<string> RecentErrors(int max = 20)
    {
        var list = new List<string>();
        using var c = db.Open();
        using var cmd = Cmd(c, "SELECT At, Source, Message FROM IntelErrors ORDER BY Id DESC LIMIT $m", ("$m", max));
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add($"{r.GetString(0)[..19]} [{r.GetString(1)}] {r.GetString(2)}");
        return list;
    }

    public void ReportEndpoint(string machine, long version, string? error)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, """
            INSERT INTO Endpoints(Machine, Version, ReportedAt, LastError) VALUES($m,$v,$now,$e)
            ON CONFLICT(Machine) DO UPDATE SET Version=$v, ReportedAt=$now, LastError=$e
            """, ("$m", machine), ("$v", version), ("$now", Now()), ("$e", error));
        cmd.ExecuteNonQuery();
    }

    public IReadOnlyList<EndpointStatus> Endpoints()
    {
        var list = new List<EndpointStatus>();
        using var c = db.Open();
        using var cmd = Cmd(c, "SELECT * FROM Endpoints ORDER BY Machine");
        using var r = cmd.ExecuteReader();
        while (r.Read())
            list.Add(new EndpointStatus(r.Str("Machine")!, r.Long("Version"), r.Date("ReportedAt") ?? default, r.Str("LastError")));
        return list;
    }
}
