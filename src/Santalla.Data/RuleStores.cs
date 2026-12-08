using System.Security.Cryptography;
using System.Text;
using Santalla.Core.Models;
using static Santalla.Data.SqliteDb;

namespace Santalla.Data;

public sealed record BehaviorRule(
    string Id, string Kind, string Pattern, int Weight, string Description,
    string? FileTypes, bool Enabled, string Source, int Version, ValidationState Validation);

/// <summary>C. Behavioral Rules Database (behavior.db).</summary>
public sealed class BehaviorStore(SqliteDb db)
{
    public SqliteDb Db => db;

    public IReadOnlyList<BehaviorRule> ActiveRules(string kind)
    {
        var list = new List<BehaviorRule>();
        using var c = db.Open();
        using var cmd = Cmd(c, $"SELECT * FROM BehaviorRules WHERE Kind=$k AND Enabled=1 AND Validation IN ({(int)ValidationState.Approved},{(int)ValidationState.Active})",
            ("$k", kind));
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(Read(r));
        return list;
    }

    public IReadOnlyList<BehaviorRule> All()
    {
        var list = new List<BehaviorRule>();
        using var c = db.Open();
        using var cmd = Cmd(c, "SELECT * FROM BehaviorRules ORDER BY Kind, Id");
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(Read(r));
        return list;
    }

    /// <summary>Inserta o actualiza (solo si la versión es mayor o igual).</summary>
    public int Upsert(IEnumerable<BehaviorRule> rules)
    {
        var n = 0;
        using var c = db.Open();
        using var tx = c.BeginTransaction();
        var now = Now();
        foreach (var rule in rules)
        {
            using var cmd = Cmd(c, """
                INSERT INTO BehaviorRules(Id, Kind, Pattern, Weight, Description, FileTypes, Enabled, Source, Version, Validation, AddedAt, UpdatedAt)
                VALUES($id,$k,$p,$w,$d,$ft,$en,$s,$v,$val,$now,$now)
                ON CONFLICT(Id) DO UPDATE SET Kind=$k, Pattern=$p, Weight=$w, Description=$d, FileTypes=$ft, Enabled=$en,
                    Source=$s, Version=$v, Validation=$val, UpdatedAt=$now
                WHERE excluded.Version >= BehaviorRules.Version
                """, ("$id", rule.Id), ("$k", rule.Kind), ("$p", rule.Pattern), ("$w", rule.Weight), ("$d", rule.Description),
                ("$ft", rule.FileTypes), ("$en", rule.Enabled ? 1 : 0), ("$s", rule.Source), ("$v", rule.Version),
                ("$val", (int)rule.Validation), ("$now", now));
            cmd.Transaction = tx;
            n += cmd.ExecuteNonQuery();
        }
        tx.Commit();
        return n;
    }

    /// <summary>Desactiva las reglas de una fuente que ya no están en su conjunto actual (reglas retiradas o renombradas).</summary>
    public int DisableMissing(string source, IReadOnlyCollection<string> currentIds)
    {
        var keep = currentIds.ToHashSet(StringComparer.Ordinal);
        var stale = All().Where(r => r.Source == source && r.Enabled && !keep.Contains(r.Id)).Select(r => r.Id).ToList();
        using var c = db.Open();
        foreach (var id in stale)
        {
            using var cmd = Cmd(c, "UPDATE BehaviorRules SET Enabled=0, UpdatedAt=$now WHERE Id=$id", ("$id", id), ("$now", Now()));
            cmd.ExecuteNonQuery();
        }
        return stale.Count;
    }

    public long Count()
    {
        using var c = db.Open();
        return Scalar(c, "SELECT COUNT(*) FROM BehaviorRules WHERE Enabled=1");
    }

    /// <summary>Huella del contenido de las reglas de un tipo (cambia si cambia cualquier patrón, peso o estado).</summary>
    public string Fingerprint(string kind)
    {
        var sb = new StringBuilder();
        foreach (var r in All().Where(r => r.Kind == kind))
            sb.Append(r.Id).Append('|').Append(r.Pattern).Append('|').Append(r.Weight).Append('|').Append(r.Enabled).Append('|').Append((int)r.Validation).Append('\n');
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString())))[..12];
    }

    private static BehaviorRule Read(Microsoft.Data.Sqlite.SqliteDataReader r) => new(
        r.Str("Id")!, r.Str("Kind")!, r.Str("Pattern")!, (int)r.Long("Weight"), r.Str("Description")!,
        r.Str("FileTypes"), r.Long("Enabled") == 1, r.Str("Source")!, (int)r.Long("Version"), (ValidationState)r.Long("Validation"));
}

/// <summary>D. YARA Rules Database (yara.db). Toda regla nace en estado Proposed.</summary>
public sealed class YaraStore(SqliteDb db)
{
    public SqliteDb Db => db;

    public static string Sha256Of(string text) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text.Replace("\r\n", "\n").Trim())));

    /// <summary>
    /// Huella de la lógica de una regla: sin comentarios, sin bloque meta, sin nombre ni espacios. Dos reglas con
    /// la misma huella detectan exactamente lo mismo aunque se llamen distinto (p. ej. variantes renombradas en YARAify).
    /// </summary>
    public static string LogicFingerprint(string text)
    {
        var t = System.Text.RegularExpressions.Regex.Replace(text, @"/\*.*?\*/", "", System.Text.RegularExpressions.RegexOptions.Singleline);
        t = System.Text.RegularExpressions.Regex.Replace(t, @"//[^\n]*", "");
        t = System.Text.RegularExpressions.Regex.Replace(t, @"meta\s*:.*?(?=strings\s*:|condition\s*:)", "", System.Text.RegularExpressions.RegexOptions.Singleline);
        t = System.Text.RegularExpressions.Regex.Replace(t, @"^\s*((private|global)\s+)*rule\s+\w+", "rule X", System.Text.RegularExpressions.RegexOptions.Multiline);
        return Sha256Of(System.Text.RegularExpressions.Regex.Replace(t, @"\s+", " "));
    }

    /// <summary>Añade una regla (deduplicada por SHA-256 del texto). Devuelve el Id y si era nueva.</summary>
    public (long Id, bool IsNew) Add(YaraRuleSource rule, ValidationState state = ValidationState.Proposed)
    {
        var sha = Sha256Of(rule.Text);
        using var c = db.Open();
        using (var sel = Cmd(c, "SELECT Id FROM YaraRules WHERE Sha256=$h", ("$h", sha)))
            if (sel.ExecuteScalar() is long existing) return (existing, false);

        var now = Now();
        var version = 1 + Scalar(c, "SELECT COALESCE(MAX(Version),0) FROM YaraRules WHERE Name=$n AND Source=$s", ("$n", rule.Name), ("$s", rule.Source));
        using var cmd = Cmd(c, """
            INSERT INTO YaraRules(Name, Source, License, Sha256, Text, Reference, State, Version, AddedAt, UpdatedAt)
            VALUES($n,$s,$l,$h,$t,$ref,$st,$v,$now,$now) RETURNING Id
            """, ("$n", rule.Name), ("$s", rule.Source), ("$l", rule.License), ("$h", sha), ("$t", rule.Text),
            ("$ref", rule.Reference), ("$st", (int)state), ("$v", version), ("$now", now));
        var id = (long)cmd.ExecuteScalar()!;
        // Una nueva versión de la misma regla sustituye a la anterior activa solo cuando sea aprobada.
        return (id, true);
    }

    public IReadOnlyList<YaraRuleInfo> List(ValidationState? state = null)
    {
        var list = new List<YaraRuleInfo>();
        using var c = db.Open();
        using var cmd = Cmd(c, "SELECT * FROM YaraRules" + (state is null ? "" : " WHERE State=$s") + " ORDER BY Id", ("$s", (int?)state));
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(ReadInfo(r));
        return list;
    }

    public string? GetText(long id)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "SELECT Text FROM YaraRules WHERE Id=$id", ("$id", id));
        return cmd.ExecuteScalar() as string;
    }

    /// <summary>Reglas con texto disponible (las recibidas solo como metadatos de un paquete compilado se omiten).</summary>
    public IReadOnlyList<(long Id, string Name, string Text)> Texts(params ValidationState[] states)
    {
        var list = new List<(long, string, string)>();
        using var c = db.Open();
        using var cmd = Cmd(c, $"SELECT Id, Name, Text FROM YaraRules WHERE State IN ({string.Join(',', states.Select(s => (int)s))}) AND Text <> '' ORDER BY Id");
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add((r.GetInt64(0), r.GetString(1), r.GetString(2)));
        return list;
    }

    public void UpdateValidation(long id, ValidationState state, int benignHits, int labHits, string? error)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "UPDATE YaraRules SET State=$s, BenignHits=$b, LabHits=$l, LastError=$e, UpdatedAt=$now WHERE Id=$id",
            ("$s", (int)state), ("$b", benignHits), ("$l", labHits), ("$e", error), ("$now", Now()), ("$id", id));
        cmd.ExecuteNonQuery();
    }

    /// <summary>Aprobación humana: solo se permite desde Validated. Retira versiones anteriores activas.</summary>
    public bool Approve(long id, string approvedBy)
    {
        using var c = db.Open();
        using var tx = c.BeginTransaction();
        using var info = Cmd(c, "SELECT Name, Source, State FROM YaraRules WHERE Id=$id", ("$id", id));
        info.Transaction = tx;
        using var r = info.ExecuteReader();
        if (!r.Read() || (ValidationState)r.GetInt64(2) != ValidationState.Validated) return false;
        var (name, source) = (r.GetString(0), r.GetString(1));
        r.Close();
        using (var retire = Cmd(c, "UPDATE YaraRules SET State=$exp, UpdatedAt=$now WHERE Name=$n AND Source=$s AND State IN ($ap,$ac) AND Id<>$id",
            ("$exp", (int)ValidationState.Expired), ("$now", Now()), ("$n", name), ("$s", source),
            ("$ap", (int)ValidationState.Approved), ("$ac", (int)ValidationState.Active), ("$id", id)))
        {
            retire.Transaction = tx;
            retire.ExecuteNonQuery();
        }
        using var cmd = Cmd(c, "UPDATE YaraRules SET State=$s, ApprovedBy=$by, UpdatedAt=$now WHERE Id=$id",
            ("$s", (int)ValidationState.Approved), ("$by", approvedBy), ("$now", Now()), ("$id", id));
        cmd.Transaction = tx;
        cmd.ExecuteNonQuery();
        tx.Commit();
        return true;
    }

    public void SetState(long id, ValidationState state)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "UPDATE YaraRules SET State=$s, UpdatedAt=$now WHERE Id=$id", ("$s", (int)state), ("$now", Now()), ("$id", id));
        cmd.ExecuteNonQuery();
    }

    public void RecordFalsePositive(long ruleId, string sha256, string? path, string? note)
    {
        using var c = db.Open();
        using var cmd = Cmd(c, "INSERT INTO FalsePositives(RuleId, Sha256, Path, At, Note) VALUES($r,$h,$p,$now,$n)",
            ("$r", ruleId), ("$h", sha256), ("$p", path), ("$now", Now()), ("$n", note));
        cmd.ExecuteNonQuery();
    }

    public long Count(params ValidationState[] states)
    {
        using var c = db.Open();
        return Scalar(c, $"SELECT COUNT(*) FROM YaraRules WHERE State IN ({string.Join(',', states.Select(s => (int)s))})");
    }

    /// <summary>Ruta del conjunto compilado recibido en el último paquete aplicado (null si no hay).</summary>
    public string? PackageCompiledRules
    {
        get
        {
            using var c = db.Open();
            using var cmd = Cmd(c, "SELECT Value FROM Meta WHERE Key='PackageCompiled'");
            return cmd.ExecuteScalar() as string;
        }
        set
        {
            using var c = db.Open();
            using var cmd = value is null
                ? Cmd(c, "DELETE FROM Meta WHERE Key='PackageCompiled'")
                : Cmd(c, "INSERT INTO Meta(Key,Value) VALUES('PackageCompiled',$v) ON CONFLICT(Key) DO UPDATE SET Value=$v", ("$v", value));
            cmd.ExecuteNonQuery();
        }
    }

    /// <summary>Reemplaza el conjunto activo por el recibido en un paquete firmado (metadatos o textos).</summary>
    public void ReplaceActiveSet(IEnumerable<YaraRuleSource> rules)
    {
        using var c = db.Open();
        using var tx = c.BeginTransaction();
        Exec(c, $"UPDATE YaraRules SET State={(int)ValidationState.Expired} WHERE State IN ({(int)ValidationState.Approved},{(int)ValidationState.Active}) AND Source <> 'local'", tx);
        var now = Now();
        foreach (var rule in rules)
        {
            var sha = rule.Sha256 ?? Sha256Of(rule.Text);
            using var cmd = Cmd(c, """
                INSERT INTO YaraRules(Name, Source, License, Sha256, Text, Reference, State, AddedAt, UpdatedAt, ApprovedBy)
                VALUES($n,$s,$l,$h,$t,$ref,$st,$now,$now,'package')
                ON CONFLICT(Sha256) DO UPDATE SET State=$st, UpdatedAt=$now
                """, ("$n", rule.Name), ("$s", rule.Source), ("$l", rule.License), ("$h", sha), ("$t", rule.Text),
                ("$ref", rule.Reference), ("$st", (int)ValidationState.Active), ("$now", now));
            cmd.Transaction = tx;
            cmd.ExecuteNonQuery();
        }
        tx.Commit();
    }

    private static YaraRuleInfo ReadInfo(Microsoft.Data.Sqlite.SqliteDataReader r) => new()
    {
        Id = r.Long("Id"),
        Name = r.Str("Name")!,
        Source = r.Str("Source")!,
        License = r.Str("License")!,
        Sha256 = r.Str("Sha256")!,
        State = (ValidationState)r.Long("State"),
        Version = (int)r.Long("Version"),
        BenignHits = (int)r.Long("BenignHits"),
        LabHits = (int)r.Long("LabHits"),
        LastError = r.Str("LastError"),
        AddedAt = r.Date("AddedAt") ?? default,
        UpdatedAt = r.Date("UpdatedAt") ?? default,
        ApprovedBy = r.Str("ApprovedBy"),
    };
}
