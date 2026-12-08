using Microsoft.Data.Sqlite;

namespace Santalla.Data;

/// <summary>Base SQLite individual: abre conexiones configuradas y aplica el esquema.</summary>
public sealed class SqliteDb
{
    public string Path { get; }
    private readonly string _connectionString;

    /// <summary>Solo lectura: la GUI/CLI de un usuario sin privilegios lee las bases que escribe el servicio.</summary>
    public bool ReadOnly { get; }

    public SqliteDb(string path, string schemaSql, bool readOnly = false)
    {
        Path = path;
        ReadOnly = readOnly;
        if (!readOnly) Directory.CreateDirectory(System.IO.Path.GetDirectoryName(path)!);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = readOnly ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWriteCreate,
            // Caché privada en solo lectura: con caché compartida la conexión reutilizaría una abierta en escritura.
            Cache = readOnly ? SqliteCacheMode.Private : SqliteCacheMode.Shared,
            DefaultTimeout = 30,
        }.ToString();
        if (readOnly) return;

        using var c = Open();
        Exec(c, "PRAGMA journal_mode=WAL;");
        Exec(c, schemaSql);
    }

    public SqliteConnection Open()
    {
        var c = new SqliteConnection(_connectionString);
        c.Open();
        Exec(c, ReadOnly ? "PRAGMA busy_timeout=10000;" : "PRAGMA foreign_keys=ON; PRAGMA busy_timeout=10000; PRAGMA synchronous=NORMAL;");
        return c;
    }

    /// <summary>Cierra conexiones agrupadas para poder copiar/reemplazar el archivo (actualizaciones, rollback).</summary>
    public void ReleaseFile()
    {
        using (var c = Open())
            Exec(c, "PRAGMA wal_checkpoint(TRUNCATE);");
        SqliteConnection.ClearAllPools();
    }

    public static void Exec(SqliteConnection c, string sql, SqliteTransaction? tx = null)
    {
        using var cmd = c.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    public static SqliteCommand Cmd(SqliteConnection c, string sql, params (string Name, object? Value)[] args)
    {
        var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (n, v) in args) cmd.Parameters.AddWithValue(n, v ?? DBNull.Value);
        return cmd;
    }

    public static long Scalar(SqliteConnection c, string sql, params (string, object?)[] args)
    {
        using var cmd = Cmd(c, sql, args);
        var r = cmd.ExecuteScalar();
        return r is null or DBNull ? 0 : Convert.ToInt64(r);
    }

    public static string Now() => DateTimeOffset.UtcNow.ToString("O");
    public static DateTimeOffset? ParseDate(object? v) =>
        v is string s && DateTimeOffset.TryParse(s, out var d) ? d : null;
}

internal static class ReaderExtensions
{
    public static string? Str(this SqliteDataReader r, string col)
    {
        var i = r.GetOrdinal(col);
        return r.IsDBNull(i) ? null : r.GetString(i);
    }

    public static long Long(this SqliteDataReader r, string col)
    {
        var i = r.GetOrdinal(col);
        return r.IsDBNull(i) ? 0 : r.GetInt64(i);
    }

    public static double Dbl(this SqliteDataReader r, string col)
    {
        var i = r.GetOrdinal(col);
        return r.IsDBNull(i) ? 0 : r.GetDouble(i);
    }

    public static DateTimeOffset? Date(this SqliteDataReader r, string col) => SqliteDb.ParseDate(r.Str(col));
}
