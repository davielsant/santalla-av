using Santalla.Core.Config;

namespace Santalla.Data;

/// <summary>Agrupa las cinco bases separadas del cliente.</summary>
public sealed class SantallaDatabase
{
    public SignatureStore Signatures { get; }
    public IntelStore Intel { get; }
    public BehaviorStore Behavior { get; }
    public YaraStore Yara { get; }
    public OperationalStore Operational { get; }

    public SantallaDatabase(SantallaPaths paths, bool readOnly = false)
    {
        if (!readOnly) Directory.CreateDirectory(paths.Db);
        Signatures = new SignatureStore(new SqliteDb(paths.SignaturesDb, Schemas.Signatures, readOnly));
        Intel = new IntelStore(new SqliteDb(paths.IntelDb, Schemas.Intel, readOnly));
        Behavior = new BehaviorStore(new SqliteDb(paths.BehaviorDb, Schemas.Behavior, readOnly));
        Yara = new YaraStore(new SqliteDb(paths.YaraDb, Schemas.Yara, readOnly));
        Operational = new OperationalStore(new SqliteDb(paths.OperationalDb, Schemas.Operational, readOnly));
        if (!readOnly) Operational.Migrate();
    }

    /// <summary>Bases que distribuye el sistema de actualización (la operacional nunca se reemplaza).</summary>
    public IEnumerable<SqliteDb> UpdatableDatabases =>
        [Signatures.Db, Behavior.Db, Yara.Db, Intel.Db];
}
