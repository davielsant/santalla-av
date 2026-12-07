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

    public SantallaDatabase(SantallaPaths paths)
    {
        Directory.CreateDirectory(paths.Db);
        Signatures = new SignatureStore(new SqliteDb(paths.SignaturesDb, Schemas.Signatures));
        Intel = new IntelStore(new SqliteDb(paths.IntelDb, Schemas.Intel));
        Behavior = new BehaviorStore(new SqliteDb(paths.BehaviorDb, Schemas.Behavior));
        Yara = new YaraStore(new SqliteDb(paths.YaraDb, Schemas.Yara));
        Operational = new OperationalStore(new SqliteDb(paths.OperationalDb, Schemas.Operational));
    }

    /// <summary>Bases que distribuye el sistema de actualización (la operacional nunca se reemplaza).</summary>
    public IEnumerable<SqliteDb> UpdatableDatabases =>
        [Signatures.Db, Behavior.Db, Yara.Db, Intel.Db];
}
