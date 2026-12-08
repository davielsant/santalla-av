namespace Santalla.Data;

/// <summary>
/// Esquemas de las cinco bases. Cada indicador registra fuente, fechas de alta/actualización,
/// confianza, clasificación, evidencia y estado de validación.
/// </summary>
internal static class Schemas
{
    /// <summary>A. Signature Database: firmas de hash ejecutables por el motor local.</summary>
    public const string Signatures = """
        CREATE TABLE IF NOT EXISTS Meta (Key TEXT PRIMARY KEY, Value TEXT);
        CREATE TABLE IF NOT EXISTS Threats (
            Id INTEGER PRIMARY KEY AUTOINCREMENT,
            Name TEXT NOT NULL UNIQUE COLLATE NOCASE,
            Family TEXT, Classification TEXT, Severity INTEGER NOT NULL DEFAULT 80,
            Source TEXT NOT NULL, AddedAt TEXT NOT NULL, UpdatedAt TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS Hashes (
            Sha256 TEXT PRIMARY KEY, Md5 TEXT, Sha1 TEXT,
            ThreatId INTEGER REFERENCES Threats(Id),
            Source TEXT NOT NULL, Confidence REAL NOT NULL, Classification TEXT,
            Evidence TEXT, Validation INTEGER NOT NULL,
            AddedAt TEXT NOT NULL, UpdatedAt TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS IX_Hashes_Md5 ON Hashes(Md5);
        """;

    /// <summary>B. Threat Intelligence Database: IOC, reputación, informes externos.</summary>
    public const string Intel = """
        CREATE TABLE IF NOT EXISTS Meta (Key TEXT PRIMARY KEY, Value TEXT);
        CREATE TABLE IF NOT EXISTS Indicators (
            Type INTEGER NOT NULL, Value TEXT NOT NULL,
            Sources TEXT NOT NULL, Family TEXT, Classification TEXT,
            Confidence REAL NOT NULL, FirstSeen TEXT, LastSeen TEXT,
            AddedAt TEXT NOT NULL, UpdatedAt TEXT NOT NULL,
            Evidence TEXT, Reference TEXT, Validation INTEGER NOT NULL, Tags TEXT,
            PRIMARY KEY (Type, Value));
        CREATE INDEX IF NOT EXISTS IX_Indicators_Added ON Indicators(AddedAt);
        CREATE TABLE IF NOT EXISTS VirusTotalReports (
            Sha256 TEXT NOT NULL, Md5 TEXT, Sha1 TEXT, FileName TEXT, FileType TEXT, Size INTEGER,
            Found INTEGER NOT NULL, LastAnalysisDate TEXT, FirstSubmission TEXT,
            Malicious INTEGER, Suspicious INTEGER, Undetected INTEGER, Harmless INTEGER,
            Reputation INTEGER, ThreatLabel TEXT, ThreatCategory TEXT, Family TEXT, Tags TEXT,
            Json TEXT, RetrievedAt TEXT NOT NULL, ExpiresAt TEXT NOT NULL, Source TEXT NOT NULL,
            PRIMARY KEY (Sha256, Source));
        CREATE TABLE IF NOT EXISTS ReputationDetections (
            Sha256 TEXT NOT NULL, Source TEXT NOT NULL, Engine TEXT NOT NULL, Result TEXT,
            PRIMARY KEY (Sha256, Source, Engine));
        CREATE TABLE IF NOT EXISTS PendingLookups (
            Sha256 TEXT NOT NULL, Provider TEXT NOT NULL, QueuedAt TEXT NOT NULL,
            Attempts INTEGER NOT NULL DEFAULT 0, LastError TEXT,
            PRIMARY KEY (Sha256, Provider));
        CREATE TABLE IF NOT EXISTS ApiUsage (
            Provider TEXT NOT NULL, At TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS IX_ApiUsage ON ApiUsage(Provider, At);
        CREATE TABLE IF NOT EXISTS SourceStatus (
            Source TEXT PRIMARY KEY, Enabled INTEGER NOT NULL, LastSuccess TEXT, LastAttempt TEXT,
            LastError TEXT, LastCount INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS IntelErrors (
            Id INTEGER PRIMARY KEY AUTOINCREMENT, At TEXT NOT NULL, Source TEXT NOT NULL, Message TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS ChangeLog (
            Id INTEGER PRIMARY KEY AUTOINCREMENT, At TEXT NOT NULL, Source TEXT NOT NULL,
            Added INTEGER NOT NULL, Updated INTEGER NOT NULL, Expired INTEGER NOT NULL, Rejected INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS Endpoints (
            Machine TEXT PRIMARY KEY, Version INTEGER NOT NULL, ReportedAt TEXT NOT NULL, LastError TEXT);
        """;

    /// <summary>C. Behavioral Rules Database: heurística de scripts/PE y comportamiento.</summary>
    public const string Behavior = """
        CREATE TABLE IF NOT EXISTS Meta (Key TEXT PRIMARY KEY, Value TEXT);
        CREATE TABLE IF NOT EXISTS BehaviorRules (
            Id TEXT PRIMARY KEY, Kind TEXT NOT NULL, Pattern TEXT NOT NULL, Weight INTEGER NOT NULL,
            Description TEXT NOT NULL, FileTypes TEXT, Enabled INTEGER NOT NULL DEFAULT 1,
            Source TEXT NOT NULL, Version INTEGER NOT NULL DEFAULT 1, Validation INTEGER NOT NULL,
            AddedAt TEXT NOT NULL, UpdatedAt TEXT NOT NULL);
        """;

    /// <summary>D. YARA Rules Database: reglas, procedencia, licencia, ciclo de validación.</summary>
    public const string Yara = """
        CREATE TABLE IF NOT EXISTS Meta (Key TEXT PRIMARY KEY, Value TEXT);
        CREATE TABLE IF NOT EXISTS YaraRules (
            Id INTEGER PRIMARY KEY AUTOINCREMENT,
            Name TEXT NOT NULL, Source TEXT NOT NULL, License TEXT NOT NULL,
            Sha256 TEXT NOT NULL UNIQUE, Text TEXT NOT NULL, Reference TEXT,
            State INTEGER NOT NULL, Version INTEGER NOT NULL DEFAULT 1,
            BenignHits INTEGER NOT NULL DEFAULT 0, LabHits INTEGER NOT NULL DEFAULT 0,
            LastError TEXT, AddedAt TEXT NOT NULL, UpdatedAt TEXT NOT NULL, ApprovedBy TEXT);
        CREATE INDEX IF NOT EXISTS IX_YaraRules_State ON YaraRules(State);
        CREATE TABLE IF NOT EXISTS FalsePositives (
            Id INTEGER PRIMARY KEY AUTOINCREMENT, RuleId INTEGER NOT NULL, Sha256 TEXT NOT NULL,
            Path TEXT, At TEXT NOT NULL, Note TEXT);
        """;

    /// <summary>Base operacional del cliente: archivos, historial, incidentes, cuarentena, listas.</summary>
    public const string Operational = """
        CREATE TABLE IF NOT EXISTS Meta (Key TEXT PRIMARY KEY, Value TEXT);
        CREATE TABLE IF NOT EXISTS Files (
            Sha256 TEXT PRIMARY KEY, Md5 TEXT, Sha1 TEXT, Size INTEGER, LastPath TEXT,
            FirstSeen TEXT NOT NULL, LastScanned TEXT NOT NULL,
            Verdict INTEGER NOT NULL, Score INTEGER NOT NULL, ThreatName TEXT, ContentVersion TEXT);
        CREATE TABLE IF NOT EXISTS ScanHistory (
            Id INTEGER PRIMARY KEY AUTOINCREMENT, Kind TEXT NOT NULL, Targets TEXT,
            Started TEXT NOT NULL, Finished TEXT, FilesScanned INTEGER NOT NULL DEFAULT 0,
            Detections INTEGER NOT NULL DEFAULT 0, Errors INTEGER NOT NULL DEFAULT 0, Cancelled INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS Detections (
            Id INTEGER PRIMARY KEY AUTOINCREMENT, ScanId INTEGER, At TEXT NOT NULL,
            Path TEXT NOT NULL, Sha256 TEXT NOT NULL, Engine TEXT NOT NULL, Category TEXT NOT NULL,
            RuleId TEXT NOT NULL, ThreatName TEXT, Weight INTEGER NOT NULL, Confidence REAL NOT NULL, Evidence TEXT);
        CREATE INDEX IF NOT EXISTS IX_Detections_Sha ON Detections(Sha256);
        CREATE TABLE IF NOT EXISTS Incidents (
            Id INTEGER PRIMARY KEY AUTOINCREMENT, At TEXT NOT NULL, ScanId INTEGER,
            Path TEXT NOT NULL, Sha256 TEXT NOT NULL, Verdict INTEGER NOT NULL, Score INTEGER NOT NULL,
            ThreatName TEXT, Action TEXT NOT NULL, Status TEXT NOT NULL, Details TEXT, Engines TEXT, Severity INTEGER);
        CREATE TABLE IF NOT EXISTS Quarantine (
            Id INTEGER PRIMARY KEY AUTOINCREMENT, OriginalPath TEXT NOT NULL, Sha256 TEXT NOT NULL,
            Size INTEGER NOT NULL, BlobName TEXT NOT NULL UNIQUE, Reason TEXT NOT NULL, ThreatName TEXT,
            QuarantinedAt TEXT NOT NULL, State TEXT NOT NULL, RestoredAt TEXT, Acl TEXT);
        CREATE TABLE IF NOT EXISTS Whitelist (
            Sha256 TEXT PRIMARY KEY, Reason TEXT, Source TEXT NOT NULL, AddedAt TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS Blacklist (
            Sha256 TEXT PRIMARY KEY, ThreatName TEXT, Reason TEXT, Source TEXT NOT NULL, AddedAt TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS UpdateHistory (
            Id INTEGER PRIMARY KEY AUTOINCREMENT, At TEXT NOT NULL, Component TEXT NOT NULL,
            FromVersion INTEGER, ToVersion INTEGER, Kind TEXT NOT NULL, Result TEXT NOT NULL, Details TEXT);
        CREATE TABLE IF NOT EXISTS ProcessEvents (
            Id INTEGER PRIMARY KEY AUTOINCREMENT, At TEXT NOT NULL, Pid INTEGER, ParentPid INTEGER,
            Image TEXT, CommandLine TEXT, Sha256 TEXT, Verdict INTEGER, Details TEXT);
        """;
}
