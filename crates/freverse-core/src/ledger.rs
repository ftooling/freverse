// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! SQLite evidence ledger (`.freverse/ledger.sqlite`).
//!
//! The ledger tracks analyzed targets, their function/symbol inventory,
//! operator notes and hypotheses. Every row is timestamped; re-analyzing the
//! same SHA-256 increments `analysis_count` instead of duplicating the target.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::binary::{BinaryReport, TargetMetadata, UnknownMetadata};

/// Ledger schema version.
pub const LEDGER_SCHEMA_VERSION: u32 = 2;
/// Maximum note/hypothesis title characters.
pub const MAX_NOTE_TITLE_CHARS: usize = 200;
/// Maximum note/hypothesis body bytes.
pub const MAX_NOTE_BODY_BYTES: usize = 32 * 1024;
/// Default list result limit.
pub const DEFAULT_NOTE_LIMIT: usize = 100;
/// Maximum list result limit.
pub const MAX_NOTE_LIMIT: usize = 1000;
/// Maximum function/symbol rows recorded per target analysis.
pub const MAX_FUNCTIONS_PER_TARGET: usize = 4096;

/// Ledger errors.
#[derive(Debug, Error)]
pub enum LedgerError {
    /// SQLite failure.
    #[error("ledger database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// I/O failure preparing the ledger directory.
    #[error("ledger I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization failure.
    #[error("ledger JSON error: {0}")]
    Json(String),
    /// Invalid caller input.
    #[error("invalid ledger input: {0}")]
    Invalid(String),
}

/// Kind of ledger annotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NoteKind {
    /// Operator observation or evidence note.
    Note,
    /// Unverified hypothesis requiring validation.
    Hypothesis,
}

impl NoteKind {
    /// Wire label.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Note => "note",
            Self::Hypothesis => "hypothesis",
        }
    }

    /// Parse a kind case-insensitively.
    ///
    /// # Errors
    ///
    /// Returns a message for unknown kinds.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "note" => Ok(Self::Note),
            "hypothesis" => Ok(Self::Hypothesis),
            other => Err(format!(
                "invalid note kind `{other}` (expected note|hypothesis)"
            )),
        }
    }
}

/// Input for recording a note or hypothesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteInput {
    /// Note or hypothesis.
    pub kind: NoteKind,
    /// Optional target SHA-256 this annotation cites.
    pub target_sha256: Option<String>,
    /// Short title.
    pub title: String,
    /// Body text.
    pub body: String,
    /// Hypothesis confidence (`low`, `medium`, `high`).
    pub confidence: Option<String>,
    /// Hypothesis status (`open`, `supported`, `refuted`).
    pub status: Option<String>,
}

/// Stored note or hypothesis entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteEntry {
    /// Row id within its table.
    pub id: i64,
    /// Note or hypothesis.
    pub kind: NoteKind,
    /// Cited target SHA-256 when present.
    pub target_sha256: Option<String>,
    /// Short title.
    pub title: String,
    /// Body text.
    pub body: String,
    /// Hypothesis confidence (`None` for notes).
    pub confidence: Option<String>,
    /// Hypothesis status (`None` for notes).
    pub status: Option<String>,
    /// Creation timestamp (RFC 3339).
    pub created_at: String,
}

/// Result of recording a note or hypothesis.
pub type RecordedNote = NoteEntry;

/// Filter for listing notes and hypotheses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NoteFilter {
    /// Filter by target SHA-256.
    pub target_sha256: Option<String>,
    /// Filter by kind.
    pub kind: Option<NoteKind>,
    /// Maximum entries returned (default 100, cap 1000).
    pub limit: Option<usize>,
}

/// Filter for listing targets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetFilter {
    /// Filter by normalized target kind (`native`, `web_bundle`, `wasm`, `android`, `ios`, `unknown`).
    pub target_kind: Option<String>,
    /// Maximum entries returned (default 100, cap 1000).
    pub limit: Option<usize>,
}

/// Recorded function/symbol row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionRecord {
    /// Target SHA-256.
    pub target_sha256: String,
    /// Virtual address when defined.
    pub address: Option<u64>,
    /// Symbol name.
    pub name: String,
    /// Known size.
    pub size: Option<u64>,
    /// `function`, `export`, `import`, `object`, `symbol`, ...
    pub kind: String,
    /// Origin table.
    pub source: String,
}

/// Stored target summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetRecord {
    /// Target SHA-256.
    pub sha256: String,
    /// Size in bytes.
    pub size: u64,
    /// Container format.
    pub format: String,
    /// Architecture.
    pub arch: String,
    /// Endianness.
    pub endianness: String,
    /// Entry point.
    pub entry_point: Option<u64>,
    /// Packer heuristic result.
    pub packed_suspected: bool,
    /// Normalized target kind.
    #[serde(default)]
    pub target_kind: String,
    /// File name hint.
    pub name: Option<String>,
    /// Path hint.
    pub path_hint: Option<String>,
    /// Serialized [`BinaryReport`] (full normalized envelope).
    #[serde(skip_serializing)]
    pub summary_json: String,
    /// Serialized normalized artifact metadata JSON.
    #[serde(default, skip_serializing)]
    pub metadata_json: String,
    /// First analysis timestamp.
    pub first_seen: String,
    /// Latest analysis timestamp.
    pub last_seen: String,
    /// Number of analyses recorded.
    pub analysis_count: u64,
}

impl TargetRecord {
    /// Human-friendly display name.
    #[must_use]
    pub fn display_name(&self) -> String {
        if let Some(name) = self.name.as_ref().filter(|name| !name.trim().is_empty()) {
            return name.clone();
        }
        if let Some(path) = self.path_hint.as_ref()
            && let Some(name) = Path::new(path).file_name().and_then(|value| value.to_str())
            && !name.trim().is_empty()
        {
            return name.to_string();
        }
        format!("{}...", &self.sha256[..12.min(self.sha256.len())])
    }

    /// Parse the stored full report.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError::Json`] when the stored summary is corrupt.
    pub fn report(&self) -> Result<BinaryReport, LedgerError> {
        let mut report: BinaryReport = serde_json::from_str(&self.summary_json)
            .map_err(|error| LedgerError::Json(error.to_string()))?;
        report.target_metadata = report.normalized_metadata();
        Ok(report)
    }

    /// Parse the stored normalized target metadata.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError::Json`] when the stored metadata is corrupt.
    pub fn metadata(&self) -> Result<crate::binary::TargetMetadata, LedgerError> {
        serde_json::from_str(&self.metadata_json)
            .map_err(|error| LedgerError::Json(error.to_string()))
    }
}

/// Result of recording one target analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetUpsert {
    /// Target SHA-256.
    pub sha256: String,
    /// Whether this was the first analysis of the target.
    pub created: bool,
    /// New analysis count.
    pub analysis_count: u64,
    /// First seen timestamp.
    pub first_seen: String,
    /// Latest timestamp.
    pub last_seen: String,
    /// Number of function/symbol rows upserted.
    pub functions_stored: usize,
}

/// Ledger row counts for panels and reports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerCounts {
    /// Analyzed targets.
    pub targets: u64,
    /// Function/symbol rows.
    pub functions: u64,
    /// Notes.
    pub notes: u64,
    /// Hypotheses.
    pub hypotheses: u64,
}

/// SQLite evidence ledger handle.
#[derive(Debug)]
pub struct Ledger {
    connection: Connection,
    sqlite_path: PathBuf,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS schema_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('schema_version', '2');
CREATE TABLE IF NOT EXISTS targets (
  sha256 TEXT PRIMARY KEY,
  size INTEGER NOT NULL,
  format TEXT NOT NULL,
  arch TEXT NOT NULL,
  endianness TEXT NOT NULL,
  entry_point INTEGER,
  packed_suspected INTEGER NOT NULL,
  name TEXT,
  path_hint TEXT,
  summary_json TEXT NOT NULL,
  target_kind TEXT NOT NULL DEFAULT 'native',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  analysis_count INTEGER NOT NULL,
  last_order INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS functions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target_sha256 TEXT NOT NULL,
  address INTEGER,
  name TEXT NOT NULL,
  size INTEGER,
  kind TEXT NOT NULL,
  source TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(target_sha256, name, kind)
);
CREATE TABLE IF NOT EXISTS notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target_sha256 TEXT,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hypotheses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target_sha256 TEXT,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  confidence TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_functions_target ON functions(target_sha256);
CREATE INDEX IF NOT EXISTS idx_notes_target ON notes(target_sha256);
CREATE INDEX IF NOT EXISTS idx_hypotheses_target ON hypotheses(target_sha256);
";

fn fallback_metadata_json(reason: String) -> String {
    let metadata = TargetMetadata::Unknown(UnknownMetadata {
        reason: Some(reason),
    });
    serde_json::to_string(&metadata).unwrap_or_else(|_| r#"{"target_kind":"unknown"}"#.to_string())
}

/// Forward-compatible migration from ledger schema v1 to v2.
///
/// Existing SQLite databases keep their SHA-256 deduplicated rows; new columns
/// are added in place with native defaults and normalized metadata derived
/// from the stored v1 `summary_json` where possible. Unsupported schema
/// versions fail closed so the transaction rolls back without relabeling.
fn migrate_schema(tx: &rusqlite::Transaction<'_>) -> Result<(), LedgerError> {
    let version: String = tx.query_row(
        "SELECT value FROM schema_meta WHERE key = 'schema_version'",
        [],
        |row| row.get(0),
    )?;
    let upgrade_from_v1 = match version.as_str() {
        "1" => true,
        version if version == LEDGER_SCHEMA_VERSION.to_string() => false,
        other => {
            return Err(LedgerError::Invalid(format!(
                "unsupported ledger schema version `{other}`"
            )));
        }
    };
    let columns: BTreeSet<String> = {
        let mut stmt = tx.prepare("PRAGMA table_info(targets)")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
        let mut names = BTreeSet::new();
        for row in rows {
            names.insert(row?);
        }
        names
    };
    if !columns.contains("target_kind") {
        tx.execute_batch(
            "ALTER TABLE targets ADD COLUMN target_kind TEXT NOT NULL DEFAULT 'native';",
        )?;
    }
    if !columns.contains("metadata_json") {
        tx.execute_batch(
            "ALTER TABLE targets ADD COLUMN metadata_json TEXT NOT NULL DEFAULT '{}';",
        )?;
    }
    tx.execute_batch("CREATE INDEX IF NOT EXISTS idx_targets_kind ON targets(target_kind);")?;
    // Backfill metadata_json for legacy rows that still have the empty default.
    let legacy: Vec<(String, String)> = {
        let mut stmt = tx.prepare(
            "SELECT sha256, summary_json FROM targets WHERE metadata_json = '{}' OR metadata_json = ''",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out
    };
    for (sha256, summary_json) in legacy {
        let metadata = match serde_json::from_str::<BinaryReport>(&summary_json) {
            Ok(report) => match serde_json::to_string(&report.normalized_metadata()) {
                Ok(metadata) => metadata,
                Err(error) => {
                    fallback_metadata_json(format!("could not serialize legacy metadata: {error}"))
                }
            },
            Err(error) => {
                fallback_metadata_json(format!("unreadable legacy summary_json: {error}"))
            }
        };
        tx.execute(
            "UPDATE targets SET metadata_json = ?2 WHERE sha256 = ?1",
            params![sha256, metadata],
        )?;
    }
    if upgrade_from_v1 {
        tx.execute(
            "INSERT INTO schema_meta (key, value) VALUES ('schema_version', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![LEDGER_SCHEMA_VERSION.to_string()],
        )?;
    }
    Ok(())
}

fn normalize_sha256(raw: Option<&str>) -> Result<Option<String>, LedgerError> {
    match raw {
        None => Ok(None),
        Some(value) => {
            let normalized = value.trim().to_ascii_lowercase();
            if normalized.len() != 64 || !normalized.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(LedgerError::Invalid(
                    "target sha256 must be 64 hexadecimal characters".to_string(),
                ));
            }
            Ok(Some(normalized))
        }
    }
}

fn validate_confidence(raw: Option<&str>) -> Result<String, LedgerError> {
    let value = raw.unwrap_or("medium").trim().to_ascii_lowercase();
    match value.as_str() {
        "low" | "medium" | "high" => Ok(value),
        other => Err(LedgerError::Invalid(format!(
            "invalid confidence `{other}` (expected low|medium|high)"
        ))),
    }
}

fn validate_status(raw: Option<&str>) -> Result<String, LedgerError> {
    let value = raw.unwrap_or("open").trim().to_ascii_lowercase();
    match value.as_str() {
        "open" | "supported" | "refuted" => Ok(value),
        other => Err(LedgerError::Invalid(format!(
            "invalid hypothesis status `{other}` (expected open|supported|refuted)"
        ))),
    }
}

fn to_i64(value: Option<u64>) -> Option<i64> {
    value.and_then(|raw| i64::try_from(raw).ok())
}

fn from_i64(value: Option<i64>) -> Option<u64> {
    value.and_then(|raw| u64::try_from(raw).ok())
}

fn row_to_target(row: &rusqlite::Row<'_>) -> rusqlite::Result<TargetRecord> {
    // Support both schema v1 (13 columns, no target_kind/metadata_json)
    // and schema v2 (15 columns). Callers select the v2 column set;
    // migrate_v1_to_v2 ensures columns exist.
    let target_kind: String = row
        .get::<_, Option<String>>(13)?
        .unwrap_or_else(|| "native".to_string());
    let metadata_json: String = row.get::<_, Option<String>>(14)?.unwrap_or_default();
    Ok(TargetRecord {
        sha256: row.get(0)?,
        size: row.get::<_, i64>(1)? as u64,
        format: row.get(2)?,
        arch: row.get(3)?,
        endianness: row.get(4)?,
        entry_point: from_i64(row.get(5)?),
        packed_suspected: row.get::<_, i64>(6)? != 0,
        target_kind,
        name: row.get(7)?,
        path_hint: row.get(8)?,
        summary_json: row.get(9)?,
        metadata_json,
        first_seen: row.get(10)?,
        last_seen: row.get(11)?,
        analysis_count: row.get::<_, i64>(12)? as u64,
    })
}

impl Ledger {
    /// Open or create a ledger at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] when the directory cannot be created or the
    /// database cannot be opened or migrated.
    pub fn open(path: &Path) -> Result<Self, LedgerError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(30))?;
        let journal_mode: String =
            connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
        if !journal_mode.eq_ignore_ascii_case("wal") {
            let _: String =
                connection.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        }
        connection.execute_batch("PRAGMA synchronous = NORMAL;")?;
        let tx = connection.unchecked_transaction()?;
        tx.execute_batch(SCHEMA)?;
        migrate_schema(&tx)?;
        tx.commit()?;
        Ok(Self {
            connection,
            sqlite_path: path.to_path_buf(),
        })
    }

    /// Open an in-memory ledger (tests and ephemeral analysis).
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] when the schema cannot be applied.
    pub fn open_in_memory() -> Result<Self, LedgerError> {
        let connection = Connection::open_in_memory()?;
        let tx = connection.unchecked_transaction()?;
        tx.execute_batch(SCHEMA)?;
        migrate_schema(&tx)?;
        tx.commit()?;
        Ok(Self {
            connection,
            sqlite_path: PathBuf::from(":memory:"),
        })
    }

    /// SQLite path backing this handle.
    #[must_use]
    pub fn sqlite_path(&self) -> &Path {
        &self.sqlite_path
    }

    /// Record one target analysis and upsert its function/symbol inventory.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] on serialization or database failures.
    pub fn record_target(
        &mut self,
        report: &BinaryReport,
        name: Option<&str>,
        path_hint: Option<&str>,
    ) -> Result<TargetUpsert, LedgerError> {
        let summary_json =
            serde_json::to_string(report).map_err(|error| LedgerError::Json(error.to_string()))?;
        let metadata_json = serde_json::to_string(&report.target_metadata)
            .map_err(|error| LedgerError::Json(error.to_string()))?;
        let target_kind = report.target_kind.as_str().to_string();
        let now = jiff::Timestamp::now().to_string();
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<(u64, String)> = transaction
            .query_row(
                "SELECT analysis_count, first_seen FROM targets WHERE sha256 = ?1",
                params![report.sha256],
                |row| Ok((row.get::<_, i64>(0)? as u64, row.get(1)?)),
            )
            .optional()?;
        let last_order: i64 = transaction.query_row(
            "SELECT COALESCE(MAX(last_order), 0) + 1 FROM targets",
            [],
            |row| row.get(0),
        )?;
        let (created, analysis_count, first_seen) = match existing {
            Some((count, first_seen)) => {
                let count = count + 1;
                transaction.execute(
                    "UPDATE targets SET size=?2, format=?3, arch=?4, endianness=?5, entry_point=?6,
                     packed_suspected=?7, name=COALESCE(?8, name), path_hint=COALESCE(?9, path_hint),
                     summary_json=?10, target_kind=?11, metadata_json=?12, last_seen=?13,
                     analysis_count=?14, last_order=?15
                     WHERE sha256=?1",
                    params![
                        report.sha256,
                        report.size as i64,
                        report.format,
                        report.arch,
                        report.endianness,
                        to_i64(report.entry_point),
                        i64::from(report.packed_suspected),
                        name,
                        path_hint,
                        summary_json,
                        target_kind,
                        metadata_json,
                        now,
                        count as i64,
                        last_order,
                    ],
                )?;
                (false, count, first_seen)
            }
            None => {
                transaction.execute(
                    "INSERT INTO targets (sha256, size, format, arch, endianness, entry_point,
                     packed_suspected, name, path_hint, summary_json, target_kind, metadata_json,
                     first_seen, last_seen, analysis_count, last_order)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?13,1,?14)",
                    params![
                        report.sha256,
                        report.size as i64,
                        report.format,
                        report.arch,
                        report.endianness,
                        to_i64(report.entry_point),
                        i64::from(report.packed_suspected),
                        name,
                        path_hint,
                        summary_json,
                        target_kind,
                        metadata_json,
                        now,
                        last_order,
                    ],
                )?;
                (true, 1, now.clone())
            }
        };

        let mut unique: BTreeMap<(String, String), &crate::binary::SymbolInfo> = BTreeMap::new();
        for symbol in report
            .symbols
            .iter()
            .chain(report.exports.iter())
            .chain(report.imports.iter())
        {
            if symbol.name.is_empty() {
                continue;
            }
            let kind = match symbol.source.as_str() {
                "pe_export" | "macho_export" => "export".to_string(),
                "pe_import" | "macho_import" | "dynsym" if symbol.kind == "import" => {
                    "import".to_string()
                }
                _ => symbol.kind.clone(),
            };
            unique.entry((symbol.name.clone(), kind)).or_insert(symbol);
            if unique.len() >= MAX_FUNCTIONS_PER_TARGET {
                break;
            }
        }
        let mut functions_stored = 0usize;
        for ((name, kind), symbol) in &unique {
            transaction.execute(
                "INSERT INTO functions (target_sha256, address, name, size, kind, source, created_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7)
                 ON CONFLICT(target_sha256, name, kind) DO UPDATE SET
                   address=excluded.address, size=excluded.size, source=excluded.source",
                params![
                    report.sha256,
                    to_i64(symbol.address),
                    name,
                    to_i64(symbol.size),
                    kind,
                    symbol.source,
                    now,
                ],
            )?;
            functions_stored += 1;
        }
        transaction.commit()?;
        Ok(TargetUpsert {
            sha256: report.sha256.clone(),
            created,
            analysis_count,
            first_seen,
            last_seen: now,
            functions_stored,
        })
    }

    const TARGET_COLUMNS: &'static str = "sha256, size, format, arch, endianness, entry_point, packed_suspected, name, \
         path_hint, summary_json, first_seen, last_seen, analysis_count, target_kind, metadata_json";

    /// Fetch a target by SHA-256.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] on query failures.
    pub fn get_target(&self, sha256: &str) -> Result<Option<TargetRecord>, LedgerError> {
        let normalized = normalize_sha256(Some(sha256))?
            .ok_or_else(|| LedgerError::Invalid("missing sha256".to_string()))?;
        let sql = format!(
            "SELECT {} FROM targets WHERE sha256 = ?1",
            Self::TARGET_COLUMNS
        );
        self.connection
            .query_row(&sql, params![normalized], row_to_target)
            .optional()
            .map_err(LedgerError::from)
    }

    /// Most recently analyzed target.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] on query failures.
    pub fn latest_target(&self) -> Result<Option<TargetRecord>, LedgerError> {
        let sql = format!(
            "SELECT {} FROM targets ORDER BY last_order DESC LIMIT 1",
            Self::TARGET_COLUMNS
        );
        self.connection
            .query_row(&sql, [], row_to_target)
            .optional()
            .map_err(LedgerError::from)
    }

    /// List stored targets, optionally filtered by normalized target kind.
    ///
    /// Results are newest-first. `kind` accepts the same names as
    /// [`crate::binary::TargetKind::parse`].
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] on validation or query failures.
    pub fn list_targets(&self, filter: &TargetFilter) -> Result<Vec<TargetRecord>, LedgerError> {
        let limit = filter.limit.unwrap_or(DEFAULT_NOTE_LIMIT);
        if !(1..=MAX_NOTE_LIMIT).contains(&limit) {
            return Err(LedgerError::Invalid(format!(
                "limit {limit} is outside 1..={MAX_NOTE_LIMIT}"
            )));
        }
        let kind = match filter.target_kind.as_deref() {
            Some(raw) => Some(crate::binary::TargetKind::parse(raw).map_err(LedgerError::Invalid)?),
            None => None,
        };
        if let Some(kind) = kind {
            let sql = format!(
                "SELECT {} FROM targets WHERE target_kind = ?1 ORDER BY last_order DESC LIMIT ?2",
                Self::TARGET_COLUMNS
            );
            let mut statement = self.connection.prepare(&sql)?;
            let rows = statement.query_map(params![kind.as_str(), limit as i64], row_to_target)?;
            let mut targets = Vec::new();
            for row in rows {
                targets.push(row?);
            }
            return Ok(targets);
        }
        let sql = format!(
            "SELECT {} FROM targets ORDER BY last_order DESC LIMIT ?1",
            Self::TARGET_COLUMNS
        );
        let mut statement = self.connection.prepare(&sql)?;
        let rows = statement.query_map(params![limit as i64], row_to_target)?;
        let mut targets = Vec::new();
        for row in rows {
            targets.push(row?);
        }
        Ok(targets)
    }

    /// List targets filtered by normalized target kind.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] on validation or query failures.
    pub fn list_targets_by_kind(
        &self,
        kind: &str,
        limit: Option<usize>,
    ) -> Result<Vec<TargetRecord>, LedgerError> {
        self.list_targets(&TargetFilter {
            target_kind: Some(kind.to_string()),
            limit,
        })
    }

    /// List stored functions/symbols for one target.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] on query failures.
    pub fn functions_for(&self, sha256: &str) -> Result<Vec<FunctionRecord>, LedgerError> {
        let normalized = normalize_sha256(Some(sha256))?
            .ok_or_else(|| LedgerError::Invalid("missing sha256".to_string()))?;
        let mut statement = self.connection.prepare(
            "SELECT target_sha256, address, name, size, kind, source FROM functions
             WHERE target_sha256 = ?1 ORDER BY (address IS NULL), address, name",
        )?;
        let rows = statement.query_map(params![normalized], |row| {
            Ok(FunctionRecord {
                target_sha256: row.get(0)?,
                address: from_i64(row.get(1)?),
                name: row.get(2)?,
                size: from_i64(row.get(3)?),
                kind: row.get(4)?,
                source: row.get(5)?,
            })
        })?;
        let mut functions = Vec::new();
        for row in rows {
            functions.push(row?);
        }
        Ok(functions)
    }

    /// Record a note or hypothesis.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] when input validation or the insert fails.
    pub fn record_note(&mut self, input: &NoteInput) -> Result<RecordedNote, LedgerError> {
        let title = input.title.trim();
        if title.is_empty() || title.chars().count() > MAX_NOTE_TITLE_CHARS {
            return Err(LedgerError::Invalid(format!(
                "title must be 1..={MAX_NOTE_TITLE_CHARS} characters"
            )));
        }
        if input.body.trim().is_empty() || input.body.len() > MAX_NOTE_BODY_BYTES {
            return Err(LedgerError::Invalid(format!(
                "body must be non-empty and at most {MAX_NOTE_BODY_BYTES} bytes"
            )));
        }
        let target = normalize_sha256(input.target_sha256.as_deref())?;
        let created_at = jiff::Timestamp::now().to_string();
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        match input.kind {
            NoteKind::Note => {
                transaction.execute(
                    "INSERT INTO notes (target_sha256, title, body, created_at) VALUES (?1,?2,?3,?4)",
                    params![target, title, input.body, created_at],
                )?;
                let id = transaction.last_insert_rowid();
                transaction.commit()?;
                Ok(RecordedNote {
                    id,
                    kind: NoteKind::Note,
                    target_sha256: target,
                    title: title.to_string(),
                    body: input.body.clone(),
                    confidence: None,
                    status: None,
                    created_at,
                })
            }
            NoteKind::Hypothesis => {
                let confidence = validate_confidence(input.confidence.as_deref())?;
                let status = validate_status(input.status.as_deref())?;
                transaction.execute(
                    "INSERT INTO hypotheses (target_sha256, title, body, confidence, status, created_at)
                     VALUES (?1,?2,?3,?4,?5,?6)",
                    params![target, title, input.body, confidence, status, created_at],
                )?;
                let id = transaction.last_insert_rowid();
                transaction.commit()?;
                Ok(RecordedNote {
                    id,
                    kind: NoteKind::Hypothesis,
                    target_sha256: target,
                    title: title.to_string(),
                    body: input.body.clone(),
                    confidence: Some(confidence),
                    status: Some(status),
                    created_at,
                })
            }
        }
    }

    /// List notes and hypotheses newest first.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] on validation or query failures.
    pub fn list_notes(&self, filter: &NoteFilter) -> Result<Vec<NoteEntry>, LedgerError> {
        let limit = filter.limit.unwrap_or(DEFAULT_NOTE_LIMIT);
        if !(1..=MAX_NOTE_LIMIT).contains(&limit) {
            return Err(LedgerError::Invalid(format!(
                "limit {limit} is outside 1..={MAX_NOTE_LIMIT}"
            )));
        }
        let target = normalize_sha256(filter.target_sha256.as_deref())?;
        let mut entries = Vec::new();
        if matches!(filter.kind, None | Some(NoteKind::Note)) {
            let mut statement = self.connection.prepare(
                "SELECT id, target_sha256, title, body, created_at FROM notes
                 WHERE (?1 IS NULL OR target_sha256 = ?1)
                 ORDER BY created_at DESC, id DESC LIMIT ?2",
            )?;
            let rows = statement.query_map(params![target, limit as i64], |row| {
                Ok(NoteEntry {
                    id: row.get(0)?,
                    kind: NoteKind::Note,
                    target_sha256: row.get(1)?,
                    title: row.get(2)?,
                    body: row.get(3)?,
                    confidence: None,
                    status: None,
                    created_at: row.get(4)?,
                })
            })?;
            for row in rows {
                entries.push(row?);
            }
        }
        if matches!(filter.kind, None | Some(NoteKind::Hypothesis)) {
            let mut statement = self.connection.prepare(
                "SELECT id, target_sha256, title, body, confidence, status, created_at
                 FROM hypotheses WHERE (?1 IS NULL OR target_sha256 = ?1)
                 ORDER BY created_at DESC, id DESC LIMIT ?2",
            )?;
            let rows = statement.query_map(params![target, limit as i64], |row| {
                Ok(NoteEntry {
                    id: row.get(0)?,
                    kind: NoteKind::Hypothesis,
                    target_sha256: row.get(1)?,
                    title: row.get(2)?,
                    body: row.get(3)?,
                    confidence: Some(row.get(4)?),
                    status: Some(row.get(5)?),
                    created_at: row.get(6)?,
                })
            })?;
            for row in rows {
                entries.push(row?);
            }
        }
        entries.sort_by(|left, right| {
            right
                .created_at
                .cmp(&left.created_at)
                .then_with(|| right.kind.as_str().cmp(left.kind.as_str()))
                .then_with(|| right.id.cmp(&left.id))
        });
        entries.truncate(limit);
        Ok(entries)
    }

    /// Row counts for panels and doctor summaries.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] on query failures.
    pub fn counts(&self) -> Result<LedgerCounts, LedgerError> {
        let count = |table: &str| -> Result<u64, LedgerError> {
            let sql = format!("SELECT COUNT(*) FROM {table}");
            let value: i64 = self.connection.query_row(&sql, [], |row| row.get(0))?;
            Ok(value as u64)
        };
        Ok(LedgerCounts {
            targets: count("targets")?,
            functions: count("functions")?,
            notes: count("notes")?,
            hypotheses: count("hypotheses")?,
        })
    }

    /// Distinct target SHA-256 values referenced by notes or hypotheses.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError`] on query failures.
    pub fn annotated_targets(&self) -> Result<BTreeSet<String>, LedgerError> {
        let mut targets = BTreeSet::new();
        for table in ["notes", "hypotheses"] {
            let sql = format!(
                "SELECT DISTINCT target_sha256 FROM {table} WHERE target_sha256 IS NOT NULL"
            );
            let mut statement = self.connection.prepare(&sql)?;
            let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
            for row in rows {
                targets.insert(row?);
            }
        }
        Ok(targets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::{
        AndroidMetadata, IosMetadata, NativeMetadata, TargetKind, TargetMetadata, UnknownMetadata,
        WasmMetadata, WebBundleMetadata, analyze_file,
    };

    fn sample_report() -> BinaryReport {
        let path = std::env::current_exe().expect("current exe");
        analyze_file(&path).expect("elf")
    }

    fn v1_summary_json(report: &BinaryReport) -> String {
        let mut value = serde_json::to_value(report).expect("report value");
        let object = value.as_object_mut().expect("report object");
        object.insert("schema_version".to_string(), serde_json::json!(1));
        object.remove("target_kind");
        object.remove("target_metadata");
        object.remove("provenance");
        serde_json::to_string(&value).expect("legacy summary")
    }

    #[test]
    fn records_target_functions_and_deduplicates_reanalysis() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ledger_path = dir.path().join(".freverse").join("ledger.sqlite");
        let mut ledger = Ledger::open(&ledger_path).expect("open ledger");
        assert!(ledger_path.is_file());
        let report = sample_report();
        let first = ledger
            .record_target(&report, Some("test-bin"), Some("/tmp/test-bin"))
            .expect("record");
        assert!(first.created);
        assert_eq!(first.analysis_count, 1);
        assert!(first.functions_stored > 0);
        let second = ledger
            .record_target(&report, Some("test-bin"), Some("/tmp/test-bin"))
            .expect("record again");
        assert!(!second.created);
        assert_eq!(second.analysis_count, 2);
        let stored = ledger
            .get_target(&report.sha256)
            .expect("query")
            .expect("target");
        assert_eq!(stored.display_name(), "test-bin");
        assert_eq!(stored.analysis_count, 2);
        let parsed = stored.report().expect("report json");
        assert_eq!(parsed.sha256, report.sha256);
        assert_eq!(parsed.format, report.format);
        let functions = ledger.functions_for(&report.sha256).expect("functions");
        assert_eq!(functions.len(), first.functions_stored);
        assert!(functions.iter().any(|function| !function.name.is_empty()));
        let latest = ledger.latest_target().expect("latest").expect("target");
        assert_eq!(latest.sha256, report.sha256);
        let counts = ledger.counts().expect("counts");
        assert_eq!(counts.targets, 1);
        assert_eq!(counts.functions as usize, functions.len());
    }

    #[test]
    fn notes_and_hypotheses_are_listed_filtered_and_validated() {
        let mut ledger = Ledger::open_in_memory().expect("memory");
        let report = sample_report();
        let upsert = ledger.record_target(&report, None, None).expect("target");
        let note = ledger
            .record_note(&NoteInput {
                kind: NoteKind::Note,
                target_sha256: Some(upsert.sha256.clone()),
                title: "Entry point".to_string(),
                body: "Entry jumps into main-like function".to_string(),
                confidence: None,
                status: None,
            })
            .expect("note");
        assert_eq!(note.kind, NoteKind::Note);
        assert!(note.confidence.is_none());
        let hypothesis = ledger
            .record_note(&NoteInput {
                kind: NoteKind::Hypothesis,
                target_sha256: Some(upsert.sha256.clone()),
                title: "Input is hashed".to_string(),
                body: "Repeated 0x9e3779b9 constants suggest a hash mix".to_string(),
                confidence: Some("high".to_string()),
                status: Some("open".to_string()),
            })
            .expect("hypothesis");
        assert_eq!(hypothesis.kind, NoteKind::Hypothesis);
        assert_eq!(hypothesis.confidence.as_deref(), Some("high"));
        let all = ledger.list_notes(&NoteFilter::default()).expect("list");
        assert_eq!(all.len(), 2);
        assert!(all.iter().any(|entry| entry.kind == NoteKind::Note));
        assert!(all.iter().any(|entry| entry.kind == NoteKind::Hypothesis));
        let only_notes = ledger
            .list_notes(&NoteFilter {
                kind: Some(NoteKind::Note),
                ..NoteFilter::default()
            })
            .expect("filter");
        assert_eq!(only_notes.len(), 1);
        assert_eq!(only_notes[0].title, "Entry point");
        let other_target = ledger
            .list_notes(&NoteFilter {
                target_sha256: Some("0".repeat(64)),
                ..NoteFilter::default()
            })
            .expect("filter");
        assert!(other_target.is_empty());
        let counts = ledger.counts().expect("counts");
        assert_eq!(counts.notes, 1);
        assert_eq!(counts.hypotheses, 1);
        assert_eq!(ledger.annotated_targets().expect("targets").len(), 1);

        let bad_sha = ledger.record_note(&NoteInput {
            kind: NoteKind::Note,
            target_sha256: Some("xyz".to_string()),
            title: "x".to_string(),
            body: "y".to_string(),
            confidence: None,
            status: None,
        });
        assert!(bad_sha.is_err());
        let empty_title = ledger.record_note(&NoteInput {
            kind: NoteKind::Note,
            target_sha256: None,
            title: "   ".to_string(),
            body: "y".to_string(),
            confidence: None,
            status: None,
        });
        assert!(empty_title.is_err());
        let bad_limit = ledger.list_notes(&NoteFilter {
            limit: Some(0),
            ..NoteFilter::default()
        });
        assert!(bad_limit.is_err());
        let bad_kind = NoteKind::parse("rumor");
        assert!(bad_kind.is_err());
    }

    fn create_v1_schema(connection: &Connection, version: &str) {
        connection
            .execute_batch(
                "
CREATE TABLE schema_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE targets (
  sha256 TEXT PRIMARY KEY,
  size INTEGER NOT NULL,
  format TEXT NOT NULL,
  arch TEXT NOT NULL,
  endianness TEXT NOT NULL,
  entry_point INTEGER,
  packed_suspected INTEGER NOT NULL,
  name TEXT,
  path_hint TEXT,
  summary_json TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  analysis_count INTEGER NOT NULL,
  last_order INTEGER NOT NULL
);
",
            )
            .expect("v1 schema");
        connection
            .execute(
                "INSERT INTO schema_meta (key, value) VALUES ('schema_version', ?1)",
                params![version],
            )
            .expect("schema version");
    }

    fn insert_v1_target(
        connection: &Connection,
        report: &BinaryReport,
        summary_json: &str,
        last_order: i64,
    ) {
        connection
            .execute(
                "INSERT INTO targets (sha256, size, format, arch, endianness, entry_point,
                 packed_suspected, name, path_hint, summary_json, first_seen, last_seen,
                 analysis_count, last_order)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?11,1,?12)",
                params![
                    report.sha256,
                    report.size as i64,
                    report.format,
                    report.arch,
                    report.endianness,
                    to_i64(report.entry_point),
                    i64::from(report.packed_suspected),
                    "legacy-bin",
                    "/tmp/legacy-bin",
                    summary_json,
                    "2026-01-01T00:00:00Z",
                    last_order,
                ],
            )
            .expect("insert v1 target");
    }

    #[test]
    fn legacy_v1_ledger_migrates_and_stays_backward_compatible() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("ledger.sqlite");
        let mut report = sample_report();
        report.interpreter = Some("/lib64/ld-linux-x86-64.so.2".to_string());
        report.soname = Some("liblegacy.so".to_string());
        report.needed_libraries = vec!["libc.so.6".to_string(), "libm.so.6".to_string()];
        report.image_base = Some(0x400000);
        report.entry_point = Some(0x401234);
        let expected_metadata = TargetMetadata::Native(NativeMetadata {
            interpreter: report.interpreter.clone(),
            soname: report.soname.clone(),
            needed_libraries: report.needed_libraries.clone(),
            image_base: report.image_base,
            entry_point: report.entry_point,
        });
        report.target_metadata = expected_metadata.clone();
        let summary_json = v1_summary_json(&report);
        {
            let connection = Connection::open(&db).expect("raw open");
            connection
                .execute_batch(
                    "
CREATE TABLE schema_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
INSERT INTO schema_meta (key, value) VALUES ('schema_version', '1');
CREATE TABLE targets (
  sha256 TEXT PRIMARY KEY,
  size INTEGER NOT NULL,
  format TEXT NOT NULL,
  arch TEXT NOT NULL,
  endianness TEXT NOT NULL,
  entry_point INTEGER,
  packed_suspected INTEGER NOT NULL,
  name TEXT,
  path_hint TEXT,
  summary_json TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  analysis_count INTEGER NOT NULL,
  last_order INTEGER NOT NULL
);
",
                )
                .expect("v1 schema");
            connection
                .execute(
                    "INSERT INTO targets (sha256, size, format, arch, endianness, entry_point,
                     packed_suspected, name, path_hint, summary_json, first_seen, last_seen,
                     analysis_count, last_order)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?11,1,1)",
                    params![
                        report.sha256,
                        report.size as i64,
                        report.format,
                        report.arch,
                        report.endianness,
                        to_i64(report.entry_point),
                        i64::from(report.packed_suspected),
                        "legacy-bin",
                        "/tmp/legacy-bin",
                        summary_json,
                        "2026-01-01T00:00:00Z",
                    ],
                )
                .expect("insert v1 target");
        }

        let mut ledger = Ledger::open(&db).expect("migrate ledger");
        let version: String = ledger
            .connection
            .query_row(
                "SELECT value FROM schema_meta WHERE key = 'schema_version'",
                [],
                |row| row.get(0),
            )
            .expect("schema version");
        assert_eq!(version, LEDGER_SCHEMA_VERSION.to_string());
        let columns: BTreeSet<String> = {
            let mut stmt = ledger
                .connection
                .prepare("PRAGMA table_info(targets)")
                .expect("pragma");
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .expect("columns");
            let mut names = BTreeSet::new();
            for row in rows {
                names.insert(row.expect("column"));
            }
            names
        };
        assert!(columns.contains("target_kind"));
        assert!(columns.contains("metadata_json"));
        let index_count: i64 = ledger
            .connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_targets_kind'",
                [],
                |row| row.get(0),
            )
            .expect("index");
        assert_eq!(index_count, 1);

        let stored = ledger
            .get_target(&report.sha256)
            .expect("query")
            .expect("legacy target");
        assert_eq!(stored.target_kind, "native");
        assert_eq!(stored.name.as_deref(), Some("legacy-bin"));
        assert_eq!(stored.analysis_count, 1);
        assert_ne!(stored.metadata_json, "{}");
        assert_eq!(stored.metadata().expect("metadata"), expected_metadata);
        let parsed = stored.report().expect("legacy report parses");
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(parsed.target_kind, TargetKind::Native);
        assert_eq!(parsed.target_metadata, expected_metadata);
        assert_eq!(parsed.sha256, report.sha256);

        let native_targets = ledger
            .list_targets_by_kind("native", None)
            .expect("native targets");
        assert_eq!(native_targets.len(), 1);
        let wasm_targets = ledger
            .list_targets_by_kind("wasm", None)
            .expect("wasm targets");
        assert!(wasm_targets.is_empty());

        let updated = ledger
            .record_target(&report, Some("legacy-bin"), Some("/tmp/legacy-bin"))
            .expect("re-record legacy target");
        assert!(!updated.created);
        assert_eq!(updated.analysis_count, 2);
        assert_eq!(ledger.counts().expect("counts").targets, 1);
        let migrated_report = ledger
            .get_target(&report.sha256)
            .expect("query")
            .expect("target")
            .report()
            .expect("migrated report");
        assert_eq!(migrated_report.schema_version, 2);
        assert_eq!(migrated_report.target_kind, TargetKind::Native);
        assert_eq!(migrated_report.target_metadata, expected_metadata);
    }

    #[test]
    fn legacy_v1_unreadable_summary_gets_tagged_metadata_fallback() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("ledger.sqlite");
        let report = sample_report();
        let corrupt_sha = "a".repeat(64);
        {
            let connection = Connection::open(&db).expect("raw open");
            create_v1_schema(&connection, "1");
            insert_v1_target(&connection, &report, &v1_summary_json(&report), 1);
            let mut corrupt = report.clone();
            corrupt.sha256 = corrupt_sha.clone();
            insert_v1_target(&connection, &corrupt, "{not valid json", 2);
        }

        let ledger = Ledger::open(&db).expect("migrate ledger");
        let listed = ledger
            .list_targets(&TargetFilter::default())
            .expect("list targets");
        assert_eq!(listed.len(), 2);

        let healthy = ledger
            .get_target(&report.sha256)
            .expect("query healthy")
            .expect("healthy target");
        assert!(matches!(
            healthy.metadata().expect("healthy metadata"),
            TargetMetadata::Native(_)
        ));

        let corrupt = ledger
            .get_target(&corrupt_sha)
            .expect("query corrupt")
            .expect("corrupt target");
        assert_ne!(corrupt.metadata_json, "{}");
        match corrupt.metadata().expect("fallback metadata") {
            TargetMetadata::Unknown(unknown) => {
                let reason = unknown.reason.expect("fallback diagnostic");
                assert!(reason.contains("summary_json"), "{reason}");
            }
            other => panic!("unexpected fallback metadata: {other:?}"),
        }
        assert!(corrupt.report().is_err());
    }

    #[test]
    fn rejects_unsupported_schema_versions_without_relabeling() {
        for version in ["99", "invalid"] {
            let dir = tempfile::tempdir().expect("tempdir");
            let db = dir.path().join("ledger.sqlite");
            {
                let connection = Connection::open(&db).expect("raw open");
                create_v1_schema(&connection, version);
            }
            let error = Ledger::open(&db).expect_err("unsupported version must fail");
            assert!(matches!(error, LedgerError::Invalid(_)), "{error}");

            let connection = Connection::open(&db).expect("raw reopen");
            let stored: String = connection
                .query_row(
                    "SELECT value FROM schema_meta WHERE key = 'schema_version'",
                    [],
                    |row| row.get(0),
                )
                .expect("schema version");
            assert_eq!(stored, version);
            let mut statement = connection
                .prepare("PRAGMA table_info(targets)")
                .expect("pragma");
            let columns: BTreeSet<String> = statement
                .query_map([], |row| row.get::<_, String>(1))
                .expect("columns")
                .map(|row| row.expect("column"))
                .collect();
            assert!(!columns.contains("target_kind"));
            assert!(!columns.contains("metadata_json"));
        }
    }

    #[test]
    fn deduplicates_and_filters_targets_by_kind() {
        let mut ledger = Ledger::open_in_memory().expect("memory");
        let base = sample_report();
        let kinds = [
            TargetKind::Native,
            TargetKind::WebBundle,
            TargetKind::Wasm,
            TargetKind::Android,
            TargetKind::Ios,
            TargetKind::Unknown,
        ];
        for (index, kind) in kinds.into_iter().enumerate() {
            let mut report = base.clone();
            report.sha256 = format!("{:02x}", index + 1).repeat(32);
            report.target_kind = kind;
            report.target_metadata = match kind {
                TargetKind::Native => TargetMetadata::Native(NativeMetadata {
                    entry_point: Some(0x401000),
                    ..NativeMetadata::default()
                }),
                TargetKind::WebBundle => TargetMetadata::WebBundle(WebBundleMetadata {
                    bundle_kind: Some("spa".to_string()),
                    entrypoints: vec!["index.js".to_string()],
                    ..WebBundleMetadata::default()
                }),
                TargetKind::Wasm => TargetMetadata::Wasm(WasmMetadata {
                    export_names: vec!["main".to_string()],
                    ..WasmMetadata::default()
                }),
                TargetKind::Android => TargetMetadata::Android(AndroidMetadata {
                    package: Some("dev.freverse.app".to_string()),
                    ..AndroidMetadata::default()
                }),
                TargetKind::Ios => TargetMetadata::Ios(IosMetadata {
                    bundle_id: Some("dev.freverse.ios".to_string()),
                    ..IosMetadata::default()
                }),
                TargetKind::Unknown => TargetMetadata::Unknown(UnknownMetadata {
                    reason: Some("unsupported".to_string()),
                }),
            };
            let upsert = ledger
                .record_target(&report, Some(kind.as_str()), None)
                .expect("record kind");
            assert!(upsert.created);
            // Re-recording the same SHA-256 must update in place, never duplicate.
            let again = ledger
                .record_target(&report, Some(kind.as_str()), None)
                .expect("dedupe kind");
            assert!(!again.created);
            assert_eq!(again.analysis_count, 2);
        }
        let counts = ledger.counts().expect("counts");
        assert_eq!(counts.targets, 6);
        assert_eq!(
            ledger
                .list_targets(&TargetFilter::default())
                .expect("all")
                .len(),
            6
        );
        for (index, kind) in [
            TargetKind::Native,
            TargetKind::WebBundle,
            TargetKind::Wasm,
            TargetKind::Android,
            TargetKind::Ios,
            TargetKind::Unknown,
        ]
        .into_iter()
        .enumerate()
        {
            let expected_sha = format!("{:02x}", index + 1).repeat(32);
            let filtered = ledger
                .list_targets(&TargetFilter {
                    target_kind: Some(kind.as_str().to_string()),
                    limit: Some(10),
                })
                .expect("filtered targets");
            assert_eq!(filtered.len(), 1, "{kind:?}");
            assert_eq!(filtered[0].sha256, expected_sha);
            assert_eq!(filtered[0].target_kind, kind.as_str());
            assert_eq!(filtered[0].analysis_count, 2);
            assert_eq!(
                filtered[0].metadata().expect("metadata").kind(),
                kind,
                "{kind:?}"
            );
        }
        assert_eq!(
            ledger
                .list_targets_by_kind("apk", Some(10))
                .expect("alias filter")
                .len(),
            1
        );
        assert!(ledger.list_targets_by_kind("firmware", None).is_err());
        assert!(
            ledger
                .list_targets(&TargetFilter {
                    target_kind: None,
                    limit: Some(0),
                })
                .is_err()
        );
    }

    #[test]
    fn wal_mode_supports_concurrent_reader_and_writer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("ledger.sqlite");
        let mut writer = Ledger::open(&db).expect("writer open");
        let reader = Ledger::open(&db).expect("reader open");
        let mode: String = writer
            .connection
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .expect("journal_mode");
        assert_eq!(mode.to_ascii_lowercase(), "wal");
        let report = sample_report();
        writer
            .record_target(&report, Some("sample.bin"), None)
            .expect("write while reader open");
        let fetched = reader.latest_target().expect("read while writer open");
        assert_eq!(
            fetched.map(|target| target.sha256),
            Some(report.sha256.clone())
        );
    }
}
