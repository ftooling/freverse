// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Core static-first engine for `freverse` (`f*ckreverse`).
//!
//! Everything in M0 is byte-oriented and static-only: ELF, PE and Mach-O
//! parsing through pure-Rust `goblin`, Shannon entropy, bounded string
//! extraction, security mitigation checks, honest external tool probes, a
//! SQLite evidence ledger and the shared declarative panel contract.

pub mod binary;
pub mod external;
pub mod identity;
pub mod ledger;
pub mod panel;
pub mod panels;
pub mod report;
pub mod safety;
pub mod strings;

pub use binary::{
    AndroidMetadata, ArtifactIdentity, ArtifactProvenance, ArtifactReport, BinaryError,
    BinaryLimits, BinaryReport, HIGH_ENTROPY_THRESHOLD, ImportsExportsView, IosMetadata, MagicInfo,
    Mitigation, MitigationStatus, Mitigations, NativeMetadata, RelroMitigation, RelroStatus,
    SectionInfo, SectionsView, SymbolInfo, SymbolTotals, SymbolTruncation, TargetKind,
    TargetMetadata, UnknownMetadata, WasmMetadata, WebBundleMetadata, analyze_bytes,
    analyze_bytes_with_limit, analyze_file, analyze_file_with_limit, detect_magic, entropy,
    imports_exports_view, read_file_bounded, sections_view,
};
pub use external::{
    DisasmOptions, DisasmReport, DoctorReport, ExternalError, ToolStatus, disasm_adapter,
    disasm_adapter_with_path, doctor_report, doctor_report_with_env, find_on_path,
    find_on_path_with, run_bounded,
};
pub use identity::{FreverseIdentity, IdentityError};
pub use ledger::{
    FunctionRecord, Ledger, LedgerCounts, LedgerError, NoteEntry, NoteFilter, NoteInput, NoteKind,
    RecordedNote, TargetFilter, TargetRecord, TargetUpsert,
};
pub use panel::{
    ActionBar, Badge, KeyValueEntry, KeyValuePanel, LogLevel, LogLine, LogStreamPanel,
    MAX_PANEL_BYTES, PANEL_SCHEMA_VERSION, PanelAction, PanelError, PanelSnapshot, StatusItem,
    StatusLedgerPanel, TablePanel, Tone,
};
pub use panels::{PANEL_IDS, PanelRenderError, render_panel};
pub use report::{ExportedReport, ReportError, ReportFormat};
pub use safety::{
    DYNAMIC_EXECUTION_ENABLED, DynamicStatus, SafetyError, dynamic_execution_status,
    request_dynamic_analysis,
};
pub use strings::{
    DEFAULT_MIN_LEN as DEFAULT_STRING_MIN_LEN, ExtractedString, StringEncoding, StringOptions,
    StringsReport, extract_strings, parse_string_options,
};

/// Result of an inspect call, optionally carrying the ledger stamp.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct InspectOutput {
    /// Full static analysis report flattened at the top level.
    #[serde(flatten)]
    pub report: BinaryReport,
    /// Ledger stamp when the analysis was recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ledger: Option<TargetUpsert>,
}

/// Crate identifier used by diagnostics.
pub const CRATE_NAME: &str = "freverse-core";
/// Version re-exported for reports and server identity.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Lowercase hexadecimal SHA-256 of arbitrary bytes.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

/// Write bytes to `path` without following a final symbolic link.
///
/// Parent directories are created when needed. If the final path already
/// exists as a symbolic link the write is refused.
///
/// # Errors
///
/// Returns the underlying [`std::io::Error`] when opening or writing fails.
pub fn write_file_nofollow(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Ok(metadata) = std::fs::symlink_metadata(path)
        && metadata.file_type().is_symlink()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to write through a symbolic link",
        ));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, bytes)
}
