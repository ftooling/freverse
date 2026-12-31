// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Deterministic Markdown and JSON evidence reports.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::VERSION;
use crate::ledger::{Ledger, LedgerError, NoteEntry, NoteFilter};
use crate::sha256_hex;

/// Supported report formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportFormat {
    /// Human-readable deterministic Markdown.
    Markdown,
    /// Deterministic structured JSON.
    Json,
}

impl ReportFormat {
    /// Parse `md`/`markdown` or `json` case-insensitively.
    ///
    /// # Errors
    ///
    /// Returns a message for unknown formats.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "md" | "markdown" => Ok(Self::Markdown),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "invalid report format `{other}` (expected markdown|md|json)"
            )),
        }
    }

    /// Wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Markdown => "markdown",
            Self::Json => "json",
        }
    }
}

/// Report export errors.
#[derive(Debug, Error)]
pub enum ReportError {
    /// Ledger failure.
    #[error(transparent)]
    Ledger(#[from] LedgerError),
    /// Requested target is not in the ledger.
    #[error("target `{0}` is not recorded in the ledger; run `inspect` first")]
    TargetNotFound(String),
    /// JSON encoding failure.
    #[error("report JSON error: {0}")]
    Json(String),
}

impl ReportError {
    /// Stable machine-readable error code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Ledger(_) => "ledger_error",
            Self::TargetNotFound(_) => "target_not_found",
            Self::Json(_) => "report_error",
        }
    }
}

/// Exported report payload and integrity hashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedReport {
    /// Report format.
    pub format: String,
    /// Target SHA-256.
    pub target_sha256: String,
    /// Report content (UTF-8).
    pub content: String,
    /// Content length in bytes.
    pub bytes: usize,
    /// SHA-256 of the report content.
    pub content_sha256: String,
}

fn md_text(raw: &str, max_chars: usize) -> String {
    let mut output = String::new();
    for ch in raw.chars() {
        if output.chars().count() >= max_chars {
            output.push_str("...");
            break;
        }
        let code = ch as u32;
        if ch == '|' {
            output.push_str("\\|");
        } else if code <= 0x1f || (0x7f..=0x9f).contains(&code) {
            output.push(' ');
        } else {
            output.push(ch);
        }
    }
    let cleaned = output.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.is_empty() {
        "-".to_string()
    } else {
        cleaned
    }
}

fn hex_address(value: Option<u64>) -> String {
    match value {
        Some(address) => format!("0x{address:x}"),
        None => "-".to_string(),
    }
}

fn render_markdown(
    target: &crate::ledger::TargetRecord,
    report: &crate::binary::BinaryReport,
    functions: usize,
    notes: &[NoteEntry],
    counts: &crate::ledger::LedgerCounts,
) -> String {
    let mut output = String::new();
    output.push_str("# freverse analysis report\n\n");
    output
        .push_str("Static-only analysis. The artifact was parsed as bytes and never executed.\n\n");
    output.push_str("## Target\n\n");
    output.push_str(&format!(
        "- Name: {}\n",
        md_text(&target.display_name(), 120)
    ));
    output.push_str(&format!("- SHA-256: `{}`\n", report.sha256));
    output.push_str(&format!("- Size: {} bytes\n", report.size));
    output.push_str(&format!("- Target kind: {}\n", report.target_kind.as_str()));
    output.push_str(&format!(
        "- Format: {} ({}), {}, {} endian\n",
        report.format,
        md_text(&report.kind, 40),
        report.arch,
        report.endianness
    ));
    output.push_str(&format!(
        "- Entry point: {}\n",
        hex_address(report.entry_point)
    ));
    if let Some(base) = report.image_base {
        output.push_str(&format!("- Image base: 0x{base:x}\n"));
    }
    if let Some(interpreter) = &report.interpreter {
        output.push_str(&format!("- Interpreter: {}\n", md_text(interpreter, 160)));
    }
    output.push_str(&format!("- Files/symbols recorded: {functions}\n",));
    output.push_str(&format!("- Analysis count: {}\n", target.analysis_count));
    output.push_str(&format!(
        "- First seen: {}\n",
        md_text(&target.first_seen, 40)
    ));
    output.push_str(&format!(
        "- Last seen: {}\n",
        md_text(&target.last_seen, 40)
    ));
    output.push_str(&format!(
        "- Packed suspected: {}\n",
        if report.packed_suspected { "yes" } else { "no" }
    ));
    output.push_str(&format!(
        "- Imports: {} | Exports: {} | Symbols: {}\n",
        report.imports.len(),
        report.exports.len(),
        report.symbols.len()
    ));
    if !report.needed_libraries.is_empty() {
        output.push_str(&format!(
            "- Needed libraries: {}\n",
            md_text(&report.needed_libraries.join(", "), 240)
        ));
    }
    output.push('\n');

    output.push_str("## Mitigations\n\n");
    output.push_str("| Mitigation | Status | Evidence |\n");
    output.push_str("| :--- | :--- | :--- |\n");
    for (name, status, detail) in [
        (
            "NX",
            report.mitigations.nx.status.as_str(),
            report.mitigations.nx.detail.as_str(),
        ),
        (
            "PIE/ASLR",
            report.mitigations.pie_aslr.status.as_str(),
            report.mitigations.pie_aslr.detail.as_str(),
        ),
        (
            "RELRO",
            report.mitigations.relro.status.as_str(),
            report.mitigations.relro.detail.as_str(),
        ),
        (
            "Stack canary",
            report.mitigations.stack_canary.status.as_str(),
            report.mitigations.stack_canary.detail.as_str(),
        ),
    ] {
        output.push_str(&format!(
            "| {name} | {status} | {} |\n",
            md_text(detail, 160)
        ));
    }
    output.push('\n');

    output.push_str("## Sections (top 20 by entropy)\n\n");
    if report.sections.is_empty() {
        output.push_str("_No sections parsed._\n\n");
    } else {
        let mut sections: Vec<&crate::binary::SectionInfo> = report.sections.iter().collect();
        sections.sort_by(|left, right| {
            right
                .entropy
                .partial_cmp(&left.entropy)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| left.name.cmp(&right.name))
        });
        output.push_str("| Section | Address | Size | Entropy | Flags | Packed? |\n");
        output.push_str("| :--- | :--- | ---: | ---: | :--- | :--- |\n");
        for section in sections.into_iter().take(20) {
            let mut flags = String::new();
            flags.push(if section.executable { 'X' } else { '-' });
            flags.push(if section.writable { 'W' } else { '-' });
            output.push_str(&format!(
                "| {} | 0x{:x} | {} | {:.2} | {flags} | {} |\n",
                md_text(&section.name, 64),
                section.address,
                section.size,
                section.entropy,
                if section.packed_suspected {
                    "yes"
                } else {
                    "no"
                }
            ));
        }
        output.push('\n');
    }
    if !report.packing_indicators.is_empty() {
        output.push_str("## Packing Indicators\n\n");
        for indicator in &report.packing_indicators {
            output.push_str(&format!("- {}\n", md_text(indicator, 200)));
        }
        output.push('\n');
    }
    if !report.warnings.is_empty() {
        output.push_str("## Parser Warnings\n\n");
        for warning in &report.warnings {
            output.push_str(&format!("- {}\n", md_text(warning, 200)));
        }
        output.push('\n');
    }

    output.push_str("## Notes and Hypotheses\n\n");
    if notes.is_empty() {
        output.push_str("_No notes or hypotheses recorded for this target._\n\n");
    } else {
        for entry in notes {
            let kind = entry.kind.as_str();
            let meta = match (&entry.confidence, &entry.status) {
                (Some(confidence), Some(status)) => {
                    format!("confidence {confidence}, status {status}")
                }
                _ => String::new(),
            };
            let meta_suffix = if meta.is_empty() {
                String::new()
            } else {
                format!(" ({meta})")
            };
            output.push_str(&format!(
                "- **{kind}** [{}]{meta_suffix}: {}\n",
                md_text(&entry.created_at, 40),
                md_text(&entry.title, 160)
            ));
            let body = md_text(&entry.body, 1000);
            output.push_str(&format!("  {body}\n"));
        }
        output.push('\n');
    }

    output.push_str("## Evidence Ledger\n\n");
    output.push_str(&format!(
        "- totals: targets {} | functions {} | notes {} | hypotheses {}\n",
        counts.targets, counts.functions, counts.notes, counts.hypotheses
    ));
    output.push_str(
        "- static boundary: dynamic execution is disabled in M0; see `freverse doctor`.\n",
    );
    output.push_str(&format!(
        "- generator: freverse {VERSION} (schema_version 1)\n"
    ));
    output
}

/// Export a deterministic report for one ledger target.
///
/// # Errors
///
/// Returns [`ReportError`] when the target is missing, the ledger fails or
/// JSON encoding fails.
pub fn export_report(
    ledger: &Ledger,
    sha256: &str,
    format: ReportFormat,
) -> Result<ExportedReport, ReportError> {
    let target = ledger
        .get_target(sha256)?
        .ok_or_else(|| ReportError::TargetNotFound(sha256.to_string()))?;
    let report = target.report()?;
    let functions = ledger.functions_for(&target.sha256)?;
    let notes = ledger.list_notes(&NoteFilter {
        target_sha256: Some(target.sha256.clone()),
        kind: None,
        limit: Some(100),
    })?;
    let counts = ledger.counts()?;
    let content = match format {
        ReportFormat::Markdown => {
            render_markdown(&target, &report, functions.len(), &notes, &counts)
        }
        ReportFormat::Json => {
            let hypotheses: Vec<&NoteEntry> = notes
                .iter()
                .filter(|entry| entry.kind == crate::ledger::NoteKind::Hypothesis)
                .collect();
            let plain_notes: Vec<&NoteEntry> = notes
                .iter()
                .filter(|entry| entry.kind == crate::ledger::NoteKind::Note)
                .collect();
            let value = serde_json::json!({
                "schema_version": 1,
                "generator": "freverse",
                "version": VERSION,
                "static_only": true,
                "target": {
                    "sha256": report.sha256,
                    "name": target.display_name(),
                    "size": report.size,
                    "target_kind": report.target_kind,
                    "format": report.format,
                    "kind": report.kind,
                    "arch": report.arch,
                    "endianness": report.endianness,
                    "entry_point": report.entry_point,
                    "image_base": report.image_base,
                    "interpreter": report.interpreter,
                    "needed_libraries": report.needed_libraries,
                    "packed_suspected": report.packed_suspected,
                    "packing_indicators": report.packing_indicators,
                    "mitigations": report.mitigations,
                    "target_metadata": report.target_metadata,
                    "provenance": report.provenance,
                    "analysis_count": target.analysis_count,
                    "first_seen": target.first_seen,
                    "last_seen": target.last_seen,
                    "functions_recorded": functions.len(),
                },
                "provenance": report.provenance,
                "counts": {
                    "sections": report.sections.len(),
                    "imports": report.imports.len(),
                    "exports": report.exports.len(),
                    "symbols": report.symbols.len(),
                },
                "sections": report.sections,
                "warnings": report.warnings,
                "notes": plain_notes,
                "hypotheses": hypotheses,
                "ledger_counts": counts,
            });
            let mut text = serde_json::to_string_pretty(&value)
                .map_err(|error| ReportError::Json(error.to_string()))?;
            text.push('\n');
            text
        }
    };
    let bytes = content.len();
    let content_sha256 = sha256_hex(content.as_bytes());
    Ok(ExportedReport {
        format: format.as_str().to_string(),
        target_sha256: target.sha256,
        content,
        bytes,
        content_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::analyze_file;
    use crate::ledger::{NoteInput, NoteKind};

    fn populated_ledger() -> Ledger {
        let mut ledger = Ledger::open_in_memory().expect("ledger");
        let path = std::env::current_exe().expect("current exe");
        let report = analyze_file(&path).expect("elf");
        let upsert = ledger
            .record_target(&report, Some("freverse-report-test"), None)
            .expect("target");
        ledger
            .record_note(&NoteInput {
                kind: NoteKind::Note,
                target_sha256: Some(upsert.sha256.clone()),
                title: "Observed | pipe".to_string(),
                body: "Line one\nLine two".to_string(),
                confidence: None,
                status: None,
            })
            .expect("note");
        ledger
            .record_note(&NoteInput {
                kind: NoteKind::Hypothesis,
                target_sha256: Some(upsert.sha256),
                title: "Entry is a wrapper".to_string(),
                body: "Calls libc startup".to_string(),
                confidence: Some("low".to_string()),
                status: Some("open".to_string()),
            })
            .expect("hypothesis");
        ledger
    }

    #[test]
    fn markdown_report_is_deterministic_and_cites_evidence() {
        let ledger = populated_ledger();
        let target = ledger.latest_target().expect("latest").expect("target");
        let first = export_report(&ledger, &target.sha256, ReportFormat::Markdown).expect("md");
        let second = export_report(&ledger, &target.sha256, ReportFormat::Markdown).expect("md");
        assert_eq!(first, second);
        assert_eq!(first.format, "markdown");
        assert_eq!(first.bytes, first.content.len());
        assert_eq!(first.content_sha256, sha256_hex(first.content.as_bytes()));
        assert!(first.content.contains(&target.sha256));
        assert!(first.content.contains("Static-only analysis"));
        assert!(first.content.contains("Target kind: native"));
        assert!(first.content.contains("## Mitigations"));
        assert!(first.content.contains("## Sections"));
        assert!(first.content.contains("Observed \\| pipe"));
        assert!(first.content.contains("Entry is a wrapper"));
        assert!(first.content.contains("confidence low, status open"));
        assert!(!first.content.contains('\u{2014}'));
    }

    #[test]
    fn json_report_matches_schema_shape() {
        let ledger = populated_ledger();
        let target = ledger.latest_target().expect("latest").expect("target");
        let exported = export_report(&ledger, &target.sha256, ReportFormat::Json).expect("json");
        let value: serde_json::Value = serde_json::from_str(&exported.content).expect("json");
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["generator"], "freverse");
        assert_eq!(value["static_only"], true);
        assert_eq!(value["target"]["sha256"], target.sha256.as_str());
        assert_eq!(value["target"]["name"], "freverse-report-test");
        assert_eq!(value["target"]["target_kind"], "native");
        assert_eq!(value["target"]["target_metadata"]["target_kind"], "native");
        assert_eq!(value["target"]["provenance"]["tool"], "freverse");
        assert_eq!(value["provenance"]["adapter"], "freverse-core");
        assert!(
            value["sections"]
                .as_array()
                .is_some_and(|rows| !rows.is_empty())
        );
        assert_eq!(value["notes"].as_array().expect("notes").len(), 1);
        assert_eq!(value["hypotheses"].as_array().expect("hyps").len(), 1);
        assert_eq!(value["ledger_counts"]["targets"], 1);
    }

    #[test]
    fn missing_target_and_bad_format_fail_closed() {
        let ledger = Ledger::open_in_memory().expect("ledger");
        let error = export_report(&ledger, &"0".repeat(64), ReportFormat::Markdown)
            .expect_err("missing target");
        assert_eq!(error.code(), "target_not_found");
        assert!(ReportFormat::parse("md").is_ok());
        assert!(ReportFormat::parse("markdown").is_ok());
        assert!(ReportFormat::parse("json").is_ok());
        assert!(ReportFormat::parse("pdf").is_err());
    }
}
