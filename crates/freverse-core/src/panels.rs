// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Declarative fcode UI panel snapshots for the `freverse` vertical.
//!
//! Four panels are backed by the SQLite evidence ledger:
//! `binary_status`, `sections_entropy`, `findings_notes` and
//! `reverse_actions`.

use thiserror::Error;

use crate::ledger::{Ledger, LedgerError, NoteFilter};
use crate::panel::{Badge, PanelAction, PanelError, PanelSnapshot, StatusItem, Tone};

/// Panel ids in manifest order.
pub const PANEL_IDS: &[&str] = &[
    "binary_status",
    "sections_entropy",
    "findings_notes",
    "reverse_actions",
];

/// Maximum rows rendered in the sections table.
pub const MAX_SECTION_ROWS: usize = 200;
/// Maximum rows rendered in the notes table.
pub const MAX_NOTE_ROWS: usize = 100;

/// Panel rendering errors.
#[derive(Debug, Error)]
pub enum PanelRenderError {
    /// Unknown panel id.
    #[error("unknown panel `{panel}` (expected one of: {})", PANEL_IDS.join(", "))]
    UnknownPanel {
        /// Requested panel id.
        panel: String,
    },
    /// Ledger query failure.
    #[error(transparent)]
    Ledger(#[from] LedgerError),
    /// Panel contract validation or encoding failure.
    #[error(transparent)]
    Panel(#[from] PanelError),
}

impl PanelRenderError {
    /// Stable machine-readable error code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnknownPanel { .. } => "unknown_panel",
            Self::Ledger(_) => "ledger_error",
            Self::Panel(_) => "panel_error",
        }
    }
}

/// Sanitize untrusted text into a bounded, control-free panel string.
#[must_use]
pub fn panel_text(raw: &str, max_chars: usize) -> String {
    let mut output = String::new();
    for ch in raw.chars() {
        if output.chars().count() >= max_chars {
            break;
        }
        let code = ch as u32;
        if code <= 0x1f || (0x7f..=0x9f).contains(&code) {
            output.push(' ');
        } else {
            output.push(ch);
        }
    }
    let normalized = output.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        "-".to_string()
    } else {
        normalized
    }
}

fn hex_address(value: Option<u64>) -> String {
    match value {
        Some(address) => format!("0x{address:x}"),
        None => "-".to_string(),
    }
}

fn hardening_tone(report: &crate::binary::BinaryReport) -> Tone {
    use crate::binary::MitigationStatus;
    let disabled = [
        report.mitigations.nx.status,
        report.mitigations.pie_aslr.status,
        report.mitigations.stack_canary.status,
    ]
    .contains(&MitigationStatus::Disabled);
    if disabled { Tone::Warn } else { Tone::Ok }
}

fn binary_status_panel(ledger: Option<&Ledger>) -> Result<PanelSnapshot, PanelRenderError> {
    let counts = match ledger {
        Some(ledger) => ledger.counts()?,
        None => Default::default(),
    };
    let latest = match ledger {
        Some(ledger) => ledger.latest_target()?,
        None => None,
    };
    let Some(target) = latest else {
        return Ok(PanelSnapshot::status_ledger(
            Badge {
                label: "Binary: none".to_string(),
                tone: Tone::Neutral,
            },
            vec![
                StatusItem {
                    label: "Format".to_string(),
                    value: "no artifact analyzed yet".to_string(),
                    tone: Tone::Neutral,
                },
                StatusItem {
                    label: "Evidence".to_string(),
                    value: format!(
                        "targets {} | functions {} | notes {} | hypotheses {}",
                        counts.targets, counts.functions, counts.notes, counts.hypotheses
                    ),
                    tone: Tone::Neutral,
                },
                StatusItem {
                    label: "Dynamic".to_string(),
                    value: "disabled (static-only M0)".to_string(),
                    tone: Tone::Neutral,
                },
            ],
        ));
    };
    let report = target.report()?;
    let badge_label = panel_text(
        &format!("Binary: {} ({})", target.display_name(), report.arch),
        64,
    );
    let badge_tone = if report.packed_suspected {
        Tone::Danger
    } else {
        Tone::Ok
    };
    let packed_value = if report.packed_suspected {
        let detail = report
            .packing_indicators
            .first()
            .cloned()
            .or_else(|| report.high_entropy_sections.first().cloned())
            .unwrap_or_else(|| "heuristic fired".to_string());
        format!("suspected: {}", panel_text(&detail, 96))
    } else {
        "not suspected".to_string()
    };
    let short_sha = format!("{}...", &report.sha256[..16.min(report.sha256.len())]);
    Ok(PanelSnapshot::status_ledger(
        Badge {
            label: badge_label,
            tone: badge_tone,
        },
        vec![
            StatusItem {
                label: "Format".to_string(),
                value: format!("{} ({})", report.format, report.kind),
                tone: Tone::Accent,
            },
            StatusItem {
                label: "Arch".to_string(),
                value: format!("{} / {} endian", report.arch, report.endianness),
                tone: Tone::Neutral,
            },
            StatusItem {
                label: "Entry".to_string(),
                value: hex_address(report.entry_point),
                tone: Tone::Neutral,
            },
            StatusItem {
                label: "Hardening".to_string(),
                value: report.mitigations.summary(),
                tone: hardening_tone(&report),
            },
            StatusItem {
                label: "Packed".to_string(),
                value: packed_value,
                tone: if report.packed_suspected {
                    Tone::Danger
                } else {
                    Tone::Ok
                },
            },
            StatusItem {
                label: "SHA-256".to_string(),
                value: short_sha,
                tone: Tone::Neutral,
            },
            StatusItem {
                label: "Evidence".to_string(),
                value: format!(
                    "targets {} | functions {} | notes {} | hypotheses {}",
                    counts.targets, counts.functions, counts.notes, counts.hypotheses
                ),
                tone: Tone::Neutral,
            },
            StatusItem {
                label: "Dynamic".to_string(),
                value: "disabled (static-only M0)".to_string(),
                tone: Tone::Neutral,
            },
        ],
    ))
}

fn sections_entropy_panel(ledger: Option<&Ledger>) -> Result<PanelSnapshot, PanelRenderError> {
    let columns = ["Section", "Address", "Size", "Entropy", "Flags", "Packed?"]
        .iter()
        .map(|column| (*column).to_string())
        .collect();
    let latest = match ledger {
        Some(ledger) => ledger.latest_target()?,
        None => None,
    };
    let mut rows = Vec::new();
    if let Some(target) = latest {
        let report = target.report()?;
        for section in report.sections.iter().take(MAX_SECTION_ROWS) {
            let mut flags = String::new();
            flags.push(if section.executable { 'X' } else { '-' });
            flags.push(if section.writable { 'W' } else { '-' });
            rows.push(vec![
                panel_text(&section.name, 64),
                format!("0x{:x}", section.address),
                section.size.to_string(),
                format!("{:.2}", section.entropy),
                flags,
                if section.packed_suspected {
                    "yes".to_string()
                } else {
                    "no".to_string()
                },
            ]);
        }
    }
    Ok(PanelSnapshot::table(
        columns,
        rows,
        "No sections recorded yet. Run `freverse inspect <binary>`.",
    ))
}

fn findings_notes_panel(ledger: Option<&Ledger>) -> Result<PanelSnapshot, PanelRenderError> {
    let columns = ["Kind", "Target", "Title", "Detail", "Confidence", "Created"]
        .iter()
        .map(|column| (*column).to_string())
        .collect();
    let entries = match ledger {
        Some(ledger) => ledger.list_notes(&NoteFilter {
            limit: Some(MAX_NOTE_ROWS),
            ..NoteFilter::default()
        })?,
        None => Vec::new(),
    };
    let mut rows = Vec::new();
    for entry in entries {
        let target = entry
            .target_sha256
            .as_ref()
            .map(|sha| format!("{}...", &sha[..12.min(sha.len())]))
            .unwrap_or_else(|| "general".to_string());
        rows.push(vec![
            entry.kind.as_str().to_string(),
            target,
            panel_text(&entry.title, 80),
            panel_text(&entry.body, 160),
            entry.confidence.unwrap_or_else(|| "-".to_string()),
            panel_text(&entry.created_at, 32),
        ]);
    }
    Ok(PanelSnapshot::table(
        columns,
        rows,
        "No notes or hypotheses recorded yet.",
    ))
}

fn reverse_actions_panel() -> PanelSnapshot {
    PanelSnapshot::action_bar(vec![
        PanelAction {
            id: "export_report".to_string(),
            label: "Export Markdown Report".to_string(),
            command: "export-report".to_string(),
            args: Vec::new(),
        },
        PanelAction {
            id: "run_doctor".to_string(),
            label: "Check External Tools".to_string(),
            command: "doctor".to_string(),
            args: Vec::new(),
        },
        PanelAction {
            id: "list_notes".to_string(),
            label: "List Notes".to_string(),
            command: "list-notes".to_string(),
            args: Vec::new(),
        },
    ])
}

/// Render and validate one declarative panel snapshot.
///
/// # Errors
///
/// Returns [`PanelRenderError`] for unknown panel ids, ledger failures or
/// snapshots that violate the shared panel wire contract.
pub fn render_panel(
    ledger: Option<&Ledger>,
    panel: &str,
) -> Result<PanelSnapshot, PanelRenderError> {
    let snapshot = match panel {
        "binary_status" => binary_status_panel(ledger)?,
        "sections_entropy" => sections_entropy_panel(ledger)?,
        "findings_notes" => findings_notes_panel(ledger)?,
        "reverse_actions" => reverse_actions_panel(),
        other => {
            return Err(PanelRenderError::UnknownPanel {
                panel: other.to_string(),
            });
        }
    };
    snapshot.to_json_string_bounded()?;
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::analyze_file;
    use crate::ledger::{NoteInput, NoteKind};

    #[test]
    fn empty_workspace_panels_are_valid_and_bounded() {
        for panel in PANEL_IDS {
            let snapshot = render_panel(None, panel).expect("panel");
            let encoded = snapshot.to_json_string_bounded().expect("encoded");
            assert!(encoded.len() < 256 * 1024);
            let value: serde_json::Value = serde_json::from_str(&encoded).expect("json");
            assert_eq!(value["schema_version"], 1);
            assert_eq!(value["kind"], snapshot.kind());
        }
        let error = render_panel(None, "missing").expect_err("unknown panel");
        assert_eq!(error.code(), "unknown_panel");
    }

    #[test]
    fn binary_and_notes_panels_reflect_ledger_state() {
        let mut ledger = Ledger::open_in_memory().expect("ledger");
        let path = std::env::current_exe().expect("current exe");
        let report = analyze_file(&path).expect("elf");
        let upsert = ledger
            .record_target(&report, Some("freverse-test"), None)
            .expect("record");
        ledger
            .record_note(&NoteInput {
                kind: NoteKind::Note,
                target_sha256: Some(upsert.sha256.clone()),
                title: "Packed?\nNo".to_string(),
                body: "Sections look normal\u{0007}".to_string(),
                confidence: None,
                status: None,
            })
            .expect("note");
        ledger
            .record_note(&NoteInput {
                kind: NoteKind::Hypothesis,
                target_sha256: Some(upsert.sha256),
                title: "Entry reaches parser".to_string(),
                body: "Hypothesis body".to_string(),
                confidence: Some("medium".to_string()),
                status: None,
            })
            .expect("hypothesis");

        let status = render_panel(Some(&ledger), "binary_status").expect("status");
        let value = serde_json::to_value(&status).expect("json");
        assert!(
            value["badge"]["label"]
                .as_str()
                .expect("badge")
                .contains("freverse-test")
        );
        assert!(
            value["items"]
                .as_array()
                .expect("items")
                .iter()
                .any(|item| item["label"] == "Hardening")
        );

        let sections = render_panel(Some(&ledger), "sections_entropy").expect("sections");
        let sections_json = serde_json::to_value(&sections).expect("json");
        assert!(!sections_json["rows"].as_array().expect("rows").is_empty());

        let notes = render_panel(Some(&ledger), "findings_notes").expect("notes");
        let notes_json = serde_json::to_value(&notes).expect("json");
        let rows = notes_json["rows"].as_array().expect("rows");
        assert_eq!(rows.len(), 2);
        for row in rows {
            for cell in row.as_array().expect("cells") {
                let text = cell.as_str().expect("cell text");
                assert!(!text.chars().any(|ch| ch == '\u{7}' || ch == '\n'));
            }
        }

        let actions = render_panel(Some(&ledger), "reverse_actions").expect("actions");
        let actions_json = serde_json::to_value(&actions).expect("json");
        let commands: Vec<&str> = actions_json["actions"]
            .as_array()
            .expect("actions")
            .iter()
            .filter_map(|action| action["command"].as_str())
            .collect();
        assert_eq!(commands, vec!["export-report", "doctor", "list-notes"]);
    }
}
