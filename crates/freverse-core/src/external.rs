// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Honest external reverse-engineering adapters and tool probing.
//!
//! `reverse_doctor` probes `objdump`, `readelf`, `nm`, `strings`,
//! `radare2`/`r2`, `rizin`/`rz-bin` and `ghidra` without fabricating output.
//! The M0 `disasm_adapter` supports bounded, shell-free static disassembly via
//! `objdump`, `radare2`/`r2` or `rizin`; a missing binary returns a structured
//! `tool_unavailable` error. The analyzed artifact is never executed.

use std::ffi::OsStr;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::VERSION;
use crate::safety::{DynamicStatus, dynamic_execution_status};

/// Schema version for doctor and adapter reports.
pub const EXTERNAL_SCHEMA_VERSION: u32 = 1;
/// Timeout for version probes.
pub const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// Output cap for version probes.
pub const VERSION_PROBE_MAX_OUTPUT: usize = 16 * 1024;
/// Timeout for one disassembly adapter invocation.
pub const DISASM_TIMEOUT: Duration = Duration::from_secs(10);
/// Output cap for one disassembly adapter invocation.
pub const DISASM_MAX_OUTPUT: usize = 2 * 1024 * 1024;
/// Default instruction/line cap for `disasm_adapter`.
pub const DEFAULT_MAX_INSTRUCTIONS: usize = 100;
/// Hard cap for `disasm_adapter`.
pub const MAX_INSTRUCTIONS_CAP: usize = 1000;
/// Maximum characters kept per disassembly line.
pub const MAX_DISASM_LINE_CHARS: usize = 400;

/// Output of a bounded, shell-free subprocess invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedOutput {
    /// Exit code when the process exited normally.
    pub exit_code: Option<i32>,
    /// Captured stdout.
    pub stdout: String,
    /// Captured stderr.
    pub stderr: String,
    /// Whether stdout hit the byte cap.
    pub stdout_truncated: bool,
    /// Whether stderr hit the byte cap.
    pub stderr_truncated: bool,
    /// Whether the process was killed after the timeout.
    pub timed_out: bool,
}

fn read_bounded<R: Read>(mut reader: R, cap: usize) -> (Vec<u8>, bool) {
    let mut output = Vec::new();
    let mut truncated = false;
    let mut buffer = [0u8; 4096];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                if output.len() < cap {
                    let take = (cap - output.len()).min(count);
                    output.extend_from_slice(&buffer[..take]);
                    if take < count {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (output, truncated)
}

fn spawn_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
    cap: usize,
) -> mpsc::Receiver<(Vec<u8>, bool)> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let result = match pipe {
            Some(reader) => read_bounded(reader, cap),
            None => (Vec::new(), false),
        };
        let _ = sender.send(result);
    });
    receiver
}

/// Run `program` with `args` without a shell, bounded output and a hard timeout.
///
/// # Errors
///
/// Returns an error string when the process cannot be spawned.
pub fn run_bounded(
    program: &Path,
    args: &[String],
    timeout: Duration,
    max_output: usize,
) -> Result<BoundedOutput, String> {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|error| error.to_string())?;
    let stdout_rx = spawn_reader(child.stdout.take(), max_output);
    let stderr_rx = spawn_reader(child.stderr.take(), max_output);
    let started = Instant::now();
    let mut timed_out = false;
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) => {
                if started.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let (stdout, stdout_truncated) = stdout_rx
        .recv_timeout(Duration::from_secs(1))
        .unwrap_or_default();
    let (stderr, stderr_truncated) = stderr_rx
        .recv_timeout(Duration::from_secs(1))
        .unwrap_or_default();
    Ok(BoundedOutput {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        stdout_truncated,
        stderr_truncated,
        timed_out,
    })
}

/// Find a bare executable name on an explicit search path.
#[must_use]
pub fn find_on_path_with(name: &str, path_env: Option<&OsStr>) -> Option<PathBuf> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        return None;
    }
    let path_env = path_env?;
    for directory in std::env::split_paths(path_env) {
        if directory.as_os_str().is_empty() {
            continue;
        }
        let candidate = directory.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let candidate = directory.join(format!("{name}.exe"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Find a bare executable name on the current `PATH`.
#[must_use]
pub fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH");
    find_on_path_with(name, path.as_deref())
}

/// One probed external tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolStatus {
    /// Stable tool id (`objdump`, `radare2`, `ghidra`, ...).
    pub tool: String,
    /// Tool category (`binutils`, `disassembler`, `decompiler`).
    pub kind: String,
    /// Whether the tool was found.
    pub available: bool,
    /// Bare command name that was found.
    pub command: Option<String>,
    /// Absolute path or `GHIDRA_HOME` location.
    pub path: Option<String>,
    /// Honest probed version string when available.
    pub version: Option<String>,
    /// Whether `disasm_adapter` can use this tool in M0.
    pub adapter: bool,
    /// Probe note or absence explanation.
    pub note: String,
}

/// Adapter availability summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterSummary {
    /// Disassembly adapters enabled in M0 and available on this host.
    pub disassembly_available: Vec<String>,
    /// Decompiler installations detected (not enabled in M0).
    pub decompiler_detected: Vec<String>,
    /// Always `false` in M0.
    pub dynamic_enabled: bool,
    /// Scope note.
    pub note: String,
}

/// Complete `reverse_doctor` report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    /// Report schema version.
    pub schema_version: u32,
    /// `freverse` version.
    pub version: String,
    /// Always `true` in M0.
    pub static_only: bool,
    /// Dynamic execution boundary status.
    pub dynamic_execution: DynamicStatus,
    /// Adapter summary.
    pub adapters: AdapterSummary,
    /// Honest per-tool probe results.
    pub tools: Vec<ToolStatus>,
    /// Policy text.
    pub policy: String,
}

const BINUTILS: &[(&str, &[&str], bool)] = &[
    ("objdump", &["objdump"], true),
    ("readelf", &["readelf"], false),
    ("nm", &["nm"], false),
    ("strings", &["strings"], false),
];

const DISASSEMBLERS: &[(&str, &[&str], bool)] = &[
    ("radare2", &["radare2", "r2"], true),
    ("rizin", &["rizin", "rz-bin"], true),
];

fn sanitize_line(line: &str) -> String {
    let mut cleaned = String::with_capacity(line.len().min(MAX_DISASM_LINE_CHARS));
    for ch in line.chars() {
        if cleaned.chars().count() >= MAX_DISASM_LINE_CHARS {
            break;
        }
        if ch == '\t' || !ch.is_control() {
            cleaned.push(ch);
        } else {
            cleaned.push(' ');
        }
    }
    cleaned.trim_end().to_string()
}

fn first_non_empty_line(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| {
            let mut value: String = line
                .chars()
                .take(200)
                .map(|ch| if ch.is_control() { ' ' } else { ch })
                .collect();
            value = value.split_whitespace().collect::<Vec<_>>().join(" ");
            value
        })
}

fn probe_version(path: &Path, args: &[String]) -> Option<String> {
    let output = run_bounded(path, args, VERSION_PROBE_TIMEOUT, VERSION_PROBE_MAX_OUTPUT).ok()?;
    if output.timed_out {
        return None;
    }
    first_non_empty_line(&output.stdout).or_else(|| first_non_empty_line(&output.stderr))
}

fn probe_candidate(
    tool: &str,
    kind: &str,
    candidates: &[&str],
    version_args: &[&str],
    adapter: bool,
    path_env: Option<&OsStr>,
) -> ToolStatus {
    for candidate in candidates {
        if let Some(path) = find_on_path_with(candidate, path_env) {
            let args: Vec<String> = version_args.iter().map(ToString::to_string).collect();
            let version = probe_version(&path, &args);
            let mut note = format!(
                "found as `{candidate}`; version probed with `{candidate} {}`",
                version_args.join(" ")
            );
            if adapter && tool == "rizin" && *candidate == "rz-bin" {
                note = "found `rz-bin`; symbol listing is available, while disassembly requires the `rizin` binary".to_string();
            }
            if version.is_none() {
                note.push_str(" (version probe returned no output)");
            }
            return ToolStatus {
                tool: tool.to_string(),
                kind: kind.to_string(),
                available: true,
                command: Some((*candidate).to_string()),
                path: Some(path.display().to_string()),
                version,
                adapter,
                note,
            };
        }
    }
    ToolStatus {
        tool: tool.to_string(),
        kind: kind.to_string(),
        available: false,
        command: None,
        path: None,
        version: None,
        adapter,
        note: format!("not found on PATH (tried: {})", candidates.join(", ")),
    }
}

fn probe_ghidra(path_env: Option<&OsStr>, ghidra_home: Option<&Path>) -> ToolStatus {
    let tool = "ghidra";
    if let Some(home) = ghidra_home {
        let headless = home.join("support").join("analyzeHeadless");
        if headless.is_file() {
            let properties = home.join("Ghidra").join("application.properties");
            let version = std::fs::read_to_string(properties).ok().and_then(|text| {
                text.lines().find_map(|line| {
                    line.strip_prefix("application.version=")
                        .map(|value| value.trim().to_string())
                })
            });
            return ToolStatus {
                tool: tool.to_string(),
                kind: "decompiler".to_string(),
                available: true,
                command: Some("analyzeHeadless".to_string()),
                path: Some(headless.display().to_string()),
                version,
                adapter: false,
                note: "GHIDRA_HOME install detected; headless decompilation adapter is not enabled in M0"
                    .to_string(),
            };
        }
        return ToolStatus {
            tool: tool.to_string(),
            kind: "decompiler".to_string(),
            available: false,
            command: None,
            path: None,
            version: None,
            adapter: false,
            note: format!(
                "GHIDRA_HOME is set but `{}` does not exist",
                headless.display()
            ),
        };
    }
    for candidate in ["ghidra", "analyzeHeadless"] {
        if let Some(path) = find_on_path_with(candidate, path_env) {
            let args = vec!["-version".to_string()];
            let version = probe_version(&path, &args);
            return ToolStatus {
                tool: tool.to_string(),
                kind: "decompiler".to_string(),
                available: true,
                command: Some(candidate.to_string()),
                path: Some(path.display().to_string()),
                version,
                adapter: false,
                note: "Ghidra command found on PATH; headless decompilation adapter is not enabled in M0"
                    .to_string(),
            };
        }
    }
    ToolStatus {
        tool: tool.to_string(),
        kind: "decompiler".to_string(),
        available: false,
        command: None,
        path: None,
        version: None,
        adapter: false,
        note: "not found on PATH or under GHIDRA_HOME/support/analyzeHeadless".to_string(),
    }
}

/// Build a doctor report using an explicit `PATH` and `GHIDRA_HOME` override.
#[must_use]
pub fn doctor_report_with_env(
    path_env: Option<&OsStr>,
    ghidra_home: Option<&Path>,
) -> DoctorReport {
    let mut tools = Vec::new();
    for (tool, candidates, adapter) in BINUTILS {
        tools.push(probe_candidate(
            tool,
            "binutils",
            candidates,
            &["--version"],
            *adapter,
            path_env,
        ));
    }
    for (tool, candidates, adapter) in DISASSEMBLERS {
        tools.push(probe_candidate(
            tool,
            "disassembler",
            candidates,
            &["-v"],
            *adapter,
            path_env,
        ));
    }
    tools.push(probe_ghidra(path_env, ghidra_home));

    let disassembly_available = tools
        .iter()
        .filter(|status| {
            status.available && status.adapter && status.command.as_deref() != Some("rz-bin")
        })
        .map(|status| {
            if status.tool == "radare2" {
                status
                    .command
                    .clone()
                    .unwrap_or_else(|| "radare2".to_string())
            } else {
                status.tool.clone()
            }
        })
        .collect();
    let decompiler_detected = tools
        .iter()
        .filter(|status| status.kind == "decompiler" && status.available)
        .map(|status| status.tool.clone())
        .collect();
    let dynamic_execution = dynamic_execution_status();
    DoctorReport {
        schema_version: EXTERNAL_SCHEMA_VERSION,
        version: VERSION.to_string(),
        static_only: true,
        adapters: AdapterSummary {
            disassembly_available,
            decompiler_detected,
            dynamic_enabled: dynamic_execution.enabled,
            note: "static disassembly adapters only; Ghidra is probed but not driven in M0; dynamic analysis is disabled"
                .to_string(),
        },
        policy: dynamic_execution.policy.clone(),
        dynamic_execution,
        tools,
    }
}

/// Build a doctor report for the current process environment.
#[must_use]
pub fn doctor_report() -> DoctorReport {
    let path = std::env::var_os("PATH");
    let ghidra_home = std::env::var_os("GHIDRA_HOME").map(PathBuf::from);
    doctor_report_with_env(path.as_deref(), ghidra_home.as_deref())
}

/// Options for the static disassembly adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisasmOptions {
    /// `auto`, `objdump`, `radare2`/`r2` or `rizin`.
    pub tool: String,
    /// Optional symbol name to disassemble.
    pub symbol: Option<String>,
    /// Maximum instruction/line rows returned.
    pub max_instructions: usize,
}

impl Default for DisasmOptions {
    fn default() -> Self {
        Self {
            tool: "auto".to_string(),
            symbol: None,
            max_instructions: DEFAULT_MAX_INSTRUCTIONS,
        }
    }
}

/// Bounded static disassembly adapter report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisasmReport {
    /// Report schema version.
    pub schema_version: u32,
    /// Always `true`: the analyzer is static-only.
    pub static_only: bool,
    /// Adapter tool id (`objdump`, `radare2` or `rizin`).
    pub tool: String,
    /// Bare executable name that ran.
    pub executable: String,
    /// Argument vector passed verbatim without a shell.
    pub argv: Vec<String>,
    /// Optional symbol filter.
    pub symbol: Option<String>,
    /// Process exit code.
    pub exit_code: Option<i32>,
    /// Bounded disassembly lines.
    pub lines: Vec<String>,
    /// Total candidate lines produced before the cap.
    pub total_lines: usize,
    /// Whether `lines` was truncated to `max_instructions`.
    pub truncated: bool,
    /// Whether the process was killed by the timeout.
    pub timed_out: bool,
    /// Static-only reminder.
    pub note: String,
}

/// External adapter failures with stable machine codes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ExternalError {
    /// Required tool is not installed.
    #[error("external tool `{tool}` is not available (tried: {})", tried.join(", "))]
    ToolUnavailable {
        /// Tool id.
        tool: String,
        /// Candidate commands tried.
        tried: Vec<String>,
    },
    /// Unknown tool name or invalid option.
    #[error("invalid adapter arguments: {message}")]
    InvalidArguments {
        /// Explanation.
        message: String,
    },
    /// Symbol name failed safe-argument validation.
    #[error("invalid symbol name: {reason}")]
    InvalidSymbol {
        /// Explanation.
        reason: String,
    },
    /// Tool exists but this adapter is not enabled in M0.
    #[error("adapter `{tool}` is not supported in M0: {reason}")]
    AdapterUnsupported {
        /// Tool id.
        tool: String,
        /// Explanation.
        reason: String,
    },
    /// Tool ran and failed.
    #[error("external tool `{tool}` failed: {message}")]
    ToolFailed {
        /// Tool id.
        tool: String,
        /// Diagnostic excerpt.
        message: String,
    },
    /// Tool exceeded its timeout.
    #[error("external tool `{tool}` timed out after {seconds}s")]
    Timeout {
        /// Tool id.
        tool: String,
        /// Timeout in seconds.
        seconds: u64,
    },
    /// Tool could not be spawned.
    #[error("external tool `{tool}` could not be spawned: {message}")]
    SpawnFailed {
        /// Tool id.
        tool: String,
        /// Spawn diagnostic.
        message: String,
    },
}

impl ExternalError {
    /// Stable machine-readable error code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::ToolUnavailable { .. } => "tool_unavailable",
            Self::InvalidArguments { .. } | Self::InvalidSymbol { .. } => "invalid_arguments",
            Self::AdapterUnsupported { .. } => "adapter_unsupported",
            Self::ToolFailed { .. } => "adapter_failed",
            Self::Timeout { .. } => "tool_timeout",
            Self::SpawnFailed { .. } => "tool_spawn_failed",
        }
    }

    /// Structured details for JSON error payloads.
    #[must_use]
    pub fn details(&self) -> serde_json::Value {
        match self {
            Self::ToolUnavailable { tool, tried } => {
                serde_json::json!({"tool": tool, "tried": tried})
            }
            Self::InvalidArguments { message } | Self::InvalidSymbol { reason: message } => {
                serde_json::json!({"message": message})
            }
            Self::AdapterUnsupported { tool, reason } => {
                serde_json::json!({"tool": tool, "reason": reason})
            }
            Self::ToolFailed { tool, message } => {
                serde_json::json!({"tool": tool, "message": message})
            }
            Self::Timeout { tool, seconds } => {
                serde_json::json!({"tool": tool, "seconds": seconds})
            }
            Self::SpawnFailed { tool, message } => {
                serde_json::json!({"tool": tool, "message": message})
            }
        }
    }
}

fn validate_symbol(symbol: &str) -> Result<String, ExternalError> {
    let trimmed = symbol.trim();
    if trimmed.is_empty() || trimmed.len() > 200 {
        return Err(ExternalError::InvalidSymbol {
            reason: "symbol must be 1..=200 bytes".to_string(),
        });
    }
    if trimmed.starts_with('-') {
        return Err(ExternalError::InvalidSymbol {
            reason: "symbol must not start with `-` (option injection)".to_string(),
        });
    }
    if !trimmed.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'$' | b'@' | b'?')
    }) {
        return Err(ExternalError::InvalidSymbol {
            reason: "symbol may only contain ASCII letters, digits, `_ . $ @ ?`".to_string(),
        });
    }
    Ok(trimmed.to_string())
}

fn choose_tool(
    requested: &str,
    path_env: Option<&OsStr>,
) -> Result<(String, PathBuf, &'static str), ExternalError> {
    let normalized = requested.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "auto" => {
            if let Some(path) = find_on_path_with("objdump", path_env) {
                return Ok(("objdump".to_string(), path, "objdump"));
            }
            for candidate in ["radare2", "r2"] {
                if let Some(path) = find_on_path_with(candidate, path_env) {
                    return Ok(("radare2".to_string(), path, "radare2"));
                }
            }
            if let Some(path) = find_on_path_with("rizin", path_env) {
                return Ok(("rizin".to_string(), path, "rizin"));
            }
            Err(ExternalError::ToolUnavailable {
                tool: "auto".to_string(),
                tried: vec![
                    "objdump".to_string(),
                    "radare2".to_string(),
                    "r2".to_string(),
                    "rizin".to_string(),
                ],
            })
        }
        "objdump" => find_on_path_with("objdump", path_env)
            .map(|path| ("objdump".to_string(), path, "objdump"))
            .ok_or_else(|| ExternalError::ToolUnavailable {
                tool: "objdump".to_string(),
                tried: vec!["objdump".to_string()],
            }),
        "radare2" | "r2" => {
            for candidate in ["radare2", "r2"] {
                if let Some(path) = find_on_path_with(candidate, path_env) {
                    return Ok(("radare2".to_string(), path, "radare2"));
                }
            }
            Err(ExternalError::ToolUnavailable {
                tool: "radare2".to_string(),
                tried: vec!["radare2".to_string(), "r2".to_string()],
            })
        }
        "rizin" => find_on_path_with("rizin", path_env)
            .map(|path| ("rizin".to_string(), path, "rizin"))
            .ok_or_else(|| ExternalError::ToolUnavailable {
                tool: "rizin".to_string(),
                tried: vec!["rizin".to_string()],
            }),
        "ghidra" => Err(ExternalError::AdapterUnsupported {
            tool: "ghidra".to_string(),
            reason: "Ghidra headless decompilation is not enabled in M0; reverse_doctor reports availability only"
                .to_string(),
        }),
        other => Err(ExternalError::InvalidArguments {
            message: format!(
                "unknown tool `{other}` (expected auto|objdump|radare2|rizin)"
            ),
        }),
    }
}

fn excerpt(text: &str) -> String {
    let joined: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(4)
        .collect();
    let value = joined.join(" | ");
    value.chars().take(400).collect()
}

fn select_lines(tool: &str, stdout: &str, max_instructions: usize) -> (Vec<String>, usize) {
    let lines: Vec<String> = if tool == "objdump" {
        stdout
            .lines()
            .filter(|line| line.contains('\t') && line.contains(':'))
            .map(sanitize_line)
            .filter(|line| !line.is_empty())
            .collect()
    } else {
        stdout
            .lines()
            .map(sanitize_line)
            .filter(|line| !line.is_empty())
            .collect()
    };
    let total = lines.len();
    let selected: Vec<String> = lines.into_iter().take(max_instructions).collect();
    (selected, total)
}

/// Render a path for the command line of an external tool.
///
/// The rendered operand is absolute whenever possible and never starts
/// with `-`, so a file named like an option (a file literally called
/// `--help`, for example) cannot be reinterpreted as one by `objdump`,
/// `r2` or `rizin`; an absolute path never begins with `-` on any platform.
///
/// On Windows, `std::fs::canonicalize` yields verbatim paths (`\\?\C:\...`
/// or `\\?\UNC\server\share\...`); classic PE tools such as `objdump` cannot
/// open them and mangle them on the way. Convert verbatim *drive* paths
/// (`\\?\X:\...`) and verbatim *UNC* paths (`\\?\UNC\server\share\...`)
/// back to their classic form; the `UNC` namespace and the drive letter are
/// matched without regard to case. Other verbatim namespaces, such as
/// `\\?\Volume{GUID}\...` or `\\?\GlobalRoot\...`, have no equivalent
/// classic spelling, so they stay verbatim rather than degrading into a
/// relative path. Only the textual representation changes, never the file.
fn tool_path_string(path: &Path) -> String {
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        if let Some(rest) = raw.strip_prefix(r"\\?\") {
            let bytes = rest.as_bytes();
            if bytes.len() >= 4 && bytes[..3].eq_ignore_ascii_case(b"UNC") && bytes[3] == b'\\' {
                return format!(r"\\{}", &rest[4..]);
            }
            if bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && bytes[2] == b'\\'
            {
                return rest.to_owned();
            }
            return raw.into_owned();
        }
        finish_tool_path(raw.into_owned(), path)
    }
    #[cfg(not(windows))]
    {
        finish_tool_path(path.to_string_lossy().into_owned(), path)
    }
}

/// Anchor a rendered tool operand so it can never parse as an option.
///
/// Absolute spellings already start with `/`, a drive letter or `\\`.
/// Relative ones that start with `-` (a file named `--help`) are resolved
/// against the process working directory, which the tool inherits; when no
/// working directory is available the operand is anchored at `.` instead.
fn finish_tool_path(rendered: String, path: &Path) -> String {
    if !rendered.starts_with('-') {
        return rendered;
    }
    match std::path::absolute(path) {
        Ok(absolute) => absolute.to_string_lossy().into_owned(),
        Err(_) => format!(".{}{rendered}", std::path::MAIN_SEPARATOR),
    }
}

/// Run the static disassembly adapter using an explicit `PATH` override.
///
/// # Errors
///
/// Returns [`ExternalError`] with a stable code when the tool is missing,
/// arguments are invalid, the tool fails, or the timeout expires.
pub fn disasm_adapter_with_path(
    path: &Path,
    options: &DisasmOptions,
    path_env: Option<&OsStr>,
) -> Result<DisasmReport, ExternalError> {
    if !(1..=MAX_INSTRUCTIONS_CAP).contains(&options.max_instructions) {
        return Err(ExternalError::InvalidArguments {
            message: format!(
                "max_instructions {} is outside 1..={MAX_INSTRUCTIONS_CAP}",
                options.max_instructions
            ),
        });
    }
    let symbol = match &options.symbol {
        Some(raw) => Some(validate_symbol(raw)?),
        None => None,
    };
    let (tool, executable_path, executable_name) = choose_tool(&options.tool, path_env)?;
    let path_string = tool_path_string(path);
    let argv: Vec<String> = match tool.as_str() {
        "objdump" => match &symbol {
            Some(symbol) => vec![format!("--disassemble={symbol}"), path_string],
            None => vec!["-d".to_string(), path_string],
        },
        "radare2" | "rizin" => {
            let command = match &symbol {
                Some(symbol) => format!("pd {} @ sym.{symbol}", options.max_instructions),
                None => format!("pd {} @ entry0", options.max_instructions),
            };
            vec!["-q".to_string(), "-c".to_string(), command, path_string]
        }
        other => {
            return Err(ExternalError::AdapterUnsupported {
                tool: other.to_string(),
                reason: "unsupported disassembly backend".to_string(),
            });
        }
    };
    let output = run_bounded(&executable_path, &argv, DISASM_TIMEOUT, DISASM_MAX_OUTPUT).map_err(
        |message| ExternalError::SpawnFailed {
            tool: tool.clone(),
            message,
        },
    )?;
    if output.timed_out {
        return Err(ExternalError::Timeout {
            tool,
            seconds: DISASM_TIMEOUT.as_secs(),
        });
    }
    if output.exit_code != Some(0) {
        let detail = excerpt(&output.stderr);
        let detail = if detail.is_empty() {
            format!("exit code {:?}", output.exit_code)
        } else {
            detail
        };
        return Err(ExternalError::ToolFailed {
            tool,
            message: detail,
        });
    }
    let (lines, total_lines) = select_lines(&tool, &output.stdout, options.max_instructions);
    if lines.is_empty() {
        let detail = if output.stderr.trim().is_empty() {
            "adapter returned no disassembly lines".to_string()
        } else {
            excerpt(&output.stderr)
        };
        return Err(ExternalError::ToolFailed {
            tool,
            message: detail,
        });
    }
    Ok(DisasmReport {
        schema_version: EXTERNAL_SCHEMA_VERSION,
        static_only: true,
        tool,
        executable: executable_name.to_string(),
        argv,
        symbol,
        exit_code: output.exit_code,
        truncated: total_lines > lines.len(),
        total_lines,
        lines,
        timed_out: false,
        note: "static disassembly only; freverse never executes the analyzed artifact".to_string(),
    })
}

/// Run the static disassembly adapter using the current process environment.
///
/// # Errors
///
/// Returns [`ExternalError`] with a stable code when the tool is missing,
/// arguments are invalid, the tool fails, or the timeout expires.
pub fn disasm_adapter(path: &Path, options: &DisasmOptions) -> Result<DisasmReport, ExternalError> {
    let path_env = std::env::var_os("PATH");
    disasm_adapter_with_path(path, options, path_env.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_reports_honest_statuses_and_static_boundary() {
        let report = doctor_report();
        assert!(report.static_only);
        assert!(!report.dynamic_execution.enabled);
        assert_eq!(report.dynamic_execution.status, "disabled");
        assert!(!report.adapters.dynamic_enabled);
        let ids: Vec<&str> = report.tools.iter().map(|tool| tool.tool.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "objdump", "readelf", "nm", "strings", "radare2", "rizin", "ghidra"
            ]
        );
        for tool in &report.tools {
            if tool.available {
                assert!(tool.path.is_some(), "{}", tool.tool);
                assert!(tool.command.is_some(), "{}", tool.tool);
            } else {
                assert!(tool.path.is_none(), "{}", tool.tool);
                assert!(tool.version.is_none(), "{}", tool.tool);
                assert!(
                    tool.note.contains("not found") || tool.note.contains("does not exist"),
                    "{}: {}",
                    tool.tool,
                    tool.note
                );
            }
        }
    }

    #[test]
    fn empty_path_reports_every_tool_missing_without_fabrication() {
        let report = doctor_report_with_env(Some(OsStr::new("/nonexistent-freverse-path")), None);
        assert_eq!(report.tools.len(), 7);
        assert!(report.tools.iter().all(|tool| !tool.available));
        assert!(report.tools.iter().all(|tool| tool.version.is_none()));
        assert!(report.adapters.disassembly_available.is_empty());
        assert!(report.adapters.decompiler_detected.is_empty());
    }

    #[test]
    fn ghidra_home_detection_reads_version_without_execution() {
        let temp = tempfile::tempdir().expect("tempdir");
        let headless = temp.path().join("support").join("analyzeHeadless");
        std::fs::create_dir_all(headless.parent().expect("parent")).expect("dirs");
        std::fs::write(&headless, b"#!/bin/sh\nexit 1\n").expect("headless");
        let ghidra = temp.path().join("Ghidra");
        std::fs::create_dir_all(&ghidra).expect("dirs");
        std::fs::write(
            ghidra.join("application.properties"),
            "application.name=Ghidra\napplication.version=12.0.1\n",
        )
        .expect("properties");
        let report = doctor_report_with_env(
            Some(OsStr::new("/nonexistent-freverse-path")),
            Some(temp.path()),
        );
        let status = report
            .tools
            .iter()
            .find(|tool| tool.tool == "ghidra")
            .expect("ghidra");
        assert!(status.available);
        assert_eq!(status.version.as_deref(), Some("12.0.1"));
        assert!(!status.adapter);
        assert_eq!(report.adapters.decompiler_detected, vec!["ghidra"]);
        assert!(
            status
                .path
                .as_deref()
                .expect("path")
                .ends_with("analyzeHeadless")
        );
    }

    #[test]
    fn disasm_adapter_fails_closed_when_tools_are_missing() {
        let exe = std::env::current_exe().expect("current exe");
        let error = disasm_adapter_with_path(
            &exe,
            &DisasmOptions::default(),
            Some(OsStr::new("/nonexistent-freverse-path")),
        )
        .expect_err("no tools");
        assert_eq!(error.code(), "tool_unavailable");
        assert!(
            error.details()["tried"]
                .as_array()
                .is_some_and(|tried| tried.len() == 4)
        );
        let error = disasm_adapter_with_path(
            &exe,
            &DisasmOptions {
                tool: "objdump".to_string(),
                ..DisasmOptions::default()
            },
            Some(OsStr::new("/nonexistent-freverse-path")),
        )
        .expect_err("objdump missing");
        assert_eq!(error.code(), "tool_unavailable");
    }

    #[test]
    fn disasm_adapter_rejects_unsafe_arguments_and_disabled_ghidra() {
        let exe = std::env::current_exe().expect("current exe");
        let path = Some(OsStr::new("/nonexistent-freverse-path"));
        let error = disasm_adapter_with_path(
            &exe,
            &DisasmOptions {
                symbol: Some("-f".to_string()),
                ..DisasmOptions::default()
            },
            path,
        )
        .expect_err("bad symbol");
        assert_eq!(error.code(), "invalid_arguments");
        let error = disasm_adapter_with_path(
            &exe,
            &DisasmOptions {
                tool: "ghidra".to_string(),
                ..DisasmOptions::default()
            },
            path,
        )
        .expect_err("ghidra unsupported");
        assert_eq!(error.code(), "adapter_unsupported");
        let error = disasm_adapter_with_path(
            &exe,
            &DisasmOptions {
                tool: "nasm".to_string(),
                ..DisasmOptions::default()
            },
            path,
        )
        .expect_err("unknown tool");
        assert_eq!(error.code(), "invalid_arguments");
        let error = disasm_adapter_with_path(
            &exe,
            &DisasmOptions {
                max_instructions: 0,
                ..DisasmOptions::default()
            },
            path,
        )
        .expect_err("bad cap");
        assert_eq!(error.code(), "invalid_arguments");
    }

    #[cfg(windows)]
    #[test]
    fn external_tool_path_strings_drop_the_verbatim_prefix() {
        assert_eq!(
            tool_path_string(Path::new(r"\\?\C:\ws\freverse-bin")),
            r"C:\ws\freverse-bin"
        );
        assert_eq!(
            tool_path_string(Path::new(r"\\?\c:\ws\freverse-bin")),
            r"c:\ws\freverse-bin"
        );
        assert_eq!(
            tool_path_string(Path::new(r"\\?\UNC\server\share\a.bin")),
            r"\\server\share\a.bin"
        );
        assert_eq!(
            tool_path_string(Path::new(r"\\?\unc\server\share\a.bin")),
            r"\\server\share\a.bin"
        );
        assert_eq!(
            tool_path_string(Path::new(r"C:\ws\freverse-bin")),
            r"C:\ws\freverse-bin"
        );
    }

    #[cfg(windows)]
    #[test]
    fn external_tool_path_strings_keep_other_verbatim_namespaces() {
        // `\\?\Volume{GUID}\...` and `\\?\GlobalRoot\...` have no classic
        // equivalent; stripping the prefix would degrade them to relative
        // paths that resolve against an arbitrary directory.
        assert_eq!(
            tool_path_string(Path::new(
                r"\\?\Volume{f32ee570-0000-0000-0000-100000000000}\a.exe"
            )),
            r"\\?\Volume{f32ee570-0000-0000-0000-100000000000}\a.exe"
        );
        assert_eq!(
            tool_path_string(Path::new(r"\\?\GlobalRoot\Device\Harddisk0\a.exe")),
            r"\\?\GlobalRoot\Device\Harddisk0\a.exe"
        );
    }

    #[test]
    fn tool_path_strings_never_look_like_options() {
        // A file literally named `--help` must reach the tool as a plain
        // operand: an absolute spelling, or failing that anchored at `.`.
        let rendered = tool_path_string(Path::new("--help"));
        assert!(!rendered.starts_with('-'), "{rendered}");
        assert!(rendered.ends_with("--help"), "{rendered}");
    }

    #[test]
    fn disasm_adapter_disassembles_a_file_named_like_an_option() {
        if find_on_path("objdump").is_none() {
            return;
        }
        // Copy the (native, disassemblable) test binary to a sibling file
        // named `--help` and disassemble it by that bare name. Unanchored,
        // objdump would print its own help (exit 0) instead of disassembling.
        let dash_name = Path::new("--help");
        std::fs::copy(std::env::current_exe().expect("current exe"), dash_name).expect("copy");
        let result = disasm_adapter(
            dash_name,
            &DisasmOptions {
                tool: "auto".to_string(),
                symbol: None,
                max_instructions: 5,
            },
        );
        std::fs::remove_file(dash_name).expect("cleanup");
        let report = result.expect("objdump disassembles a file named --help");
        assert_eq!(report.tool, "objdump");
        assert!(!report.lines.is_empty());
        assert!(
            report
                .argv
                .last()
                .is_some_and(|operand| !operand.starts_with('-')),
            "{:?}",
            report.argv
        );
    }

    #[test]
    fn disasm_adapter_uses_objdump_honestly_when_available() {
        if find_on_path("objdump").is_none() {
            return;
        }
        let exe = std::env::current_exe().expect("current exe");
        let report = disasm_adapter(
            &exe,
            &DisasmOptions {
                tool: "auto".to_string(),
                symbol: None,
                max_instructions: 5,
            },
        )
        .expect("objdump disassembles ELF");
        assert!(report.static_only);
        assert_eq!(report.tool, "objdump");
        assert!(!report.lines.is_empty());
        assert!(report.lines.len() <= 5);
        assert!(report.total_lines >= report.lines.len());
        assert_eq!(report.exit_code, Some(0));
        assert!(report.argv[0] == "-d");
    }
}
