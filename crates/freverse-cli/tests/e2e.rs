// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! End-to-end verification for the real `freverse` and `freverse-mcp` binaries.
//!
//! The test copies the freshly compiled native `freverse` binary (ELF on
//! Linux, PE on Windows, Mach-O on macOS) into a temporary
//! workspace and exercises static binary inspection, sections/entropy, strings,
//! ledger notes and hypotheses, deterministic reports, all four panels, the
//! static-only boundary and real MCP stdio JSON-RPC calls.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

const SCHEMA_LOCK: &str = include_str!("../../../crates/freverse-mcp/schema-lock.json");

fn cli_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_freverse"))
}

fn mcp_binary() -> PathBuf {
    let file_name = format!("freverse-mcp{}", std::env::consts::EXE_SUFFIX);
    let current = std::env::current_exe().expect("current exe");
    for ancestor in current.ancestors() {
        let candidate = ancestor.join(&file_name);
        if candidate.is_file() {
            return candidate;
        }
    }
    let manifest_candidate = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/debug")
        .join(&file_name);
    assert!(
        manifest_candidate.is_file(),
        "freverse-mcp binary not found near {}; run `cargo build --workspace --bins`",
        current.display()
    );
    manifest_candidate
}

/// The object format the freshly compiled host binaries have on this platform.
fn native_format() -> &'static str {
    if cfg!(windows) {
        "pe32+"
    } else if cfg!(target_os = "macos") {
        "macho64"
    } else {
        "elf64"
    }
}

fn run_cli(args: &[&str], cwd: &Path, envs: &[(&str, &str)]) -> Output {
    let mut command = Command::new(cli_binary());
    command.args(args).current_dir(cwd);
    for (key, value) in envs {
        command.env(key, value);
    }
    command.output().expect("run freverse")
}

fn parse_json_stdout(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "invalid JSON stdout ({error}): {}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

struct McpClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout_rx: Receiver<String>,
    next_id: u64,
}

impl McpClient {
    fn start(workspace: &Path, ledger: &Path, envs: &[(&str, &str)]) -> Self {
        let mut command = Command::new(mcp_binary());
        command
            .arg("--workspace")
            .arg(workspace)
            .arg("--ledger")
            .arg(ledger)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for (key, value) in envs {
            command.env(key, value);
        }
        let mut child = command.spawn().expect("spawn freverse-mcp");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = child.stdout.take().expect("stdout");
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if tx.send(line.clone()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Self {
            child,
            stdin: Some(stdin),
            stdout_rx: rx,
            next_id: 0,
        }
    }

    fn send(&mut self, value: &Value) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        writeln!(stdin, "{value}").expect("write rpc");
        stdin.flush().expect("flush rpc");
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }));
        loop {
            let line = self
                .stdout_rx
                .recv_timeout(Duration::from_secs(30))
                .unwrap_or_else(|error| panic!("timed out waiting for MCP response {id}: {error}"));
            let value: Value = serde_json::from_str(line.trim())
                .unwrap_or_else(|error| panic!("invalid MCP frame ({error}): {line}"));
            if value.get("id") == Some(&json!(id)) {
                return value;
            }
        }
    }

    fn notify(&mut self, method: &str) {
        self.send(&json!({"jsonrpc": "2.0", "method": method}));
    }

    fn call(&mut self, name: &str, arguments: Value) -> (bool, Value) {
        let response = self.request("tools/call", json!({"name": name, "arguments": arguments}));
        let result = response
            .get("result")
            .unwrap_or_else(|| panic!("missing result for {name}: {response}"));
        let is_error = result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let structured = result
            .get("structuredContent")
            .cloned()
            .or_else(|| {
                result
                    .get("content")
                    .and_then(Value::as_array)
                    .and_then(|items| items.first())
                    .and_then(|item| item.get("text"))
                    .and_then(Value::as_str)
                    .and_then(|text| serde_json::from_str(text).ok())
            })
            .unwrap_or(Value::Null);
        (is_error, structured)
    }

    fn initialize(&mut self) -> Value {
        let init = self.request(
            "initialize",
            json!({
                "protocolVersion": "2026-07-28",
                "capabilities": {},
                "clientInfo": {"name": "freverse-e2e", "version": "0.1.0"}
            }),
        );
        self.notify("notifications/initialized");
        init
    }

    fn shutdown(mut self) {
        drop(self.stdin.take());
        for _ in 0..150 {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
    }
}

fn has_string(report: &Value, value: &str, encoding: &str) -> bool {
    report["strings"]
        .as_array()
        .expect("strings")
        .iter()
        .any(|item| item["value"] == value && item["encoding"] == encoding)
}

#[test]
fn targets_limit_validated_before_ledger_exists() {
    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("workspace");
    std::fs::create_dir_all(&workspace).expect("workspace");

    for limit in ["0", "1001"] {
        let output = run_cli(&["targets", "--limit", limit, "--json"], &workspace, &[]);
        assert!(!output.status.success(), "limit {limit} must fail");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("outside 1..=1000"),
            "unexpected error for limit {limit}: {stderr}"
        );
        assert!(!workspace.join(".freverse").exists());
    }

    let binary_name = "freverse-bin";
    std::fs::copy(cli_binary(), workspace.join(binary_name)).expect("copy freverse binary");
    let inspect = run_cli(&["inspect", binary_name, "--json"], &workspace, &[]);
    assert!(
        inspect.status.success(),
        "inspect failed: {}",
        String::from_utf8_lossy(&inspect.stderr)
    );
    assert!(workspace.join(".freverse").join("ledger.sqlite").is_file());

    for limit in ["0", "1001"] {
        let output = run_cli(&["targets", "--limit", limit, "--json"], &workspace, &[]);
        assert!(!output.status.success(), "limit {limit} must fail");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("outside 1..=1000"),
            "unexpected error for limit {limit}: {stderr}"
        );
    }
}

#[test]
fn freverse_cli_and_mcp_end_to_end() {
    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("workspace");
    std::fs::create_dir_all(&workspace).expect("workspace");
    std::fs::write(temp.path().join("outside.bin"), b"outside workspace").expect("outside");
    let binary_name = "freverse-bin";
    let binary_path = workspace.join(binary_name);
    std::fs::copy(cli_binary(), &binary_path).expect("copy freverse binary");
    let fixture_path = workspace.join("fixture.bin");
    let mut fixture = Vec::new();
    fixture.extend_from_slice(b"\0FREVERSE-ASCII-MARKER\0\0");
    for ch in "FREVERSE-UTF16-MARKER".bytes() {
        fixture.push(ch);
        fixture.push(0);
    }
    fixture.extend_from_slice(b"\0\0");
    std::fs::write(&fixture_path, &fixture).expect("fixture");

    // ---- version and doctor -------------------------------------------------
    let version = run_cli(&["--version"], &workspace, &[]);
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8_lossy(&version.stdout).trim(),
        "freverse 0.1.0"
    );

    let mcp_version = Command::new(mcp_binary())
        .arg("--version")
        .output()
        .expect("mcp version");
    assert!(mcp_version.status.success());
    assert!(String::from_utf8_lossy(&mcp_version.stdout).starts_with("freverse-mcp 0.1.0"));

    let schema_lock = Command::new(mcp_binary())
        .arg("--print-schema-lock")
        .output()
        .expect("schema lock");
    assert!(schema_lock.status.success());
    assert_eq!(
        String::from_utf8_lossy(&schema_lock.stdout).trim_end(),
        SCHEMA_LOCK.trim_end()
    );

    let doctor = parse_json_stdout(&run_cli(&["doctor", "--json"], &workspace, &[]));
    assert_eq!(doctor["static_only"], true);
    assert_eq!(doctor["dynamic_execution"]["enabled"], false);
    assert_eq!(doctor["dynamic_execution"]["status"], "disabled");
    assert_eq!(doctor["adapters"]["dynamic_enabled"], false);
    let tools = doctor["tools"].as_array().expect("tools");
    assert_eq!(tools.len(), 7);
    let tool_names: Vec<&str> = tools
        .iter()
        .filter_map(|tool| tool["tool"].as_str())
        .collect();
    assert_eq!(
        tool_names,
        vec![
            "objdump", "readelf", "nm", "strings", "radare2", "rizin", "ghidra"
        ]
    );
    for tool in tools {
        if tool["available"] == true {
            assert!(tool["path"].is_string(), "{tool}");
            assert!(tool["command"].is_string(), "{tool}");
        } else {
            assert!(
                tool["version"].is_null(),
                "missing tool fabricated a version: {tool}"
            );
            assert!(tool["path"].is_null(), "{tool}");
            assert!(
                tool["note"].as_str().expect("note").contains("not found")
                    || tool["note"]
                        .as_str()
                        .expect("note")
                        .contains("does not exist"),
                "{tool}"
            );
        }
    }
    let objdump_available = tools
        .iter()
        .find(|tool| tool["tool"] == "objdump")
        .is_some_and(|tool| tool["available"] == true);

    let doctor_human = run_cli(&["doctor"], &workspace, &[]);
    assert!(doctor_human.status.success());
    let doctor_text = String::from_utf8_lossy(&doctor_human.stdout);
    assert!(doctor_text.contains("static-only: yes"));
    assert!(doctor_text.contains("dynamic execution disabled"));

    // Empty PATH: every external tool is reported missing, no output invented.
    let missing = parse_json_stdout(&run_cli(
        &["doctor", "--json"],
        &workspace,
        &[("PATH", "/nonexistent-freverse-path")],
    ));
    let missing_tools = missing["tools"].as_array().expect("tools");
    assert!(missing_tools.iter().all(|tool| tool["available"] == false));
    assert!(missing_tools.iter().all(|tool| tool["version"].is_null()));

    // ---- inspect, sections, imports, strings --------------------------------
    let inspect = parse_json_stdout(&run_cli(
        &["inspect", binary_name, "--json"],
        &workspace,
        &[],
    ));
    let target_sha = inspect["sha256"].as_str().expect("sha256").to_string();
    assert_eq!(target_sha.len(), 64);
    assert!(target_sha.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(inspect["schema_version"], 2);
    assert_eq!(inspect["target_kind"], "native");
    assert_eq!(inspect["target_metadata"]["target_kind"], "native");
    assert_eq!(inspect["provenance"]["tool"], "freverse");
    assert_eq!(inspect["provenance"]["adapter"], "freverse-core");
    assert_eq!(inspect["format"], native_format());
    // The analyzer normalizes the host architecture to the same names Rust
    // itself uses, so Apple Silicon reports "aarch64", not "x86_64".
    assert_eq!(inspect["arch"], std::env::consts::ARCH);
    assert_eq!(inspect["endianness"], "little");
    assert!(inspect["size"].as_u64().expect("size") > 0);
    assert!(inspect["entry_point"].is_number());
    assert!(
        inspect["sections"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
    );
    assert!(
        inspect["imports"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
    );
    assert!(inspect["mitigations"]["nx"]["status"].is_string());
    assert!(inspect["mitigations"]["pie_aslr"]["status"].is_string());
    assert!(inspect["mitigations"]["relro"]["status"].is_string());
    assert!(inspect["mitigations"]["stack_canary"]["status"].is_string());
    assert_eq!(inspect["ledger"]["created"], true);
    assert_eq!(inspect["ledger"]["analysis_count"], 1);
    assert!(
        inspect["ledger"]["functions_stored"]
            .as_u64()
            .expect("stored")
            > 0
    );
    let ledger_path = workspace.join(".freverse").join("ledger.sqlite");
    assert!(ledger_path.is_file(), "ledger sqlite created");

    let inspect_again = parse_json_stdout(&run_cli(
        &["inspect", binary_name, "--json"],
        &workspace,
        &[],
    ));
    assert_eq!(inspect_again["ledger"]["created"], false);
    assert_eq!(inspect_again["ledger"]["analysis_count"], 2);

    let inspect_human = run_cli(&["inspect", binary_name], &workspace, &[]);
    assert!(inspect_human.status.success());
    let inspect_human_text = String::from_utf8_lossy(&inspect_human.stdout);
    assert!(inspect_human_text.contains("hardening:"));
    assert!(inspect_human_text.contains("static-only"));
    assert!(inspect_human_text.contains("target kind: native"));
    // The human inspect above was analysis 3; the MCP inspect below is analysis 4.

    let native_targets = parse_json_stdout(&run_cli(
        &["targets", "--kind", "native", "--json"],
        &workspace,
        &[],
    ));
    assert_eq!(native_targets["count"], 1);
    assert_eq!(native_targets["targets"][0]["sha256"], target_sha.as_str());
    assert_eq!(native_targets["targets"][0]["target_kind"], "native");
    assert_eq!(
        native_targets["targets"][0]["metadata"]["target_kind"],
        "native"
    );
    let wasm_targets = parse_json_stdout(&run_cli(
        &["targets", "--kind", "wasm", "--json"],
        &workspace,
        &[],
    ));
    assert_eq!(wasm_targets["count"], 0);
    assert!(
        wasm_targets["targets"]
            .as_array()
            .expect("targets")
            .is_empty()
    );
    let targets_human = run_cli(&["targets", "--kind", "native"], &workspace, &[]);
    assert!(targets_human.status.success());
    let targets_text = String::from_utf8_lossy(&targets_human.stdout);
    assert!(targets_text.contains("1 targets"));
    assert!(targets_text.contains("[native]"));

    let sections = parse_json_stdout(&run_cli(
        &["sections", binary_name, "--json", "--limit", "3"],
        &workspace,
        &[],
    ));
    assert_eq!(sections["sha256"], target_sha.as_str());
    assert_eq!(sections["returned"], 3);
    assert!(sections["total"].as_u64().expect("total") > 3);
    assert_eq!(sections["truncated"], true);
    assert_eq!(sections["sections"].as_array().expect("sections").len(), 3);
    assert!(sections["sections"][0]["entropy"].is_number());

    let imports = parse_json_stdout(&run_cli(
        &["imports", binary_name, "--json", "--limit", "4"],
        &workspace,
        &[],
    ));
    assert_eq!(imports["sha256"], target_sha.as_str());
    assert!(imports["totals"]["imports"].as_u64().expect("imports") > 0);
    assert_eq!(imports["imports"].as_array().expect("imports").len(), 4);
    assert_eq!(imports["truncated"]["imports"], true);
    // `functions` holds functions the file defines. A Rust executable exposes
    // those through local symbol tables on ELF only; on PE the reliable
    // inventory is the import table with its known system DLLs.
    if native_format() == "elf64" {
        assert!(
            imports["functions"]
                .as_array()
                .is_some_and(|rows| !rows.is_empty())
        );
    }
    if native_format() == "pe32+" {
        let all_imports = parse_json_stdout(&run_cli(
            &["imports", binary_name, "--json", "--limit", "2000"],
            &workspace,
            &[],
        ));
        let rows = all_imports["imports"].as_array().expect("imports");
        assert!(!rows.is_empty(), "a PE executable imports system DLLs");
        assert!(
            rows.iter().any(|row| row["library"]
                .as_str()
                .is_some_and(|dll| dll.eq_ignore_ascii_case("kernel32.dll"))),
            "PE imports must include kernel32.dll"
        );
    }

    let strings = parse_json_stdout(&run_cli(
        &[
            "strings",
            binary_name,
            "--json",
            "--min-len",
            "6",
            "--encoding",
            "ascii",
            "--limit",
            "25",
        ],
        &workspace,
        &[],
    ));
    assert_eq!(strings["sha256"], target_sha.as_str());
    assert_eq!(strings["encoding"], "ascii");
    assert_eq!(strings["min_len"], 6);
    assert_eq!(strings["limit"], 25);
    assert!(strings["returned"].as_u64().expect("returned") <= 25);
    assert!(strings["returned"].as_u64().expect("returned") >= 1);
    assert!(
        strings["total_found"].as_u64().expect("total")
            >= strings["returned"].as_u64().expect("returned")
    );
    assert_eq!(
        strings["strings"].as_array().expect("strings").len(),
        strings["returned"].as_u64().expect("returned") as usize
    );

    let fixture_strings = parse_json_stdout(&run_cli(
        &[
            "strings",
            "fixture.bin",
            "--json",
            "--min-len",
            "6",
            "--encoding",
            "both",
            "--limit",
            "50",
        ],
        &workspace,
        &[],
    ));
    assert!(has_string(
        &fixture_strings,
        "FREVERSE-ASCII-MARKER",
        "ascii"
    ));
    assert!(has_string(
        &fixture_strings,
        "FREVERSE-UTF16-MARKER",
        "utf16le"
    ));
    let offsets: Vec<u64> = fixture_strings["strings"]
        .as_array()
        .expect("strings")
        .iter()
        .filter_map(|item| item["offset"].as_u64())
        .collect();
    let mut sorted = offsets.clone();
    sorted.sort_unstable();
    assert_eq!(offsets, sorted);

    // ---- disasm adapter honesty --------------------------------------------
    if objdump_available {
        let disasm = parse_json_stdout(&run_cli(
            &["disasm", binary_name, "--json", "--max-instructions", "5"],
            &workspace,
            &[],
        ));
        assert_eq!(disasm["static_only"], true);
        assert_eq!(disasm["tool"], "objdump");
        assert_eq!(disasm["exit_code"], 0);
        assert!(!disasm["lines"].as_array().expect("lines").is_empty());
        assert!(disasm["lines"].as_array().expect("lines").len() <= 5);
        assert_eq!(disasm["truncated"], true);
    }
    let missing_disasm = run_cli(
        &["disasm", binary_name, "--json"],
        &workspace,
        &[("PATH", "/nonexistent-freverse-path")],
    );
    assert!(!missing_disasm.status.success());
    let missing_disasm_stderr = String::from_utf8_lossy(&missing_disasm.stderr);
    assert!(
        missing_disasm_stderr.contains("not available"),
        "{missing_disasm_stderr}"
    );
    assert!(
        missing_disasm_stderr.contains("tried"),
        "{missing_disasm_stderr}"
    );
    assert!(
        missing_disasm.stdout.is_empty(),
        "must not fabricate disassembly"
    );

    // ---- notes and hypotheses ----------------------------------------------
    let note = parse_json_stdout(&run_cli(
        &[
            "note",
            "--title",
            "Entry wrapper",
            "--body",
            "Entry reaches runtime init before user code",
            "--sha256",
            &target_sha,
            "--kind",
            "note",
            "--json",
        ],
        &workspace,
        &[],
    ));
    assert_eq!(note["kind"], "note");
    assert!(note["confidence"].is_null());
    assert_eq!(note["target_sha256"], target_sha.as_str());
    let hypothesis = parse_json_stdout(&run_cli(
        &[
            "note",
            "--title",
            "Static linking hypothesis",
            "--body",
            "Repeated allocator strings suggest a bundled runtime",
            "--sha256",
            &target_sha,
            "--kind",
            "hypothesis",
            "--confidence",
            "high",
            "--json",
        ],
        &workspace,
        &[],
    ));
    assert_eq!(hypothesis["kind"], "hypothesis");
    assert_eq!(hypothesis["confidence"], "high");
    assert_eq!(hypothesis["status"], "open");

    let notes = parse_json_stdout(&run_cli(&["notes", "--json"], &workspace, &[]));
    assert_eq!(notes["count"], 2);
    assert_eq!(notes["entries"].as_array().expect("entries").len(), 2);
    let filtered = parse_json_stdout(&run_cli(
        &[
            "notes",
            "--json",
            "--kind",
            "hypothesis",
            "--sha256",
            &target_sha,
        ],
        &workspace,
        &[],
    ));
    assert_eq!(filtered["count"], 1);
    assert_eq!(filtered["entries"][0]["title"], "Static linking hypothesis");
    let bad_note = run_cli(
        &[
            "note",
            "--title",
            "x",
            "--body",
            "y",
            "--sha256",
            "not-a-sha",
        ],
        &workspace,
        &[],
    );
    assert!(!bad_note.status.success());

    // ---- deterministic reports ---------------------------------------------
    let report_one = run_cli(
        &["report", "--sha256", &target_sha, "--format", "markdown"],
        &workspace,
        &[],
    );
    let report_two = run_cli(
        &["report", "--sha256", &target_sha, "--format", "markdown"],
        &workspace,
        &[],
    );
    assert!(
        report_one.status.success(),
        "{}",
        String::from_utf8_lossy(&report_one.stderr)
    );
    assert_eq!(report_one.stdout, report_two.stdout);
    let markdown = String::from_utf8(report_one.stdout).expect("utf8");
    assert!(markdown.contains("Static-only analysis"));
    assert!(markdown.contains(&target_sha));
    assert!(markdown.contains("Target kind: native"));
    assert!(markdown.contains("## Mitigations"));
    assert!(markdown.contains("Entry wrapper"));
    assert!(markdown.contains("Static linking hypothesis"));
    assert!(!markdown.contains('\u{2014}'));

    let report_file = workspace.join("report.md");
    let report_out = run_cli(
        &[
            "report",
            "--sha256",
            &target_sha,
            "--format",
            "markdown",
            "--out",
            report_file.to_str().expect("utf8"),
        ],
        &workspace,
        &[],
    );
    assert!(report_out.status.success());
    assert!(report_file.is_file());
    assert_eq!(
        std::fs::read_to_string(&report_file).expect("report"),
        markdown
    );

    let report_json = parse_json_stdout(&run_cli(
        &["report", "--sha256", &target_sha, "--format", "json"],
        &workspace,
        &[],
    ));
    assert_eq!(report_json["schema_version"], 1);
    assert_eq!(report_json["generator"], "freverse");
    assert_eq!(report_json["static_only"], true);
    assert_eq!(report_json["target"]["sha256"], target_sha.as_str());
    assert_eq!(report_json["target"]["target_kind"], "native");
    assert_eq!(
        report_json["target"]["target_metadata"]["target_kind"],
        "native"
    );
    assert_eq!(report_json["provenance"]["tool"], "freverse");
    assert_eq!(report_json["notes"].as_array().expect("notes").len(), 1);
    assert_eq!(report_json["hypotheses"].as_array().expect("hyps").len(), 1);
    assert!(
        !report_json["sections"]
            .as_array()
            .expect("sections")
            .is_empty()
    );

    let missing_target = run_cli(&["report", "--sha256", &"0".repeat(64)], &workspace, &[]);
    assert!(!missing_target.status.success());
    assert!(String::from_utf8_lossy(&missing_target.stderr).contains("not recorded"));

    // ---- declarative panels -------------------------------------------------
    let binary_status = parse_json_stdout(&run_cli(
        &["panel", "--panel", "binary_status"],
        &workspace,
        &[],
    ));
    assert_eq!(binary_status["schema_version"], 1);
    assert_eq!(binary_status["kind"], "status_ledger");
    assert!(
        binary_status["badge"]["label"]
            .as_str()
            .expect("badge")
            .contains(binary_name)
    );
    assert!(
        binary_status["items"]
            .as_array()
            .expect("items")
            .iter()
            .any(|item| item["label"] == "Hardening")
    );
    let sections_panel = parse_json_stdout(&run_cli(
        &["panel", "--panel", "sections_entropy"],
        &workspace,
        &[],
    ));
    assert_eq!(sections_panel["kind"], "table");
    assert!(!sections_panel["rows"].as_array().expect("rows").is_empty());
    let notes_panel = parse_json_stdout(&run_cli(
        &["panel", "--panel", "findings_notes"],
        &workspace,
        &[],
    ));
    assert_eq!(notes_panel["kind"], "table");
    assert_eq!(notes_panel["rows"].as_array().expect("rows").len(), 2);
    let actions_panel = parse_json_stdout(&run_cli(
        &["panel", "--panel", "reverse_actions"],
        &workspace,
        &[],
    ));
    assert_eq!(actions_panel["kind"], "action_bar");
    let action_commands: Vec<&str> = actions_panel["actions"]
        .as_array()
        .expect("actions")
        .iter()
        .filter_map(|action| action["command"].as_str())
        .collect();
    assert_eq!(
        action_commands,
        vec!["export-report", "doctor", "list-notes"]
    );

    let fresh = temp.path().join("fresh");
    std::fs::create_dir_all(&fresh).expect("fresh");
    let empty_panel = parse_json_stdout(&run_cli(
        &["panel", "--panel", "binary_status"],
        &fresh,
        &[],
    ));
    assert_eq!(empty_panel["badge"]["label"], "Binary: none");
    assert!(
        !fresh.join(".freverse").exists(),
        "panel rendering must not create a ledger"
    );

    // ---- real MCP stdio JSON-RPC session -----------------------------------
    let mcp_ledger = workspace.join(".freverse").join("ledger.sqlite");
    let mut rpc = McpClient::start(&workspace, &mcp_ledger, &[]);
    let init = rpc.initialize();
    assert_eq!(
        init["result"]["serverInfo"]["name"], "freverse-mcp",
        "{init}"
    );
    let tools_response = rpc.request("tools/list", json!({}));
    let listed_tools: Vec<&str> = tools_response["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert_eq!(
        listed_tools,
        vec![
            "reverse_doctor",
            "inspect_binary",
            "list_sections",
            "list_imports_exports",
            "extract_strings",
            "disasm_adapter",
            "ledger_record_note",
            "ledger_list_notes",
            "ledger_list_targets",
            "export_report",
            "panel_snapshot",
        ]
    );
    assert!(
        !listed_tools.iter().any(|name| name.contains("execute")
            || name.contains("run")
            || name.contains("dynamic")),
        "M0 must not expose dynamic execution tools"
    );

    let (is_error, doctor_mcp) = rpc.call("reverse_doctor", json!({}));
    assert!(!is_error, "{doctor_mcp}");
    assert_eq!(doctor_mcp["static_only"], true);
    assert_eq!(doctor_mcp["dynamic_execution"]["enabled"], false);
    assert_eq!(doctor_mcp["tools"].as_array().expect("tools").len(), 7);

    let (is_error, inspected) = rpc.call("inspect_binary", json!({"path": binary_name}));
    assert!(!is_error, "{inspected}");
    assert_eq!(inspected["schema_version"], 2);
    assert_eq!(inspected["target_kind"], "native");
    assert_eq!(inspected["format"], native_format());
    assert_eq!(inspected["sha256"], target_sha.as_str());
    assert_eq!(inspected["ledger"]["analysis_count"], 4);
    assert_eq!(inspected["ledger"]["created"], false);

    let (is_error, section_list) =
        rpc.call("list_sections", json!({"path": binary_name, "limit": 2}));
    assert!(!is_error, "{section_list}");
    assert_eq!(section_list["returned"], 2);
    assert_eq!(
        section_list["sections"].as_array().expect("sections").len(),
        2
    );

    let (is_error, imports_view) = rpc.call("list_imports_exports", json!({"path": binary_name}));
    assert!(!is_error, "{imports_view}");
    assert!(imports_view["totals"]["imports"].as_u64().expect("imports") > 0);
    // Same rule as the CLI view above: defined functions are exposed via
    // local symbols on ELF only; PE answers with imports and known DLLs.
    if native_format() == "elf64" {
        assert!(
            imports_view["functions"]
                .as_array()
                .is_some_and(|rows| !rows.is_empty())
        );
    }
    if native_format() == "pe32+" {
        let (is_error, all_imports) = rpc.call(
            "list_imports_exports",
            json!({"path": binary_name, "limit": 2000}),
        );
        assert!(!is_error, "{all_imports}");
        let rows = all_imports["imports"].as_array().expect("imports");
        assert!(!rows.is_empty(), "a PE executable imports system DLLs");
        assert!(
            rows.iter().any(|row| row["library"]
                .as_str()
                .is_some_and(|dll| dll.eq_ignore_ascii_case("kernel32.dll"))),
            "PE imports must include kernel32.dll"
        );
    }

    let (is_error, mcp_strings) = rpc.call(
        "extract_strings",
        json!({"path": "fixture.bin", "min_len": 6, "encoding": "both", "limit": 50}),
    );
    assert!(!is_error, "{mcp_strings}");
    assert!(has_string(&mcp_strings, "FREVERSE-ASCII-MARKER", "ascii"));
    assert!(has_string(&mcp_strings, "FREVERSE-UTF16-MARKER", "utf16le"));

    let (is_error, recorded_hypothesis) = rpc.call(
        "ledger_record_note",
        json!({
            "kind": "hypothesis",
            "title": "MCP hypothesis",
            "body": "Recorded over MCP stdio",
            "sha256": target_sha.as_str(),
            "confidence": "medium"
        }),
    );
    assert!(!is_error, "{recorded_hypothesis}");
    assert_eq!(recorded_hypothesis["kind"], "hypothesis");
    assert_eq!(recorded_hypothesis["confidence"], "medium");
    let (is_error, listed_hypotheses) = rpc.call(
        "ledger_list_notes",
        json!({"sha256": target_sha.as_str(), "kind": "hypothesis"}),
    );
    assert!(!is_error, "{listed_hypotheses}");
    assert_eq!(listed_hypotheses["count"], 2);
    let (is_error, all_notes) = rpc.call("ledger_list_notes", json!({}));
    assert!(!is_error, "{all_notes}");
    assert_eq!(all_notes["count"], 3);
    let (is_error, listed_targets) = rpc.call("ledger_list_targets", json!({"kind": "native"}));
    assert!(!is_error, "{listed_targets}");
    assert_eq!(listed_targets["count"], 1);
    assert_eq!(listed_targets["targets"][0]["sha256"], target_sha.as_str());
    assert_eq!(listed_targets["targets"][0]["target_kind"], "native");
    assert_eq!(
        listed_targets["targets"][0]["metadata"]["target_kind"],
        "native"
    );
    let (is_error, empty_targets) = rpc.call("ledger_list_targets", json!({"kind": "ios"}));
    assert!(!is_error, "{empty_targets}");
    assert_eq!(empty_targets["count"], 0);
    let (is_error, bad_kind) = rpc.call("ledger_list_targets", json!({"kind": "firmware"}));
    assert!(is_error, "{bad_kind}");
    assert_eq!(bad_kind["error"]["code"], "invalid_arguments");

    let (is_error, exported) = rpc.call(
        "export_report",
        json!({
            "sha256": target_sha.as_str(),
            "format": "markdown",
            "out": "reports/mcp-report.md"
        }),
    );
    assert!(!is_error, "{exported}");
    assert_eq!(exported["format"], "markdown");
    assert_eq!(exported["target_sha256"], target_sha.as_str());
    assert_eq!(exported["out"], "reports/mcp-report.md");
    let written = workspace.join("reports").join("mcp-report.md");
    assert_eq!(
        std::fs::read_to_string(&written).expect("mcp report"),
        exported["content"].as_str().expect("content")
    );
    assert!(
        exported["content"]
            .as_str()
            .expect("content")
            .contains("MCP hypothesis")
    );

    let (is_error, escape) = rpc.call(
        "export_report",
        json!({"sha256": target_sha.as_str(), "format": "markdown", "out": "../escape.md"}),
    );
    assert!(is_error, "{escape}");
    assert_eq!(
        escape["error"]["code"], "path_outside_workspace",
        "{escape}"
    );

    #[cfg(unix)]
    {
        let outside_target = temp.path().join("outside-report.md");
        std::fs::write(&outside_target, "untouched").expect("outside");
        std::fs::create_dir_all(workspace.join("reports")).expect("reports");
        std::os::unix::fs::symlink(&outside_target, workspace.join("reports/link.md"))
            .expect("symlink");
        let (is_error, symlink_escape) = rpc.call(
            "export_report",
            json!({"sha256": target_sha.as_str(), "format": "markdown", "out": "reports/link.md"}),
        );
        assert!(is_error, "{symlink_escape}");
        assert_eq!(symlink_escape["error"]["code"], "path_outside_workspace");
        assert_eq!(
            std::fs::read_to_string(&outside_target).expect("outside read"),
            "untouched"
        );
    }

    #[cfg(windows)]
    {
        // A directory junction (`mklink /J`, no privileges needed) resolves
        // outside the workspace without being a symbolic link, so the
        // per-directory containment check must reject the escape.
        let outside_dir = temp.path().join("outside-junction");
        std::fs::create_dir_all(&outside_dir).expect("outside dir");
        let outside_target = outside_dir.join("outside-report.md");
        std::fs::write(&outside_target, "untouched").expect("outside");
        let junction = workspace.join("junction");
        let linked = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&outside_dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("mklink /J");
        assert!(linked.success(), "directory junction must be created");
        let (is_error, junction_escape) = rpc.call(
            "export_report",
            json!({"sha256": target_sha.as_str(), "format": "markdown", "out": "junction/outside-report.md"}),
        );
        assert!(is_error, "{junction_escape}");
        assert_eq!(junction_escape["error"]["code"], "path_outside_workspace");
        assert_eq!(
            std::fs::read_to_string(&outside_target).expect("outside read"),
            "untouched"
        );
    }

    let (is_error, outside) = rpc.call(
        "inspect_binary",
        json!({"path": mcp_binary().to_string_lossy()}),
    );
    assert!(is_error, "{outside}");
    assert_eq!(
        outside["error"]["code"], "path_outside_workspace",
        "{outside}"
    );
    let (is_error, traversal) = rpc.call("inspect_binary", json!({"path": "../outside.bin"}));
    assert!(is_error, "{traversal}");
    assert_eq!(
        traversal["error"]["code"], "path_outside_workspace",
        "{traversal}"
    );
    let (is_error, unknown_arg) = rpc.call("reverse_doctor", json!({"unexpected": true}));
    assert!(is_error, "{unknown_arg}");
    assert_eq!(
        unknown_arg["error"]["code"], "invalid_arguments",
        "{unknown_arg}"
    );

    if objdump_available {
        let (is_error, disasm_mcp) = rpc.call(
            "disasm_adapter",
            json!({"path": binary_name, "max_instructions": 3}),
        );
        assert!(!is_error, "{disasm_mcp}");
        assert_eq!(disasm_mcp["static_only"], true);
        assert_eq!(disasm_mcp["tool"], "objdump");
        assert!(disasm_mcp["lines"].as_array().expect("lines").len() <= 3);
        assert!(disasm_mcp["truncated"] == true);
    } else {
        let (is_error, disasm_missing) = rpc.call("disasm_adapter", json!({"path": binary_name}));
        assert!(is_error, "{disasm_missing}");
        assert_eq!(disasm_missing["error"]["code"], "tool_unavailable");
    }
    let (is_error, ghidra) = rpc.call(
        "disasm_adapter",
        json!({"path": binary_name, "tool": "ghidra"}),
    );
    assert!(is_error, "{ghidra}");
    assert_eq!(ghidra["error"]["code"], "invalid_arguments");

    for (panel, kind) in [
        ("binary_status", "status_ledger"),
        ("sections_entropy", "table"),
        ("findings_notes", "table"),
        ("reverse_actions", "action_bar"),
    ] {
        let (is_error, snapshot) = rpc.call("panel_snapshot", json!({"panel": panel}));
        assert!(!is_error, "{panel}: {snapshot}");
        assert_eq!(snapshot["schema_version"], 1, "{panel}");
        assert_eq!(snapshot["kind"], kind, "{panel}");
        if panel == "binary_status" {
            assert!(
                snapshot["badge"]["label"]
                    .as_str()
                    .expect("badge")
                    .contains(binary_name)
            );
        }
    }
    let (is_error, unknown_panel) = rpc.call("panel_snapshot", json!({"panel": "nope"}));
    assert!(is_error, "{unknown_panel}");
    assert_eq!(
        unknown_panel["error"]["code"], "unknown_panel",
        "{unknown_panel}"
    );
    rpc.shutdown();

    // ---- MCP with an empty PATH: structured tool_unavailable ---------------
    let mut missing_rpc = McpClient::start(
        &workspace,
        &workspace.join(".freverse").join("missing-tools.sqlite"),
        &[("PATH", "/nonexistent-freverse-path")],
    );
    let init = missing_rpc.initialize();
    assert_eq!(init["result"]["serverInfo"]["name"], "freverse-mcp");
    let (is_error, missing_doctor) = missing_rpc.call("reverse_doctor", json!({}));
    assert!(!is_error, "{missing_doctor}");
    assert!(
        missing_doctor["tools"]
            .as_array()
            .expect("tools")
            .iter()
            .all(|tool| tool["available"] == false)
    );
    let (is_error, missing_adapter) =
        missing_rpc.call("disasm_adapter", json!({"path": binary_name}));
    assert!(is_error, "{missing_adapter}");
    assert_eq!(
        missing_adapter["error"]["code"], "tool_unavailable",
        "{missing_adapter}"
    );
    assert_eq!(
        missing_adapter["error"]["details"]["tried"]
            .as_array()
            .expect("tried")
            .len(),
        4
    );
    missing_rpc.shutdown();
}
