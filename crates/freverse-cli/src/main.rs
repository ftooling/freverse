// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! `freverse` command line interface.
//!
//! Subcommands: `doctor`, `inspect`, `sections`, `imports`, `strings`,
//! `disasm`, `note`, `notes`, `targets`, `report`, `panel`, `mcp serve`.

use std::path::PathBuf;
use std::process::ExitCode;

use freverse_core::binary::{
    MAX_INPUT_BYTES, TargetKind, analyze_file, imports_exports_view, read_file_bounded,
    sections_view,
};
use freverse_core::external::{DisasmOptions, disasm_adapter, doctor_report};
use freverse_core::ledger::{
    Ledger, MAX_NOTE_LIMIT, NoteFilter, NoteInput, NoteKind, TargetFilter,
};
use freverse_core::panels::render_panel;
use freverse_core::report::{ReportFormat, export_report};
use freverse_core::strings::{extract_strings, parse_string_options};
use freverse_core::{InspectOutput, VERSION, write_file_nofollow};
use serde::Serialize;

const HELP: &str = "\
freverse: static-first binary analysis, symbol inspection, and bounded reverse engineering for fcode

USAGE:
    freverse <COMMAND> [OPTIONS]

COMMANDS:
    doctor                         Probe external tools honestly and show the static-only boundary
    inspect <path>                 Parse ELF/PE/Mach-O statically and record it in the ledger
    sections <path>                List sections with Shannon entropy and permission flags
    imports <path>                 List imports, exports, symbols and function candidates
    strings <path>                 Extract bounded ASCII/UTF-16LE strings with file offsets
    disasm <path>                  Run a bounded static disassembly adapter (objdump/radare2/rizin)
    note                           Record a note or hypothesis in the SQLite ledger
    notes                          List notes and hypotheses from the ledger
    targets                        List deduplicated targets, optionally filtered by target kind
    report                         Export a deterministic Markdown or JSON report
    panel --panel <id>             Print a declarative fcode UI panel snapshot
    mcp serve                      Run the native stdio MCP server

OPTIONS:
    --version, -V                  Print the version and exit
    -h, --help                     Print this help and exit

All analysis is static-only in M0. Artifacts are parsed as bytes and never executed;
dynamic execution, debugger attach and raw debugger commands fail closed.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
        print!("{HELP}");
        return ExitCode::SUCCESS;
    }
    if args[0] == "--version" || args[0] == "-V" {
        println!("freverse {VERSION}");
        return ExitCode::SUCCESS;
    }
    let rest = &args[1..];
    let result = match args[0].as_str() {
        "doctor" => cmd_doctor(rest),
        "inspect" => cmd_inspect(rest),
        "sections" => cmd_sections(rest),
        "imports" => cmd_imports(rest),
        "strings" => cmd_strings(rest),
        "disasm" => cmd_disasm(rest),
        "note" => cmd_note(rest),
        "notes" => cmd_notes(rest),
        "targets" => cmd_targets(rest),
        "report" => cmd_report(rest),
        "panel" => cmd_panel(rest),
        "mcp" => cmd_mcp(rest),
        other => Err(format!("unknown command `{other}`; try --help")),
    };
    match result {
        Ok(code) => code,
        Err(message) => {
            eprintln!("freverse: {message}");
            ExitCode::from(1)
        }
    }
}

fn default_ledger(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(path) = explicit {
        return path;
    }
    if let Some(path) = std::env::var_os("FREVERSE_LEDGER") {
        return PathBuf::from(path);
    }
    PathBuf::from(".freverse/ledger.sqlite")
}

fn print_json<T: Serialize>(value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|error| error.to_string())?;
    println!("{text}");
    Ok(())
}

fn parse_usize(flag: &str, value: &str) -> Result<usize, String> {
    value
        .parse::<usize>()
        .map_err(|_| format!("{flag} requires a non-negative integer, got `{value}`"))
}

fn value_after(args: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn single_positional(positionals: &[String], usage: &str) -> Result<PathBuf, String> {
    match positionals {
        [path] => Ok(PathBuf::from(path)),
        [] => Err(format!("missing artifact path; usage: {usage}")),
        _ => Err(format!("unexpected extra argument; usage: {usage}")),
    }
}

// ---------------------------------------------------------------------------
// doctor
// ---------------------------------------------------------------------------

fn cmd_doctor(args: &[String]) -> Result<ExitCode, String> {
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            "-h" | "--help" => {
                println!(
                    "USAGE: freverse doctor [--json]\n\nProbes external tools honestly and reports the static-only boundary."
                );
                return Ok(ExitCode::SUCCESS);
            }
            other => return Err(format!("unknown argument `{other}` for doctor")),
        }
    }
    let report = doctor_report();
    if json {
        print_json(&report)?;
        return Ok(ExitCode::SUCCESS);
    }
    println!("freverse {VERSION}");
    println!("static-only: yes (dynamic execution disabled)");
    println!("policy: {}", report.policy);
    println!("external tools:");
    for tool in &report.tools {
        if tool.available {
            let command = tool.command.as_deref().unwrap_or(&tool.tool);
            let version = tool.version.as_deref().unwrap_or("version unknown");
            let path = tool.path.as_deref().unwrap_or("-");
            println!(
                "  {:<9} available  {:<14} {:<18} {}",
                tool.tool, command, path, version
            );
        } else {
            println!("  {:<9} missing    {}", tool.tool, tool.note);
        }
    }
    println!(
        "disassembly adapters available: {}",
        if report.adapters.disassembly_available.is_empty() {
            "none".to_string()
        } else {
            report.adapters.disassembly_available.join(", ")
        }
    );
    println!(
        "Ghidra is probed only; headless decompilation is not enabled in M0 and missing tools never fabricate output."
    );
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// inspect
// ---------------------------------------------------------------------------

fn cmd_inspect(args: &[String]) -> Result<ExitCode, String> {
    let mut json = false;
    let mut no_ledger = false;
    let mut ledger_arg = None;
    let mut positionals = Vec::new();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--json" => json = true,
            "--no-ledger" => no_ledger = true,
            "--ledger" => {
                ledger_arg = Some(PathBuf::from(value_after(args, &mut index, "--ledger")?))
            }
            "-h" | "--help" => {
                println!(
                    "USAGE: freverse inspect <path> [--json] [--ledger <path>] [--no-ledger]\n\nStatically parses ELF/PE/Mach-O and records the target in .freverse/ledger.sqlite."
                );
                return Ok(ExitCode::SUCCESS);
            }
            value if value.starts_with('-') => {
                return Err(format!("unknown argument `{value}` for inspect"));
            }
            value => positionals.push(value.to_string()),
        }
        index += 1;
    }
    let path = single_positional(&positionals, "freverse inspect <path>")?;
    let report = analyze_file(&path).map_err(|error| error.to_string())?;
    let stamp = if no_ledger {
        None
    } else {
        let mut ledger =
            Ledger::open(&default_ledger(ledger_arg)).map_err(|error| error.to_string())?;
        let name = path.file_name().and_then(|value| value.to_str());
        let path_hint = path.to_string_lossy();
        Some(
            ledger
                .record_target(&report, name, Some(&path_hint))
                .map_err(|error| error.to_string())?,
        )
    };
    if json {
        let output = InspectOutput {
            report,
            ledger: stamp,
        };
        print_json(&output)?;
        return Ok(ExitCode::SUCCESS);
    }
    println!("path: {}", path.display());
    println!("mode: static-only (dynamic execution disabled)");
    println!("sha256: {}", report.sha256);
    println!("size: {} bytes", report.size);
    println!("target kind: {}", report.target_kind.as_str());
    println!(
        "format: {} ({}) arch {} {} endian",
        report.format, report.kind, report.arch, report.endianness
    );
    println!(
        "entry point: {}",
        report
            .entry_point
            .map(|address| format!("0x{address:x}"))
            .unwrap_or_else(|| "-".to_string())
    );
    println!(
        "sections: {} (packed/encrypted flagged: {})",
        report.sections.len(),
        report.high_entropy_sections.len()
    );
    println!(
        "imports: {} | exports: {} | symbols: {}",
        report.imports.len(),
        report.exports.len(),
        report.symbols.len()
    );
    println!("hardening: {}", report.mitigations.summary());
    println!(
        "packed suspected: {}",
        if report.packed_suspected { "yes" } else { "no" }
    );
    for indicator in &report.packing_indicators {
        println!("  - {indicator}");
    }
    if let Some(stamp) = stamp {
        println!(
            "ledger: recorded (analysis_count={}, functions_stored={}, created={})",
            stamp.analysis_count, stamp.functions_stored, stamp.created
        );
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// sections
// ---------------------------------------------------------------------------

fn cmd_sections(args: &[String]) -> Result<ExitCode, String> {
    let mut json = false;
    let mut limit = 500usize;
    let mut positionals = Vec::new();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--json" => json = true,
            "--limit" => {
                limit = parse_usize("--limit", &value_after(args, &mut index, "--limit")?)?
            }
            "-h" | "--help" => {
                println!("USAGE: freverse sections <path> [--json] [--limit <n>]");
                return Ok(ExitCode::SUCCESS);
            }
            value if value.starts_with('-') => {
                return Err(format!("unknown argument `{value}` for sections"));
            }
            value => positionals.push(value.to_string()),
        }
        index += 1;
    }
    let path = single_positional(&positionals, "freverse sections <path>")?;
    let report = analyze_file(&path).map_err(|error| error.to_string())?;
    let view = sections_view(&report, limit);
    if json {
        print_json(&view)?;
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "{} sections ({}, {}), showing {} (truncated={})",
        view.total, view.format, view.arch, view.returned, view.truncated
    );
    let headers = ["SECTION", "ADDRESS", "SIZE", "ENTROPY", "FLAGS"];
    println!(
        "{:<24} {:>12} {:>10} {:>8} {:<6} PACKED?",
        headers[0], headers[1], headers[2], headers[3], headers[4]
    );
    for section in &view.sections {
        let flags = format!(
            "{}{}",
            if section.executable { 'X' } else { '-' },
            if section.writable { 'W' } else { '-' }
        );
        println!(
            "{:<24} {:>12} {:>10} {:>8.2} {:<6} {}",
            section.name,
            format!("0x{:x}", section.address),
            section.size,
            section.entropy,
            flags,
            if section.packed_suspected {
                "yes"
            } else {
                "no"
            }
        );
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// imports
// ---------------------------------------------------------------------------

fn cmd_imports(args: &[String]) -> Result<ExitCode, String> {
    let mut json = false;
    let mut limit = 200usize;
    let mut positionals = Vec::new();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--json" => json = true,
            "--limit" => {
                limit = parse_usize("--limit", &value_after(args, &mut index, "--limit")?)?
            }
            "--symbols" | "--exports" | "--imports" => {}
            "-h" | "--help" => {
                println!("USAGE: freverse imports <path> [--json] [--limit <n>]");
                return Ok(ExitCode::SUCCESS);
            }
            value if value.starts_with('-') => {
                return Err(format!("unknown argument `{value}` for imports"));
            }
            value => positionals.push(value.to_string()),
        }
        index += 1;
    }
    let path = single_positional(&positionals, "freverse imports <path>")?;
    let report = analyze_file(&path).map_err(|error| error.to_string())?;
    let view = imports_exports_view(&report, limit);
    if json {
        print_json(&view)?;
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "{}: imports {} | exports {} | symbols {} (functions {}), limit {}",
        path.display(),
        view.totals.imports,
        view.totals.exports,
        view.totals.symbols,
        view.functions.len(),
        limit
    );
    println!(
        "imports (returned {}, truncated={}):",
        view.imports.len(),
        view.truncated.imports
    );
    for symbol in &view.imports {
        println!("  {:<28} {}", symbol.source, symbol.name);
    }
    println!(
        "exports (returned {}, truncated={}):",
        view.exports.len(),
        view.truncated.exports
    );
    for symbol in &view.exports {
        println!(
            "  {:<28} {:<16} {}",
            symbol.kind,
            symbol
                .address
                .map(|address| format!("0x{address:x}"))
                .unwrap_or_else(|| "-".to_string()),
            symbol.name
        );
    }
    println!(
        "symbols (returned {}, truncated={}):",
        view.symbols.len(),
        view.truncated.symbols
    );
    for symbol in &view.symbols {
        println!(
            "  {:<10} {:<8} {:<16} {}",
            symbol.kind,
            symbol.binding,
            symbol
                .address
                .map(|address| format!("0x{address:x}"))
                .unwrap_or_else(|| "-".to_string()),
            symbol.name
        );
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// strings
// ---------------------------------------------------------------------------

fn cmd_strings(args: &[String]) -> Result<ExitCode, String> {
    let mut json = false;
    let mut min_len = None;
    let mut encoding = None;
    let mut limit = None;
    let mut positionals = Vec::new();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--json" => json = true,
            "--min-len" => {
                min_len = Some(parse_usize(
                    "--min-len",
                    &value_after(args, &mut index, "--min-len")?,
                )?);
            }
            "--encoding" => encoding = Some(value_after(args, &mut index, "--encoding")?),
            "--limit" => {
                limit = Some(parse_usize(
                    "--limit",
                    &value_after(args, &mut index, "--limit")?,
                )?)
            }
            "-h" | "--help" => {
                println!(
                    "USAGE: freverse strings <path> [--json] [--min-len <n>] [--encoding ascii|utf16le|both] [--limit <n>]"
                );
                return Ok(ExitCode::SUCCESS);
            }
            value if value.starts_with('-') => {
                return Err(format!("unknown argument `{value}` for strings"));
            }
            value => positionals.push(value.to_string()),
        }
        index += 1;
    }
    let path = single_positional(&positionals, "freverse strings <path>")?;
    let options = parse_string_options(min_len, encoding.as_deref(), limit)?;
    let bytes = read_file_bounded(&path, MAX_INPUT_BYTES).map_err(|error| error.to_string())?;
    let report = extract_strings(&bytes, &options).map_err(|error| error.to_string())?;
    if json {
        print_json(&report)?;
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "{}: {} strings returned of {} found (min_len={}, encoding={}, truncated={})",
        path.display(),
        report.returned,
        report.total_found,
        report.min_len,
        report.encoding,
        report.truncated
    );
    for item in &report.strings {
        println!("{} [{}] {}", item.offset_hex, item.encoding, item.value);
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// disasm
// ---------------------------------------------------------------------------

fn cmd_disasm(args: &[String]) -> Result<ExitCode, String> {
    let mut json = false;
    let mut tool = "auto".to_string();
    let mut symbol = None;
    let mut max_instructions = 100usize;
    let mut positionals = Vec::new();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--json" => json = true,
            "--tool" => tool = value_after(args, &mut index, "--tool")?,
            "--symbol" => symbol = Some(value_after(args, &mut index, "--symbol")?),
            "--max-instructions" => {
                max_instructions = parse_usize(
                    "--max-instructions",
                    &value_after(args, &mut index, "--max-instructions")?,
                )?;
            }
            "-h" | "--help" => {
                println!(
                    "USAGE: freverse disasm <path> [--json] [--tool auto|objdump|radare2|rizin] [--symbol <name>] [--max-instructions <n>]"
                );
                return Ok(ExitCode::SUCCESS);
            }
            value if value.starts_with('-') => {
                return Err(format!("unknown argument `{value}` for disasm"));
            }
            value => positionals.push(value.to_string()),
        }
        index += 1;
    }
    let path = single_positional(&positionals, "freverse disasm <path>")?;
    let options = DisasmOptions {
        tool,
        symbol,
        max_instructions,
    };
    let report = disasm_adapter(&path, &options).map_err(|error| error.to_string())?;
    if json {
        print_json(&report)?;
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "tool: {} ({}) lines {}/{} truncated={} (static-only: artifact never executed)",
        report.tool,
        report.executable,
        report.lines.len(),
        report.total_lines,
        report.truncated
    );
    for line in &report.lines {
        println!("{line}");
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// note / notes
// ---------------------------------------------------------------------------

fn cmd_note(args: &[String]) -> Result<ExitCode, String> {
    let mut title = None;
    let mut body = None;
    let mut kind = "note".to_string();
    let mut sha256 = None;
    let mut confidence = None;
    let mut ledger_arg = None;
    let mut json = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--title" => title = Some(value_after(args, &mut index, "--title")?),
            "--body" => body = Some(value_after(args, &mut index, "--body")?),
            "--kind" => kind = value_after(args, &mut index, "--kind")?,
            "--sha256" => sha256 = Some(value_after(args, &mut index, "--sha256")?),
            "--confidence" => confidence = Some(value_after(args, &mut index, "--confidence")?),
            "--ledger" => {
                ledger_arg = Some(PathBuf::from(value_after(args, &mut index, "--ledger")?))
            }
            "--json" => json = true,
            "-h" | "--help" => {
                println!(
                    "USAGE: freverse note --title <title> --body <body> [--kind note|hypothesis] [--sha256 <hex>] [--confidence low|medium|high] [--ledger <path>] [--json]"
                );
                return Ok(ExitCode::SUCCESS);
            }
            other => return Err(format!("unknown argument `{other}` for note")),
        }
        index += 1;
    }
    let title = title.ok_or_else(|| "note requires --title".to_string())?;
    let body = body.ok_or_else(|| "note requires --body".to_string())?;
    let kind = NoteKind::parse(&kind)?;
    let mut ledger =
        Ledger::open(&default_ledger(ledger_arg)).map_err(|error| error.to_string())?;
    let entry = ledger
        .record_note(&NoteInput {
            kind,
            target_sha256: sha256,
            title,
            body,
            confidence,
            status: None,
        })
        .map_err(|error| error.to_string())?;
    if json {
        print_json(&entry)?;
    } else {
        println!(
            "recorded {} #{} ({}): {}",
            entry.kind.as_str(),
            entry.id,
            entry.created_at,
            entry.title
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_notes(args: &[String]) -> Result<ExitCode, String> {
    let mut json = false;
    let mut sha256 = None;
    let mut kind = "all".to_string();
    let mut limit = 100usize;
    let mut ledger_arg = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--json" => json = true,
            "--sha256" => sha256 = Some(value_after(args, &mut index, "--sha256")?),
            "--kind" => kind = value_after(args, &mut index, "--kind")?,
            "--limit" => {
                limit = parse_usize("--limit", &value_after(args, &mut index, "--limit")?)?
            }
            "--ledger" => {
                ledger_arg = Some(PathBuf::from(value_after(args, &mut index, "--ledger")?))
            }
            "-h" | "--help" => {
                println!(
                    "USAGE: freverse notes [--json] [--sha256 <hex>] [--kind all|note|hypothesis] [--limit <n>] [--ledger <path>]"
                );
                return Ok(ExitCode::SUCCESS);
            }
            other => return Err(format!("unknown argument `{other}` for notes")),
        }
        index += 1;
    }
    let kind = match kind.trim().to_ascii_lowercase().as_str() {
        "all" => None,
        "note" => Some(NoteKind::Note),
        "hypothesis" => Some(NoteKind::Hypothesis),
        other => {
            return Err(format!(
                "invalid kind `{other}` (expected all|note|hypothesis)"
            ));
        }
    };
    let ledger_path = default_ledger(ledger_arg);
    let entries = if ledger_path.exists() {
        let ledger = Ledger::open(&ledger_path).map_err(|error| error.to_string())?;
        ledger
            .list_notes(&NoteFilter {
                target_sha256: sha256,
                kind,
                limit: Some(limit),
            })
            .map_err(|error| error.to_string())?
    } else {
        Vec::new()
    };
    if json {
        let count = entries.len();
        print_json(&serde_json::json!({"entries": entries, "count": count}))?;
        return Ok(ExitCode::SUCCESS);
    }
    println!("{} entries", entries.len());
    for entry in &entries {
        let target = entry
            .target_sha256
            .as_deref()
            .map(|sha| format!("{}...", &sha[..12.min(sha.len())]))
            .unwrap_or_else(|| "general".to_string());
        let first_line = entry.body.lines().next().unwrap_or("").trim();
        println!(
            "{} [{}] {}: {} - {}",
            entry.created_at,
            entry.kind.as_str(),
            target,
            entry.title,
            first_line
        );
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// targets
// ---------------------------------------------------------------------------

fn cmd_targets(args: &[String]) -> Result<ExitCode, String> {
    let mut json = false;
    let mut kind = "all".to_string();
    let mut limit = 100usize;
    let mut ledger_arg = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--json" => json = true,
            "--kind" => kind = value_after(args, &mut index, "--kind")?,
            "--limit" => {
                limit = parse_usize("--limit", &value_after(args, &mut index, "--limit")?)?
            }
            "--ledger" => {
                ledger_arg = Some(PathBuf::from(value_after(args, &mut index, "--ledger")?))
            }
            "-h" | "--help" => {
                println!(
                    "USAGE: freverse targets [--kind all|native|web_bundle|wasm|android|ios|unknown] [--limit <n>] [--ledger <path>] [--json]"
                );
                return Ok(ExitCode::SUCCESS);
            }
            other => return Err(format!("unknown argument `{other}` for targets")),
        }
        index += 1;
    }
    if !(1..=MAX_NOTE_LIMIT).contains(&limit) {
        return Err(format!("limit {limit} is outside 1..={MAX_NOTE_LIMIT}"));
    }
    let target_kind = if kind.trim().eq_ignore_ascii_case("all") {
        None
    } else {
        Some(TargetKind::parse(&kind)?.as_str().to_string())
    };
    let ledger_path = default_ledger(ledger_arg);
    let targets = if ledger_path.exists() {
        let ledger = Ledger::open(&ledger_path).map_err(|error| error.to_string())?;
        ledger
            .list_targets(&TargetFilter {
                target_kind,
                limit: Some(limit),
            })
            .map_err(|error| error.to_string())?
    } else {
        Vec::new()
    };
    if json {
        let mut rows = Vec::with_capacity(targets.len());
        for target in targets {
            let metadata = target.metadata().map_err(|error| error.to_string())?;
            let mut value = serde_json::to_value(&target).map_err(|error| error.to_string())?;
            if let serde_json::Value::Object(ref mut object) = value {
                object.insert(
                    "metadata".to_string(),
                    serde_json::to_value(metadata).map_err(|error| error.to_string())?,
                );
            }
            rows.push(value);
        }
        let count = rows.len();
        print_json(&serde_json::json!({"targets": rows, "count": count}))?;
        return Ok(ExitCode::SUCCESS);
    }
    println!("{} targets", targets.len());
    for target in &targets {
        let short_sha = &target.sha256[..12.min(target.sha256.len())];
        println!(
            "{} [{}] {} ({}) analysis_count={} {}",
            short_sha,
            target.target_kind,
            target.display_name(),
            target.format,
            target.analysis_count,
            target.last_seen
        );
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// report
// ---------------------------------------------------------------------------

fn cmd_report(args: &[String]) -> Result<ExitCode, String> {
    let mut path_arg = None;
    let mut sha256 = None;
    let mut latest_arg = false;
    let mut format_arg = "markdown".to_string();
    let mut ledger_arg = None;
    let mut out_arg = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--path" => path_arg = Some(PathBuf::from(value_after(args, &mut index, "--path")?)),
            "--sha256" => sha256 = Some(value_after(args, &mut index, "--sha256")?),
            "--latest" => latest_arg = true,
            "--format" => format_arg = value_after(args, &mut index, "--format")?,
            "--ledger" => {
                ledger_arg = Some(PathBuf::from(value_after(args, &mut index, "--ledger")?))
            }
            "--out" => out_arg = Some(PathBuf::from(value_after(args, &mut index, "--out")?)),
            "-h" | "--help" => {
                println!(
                    "USAGE: freverse report [--path <binary> | --sha256 <hex> | --latest] [--format markdown|json] [--ledger <path>] [--out <file>]"
                );
                return Ok(ExitCode::SUCCESS);
            }
            other => return Err(format!("unknown argument `{other}` for report")),
        }
        index += 1;
    }
    let selector_count =
        usize::from(path_arg.is_some()) + usize::from(sha256.is_some()) + usize::from(latest_arg);
    if selector_count > 1 {
        return Err("report accepts at most one of --path, --sha256, or --latest".to_string());
    }
    let format = ReportFormat::parse(&format_arg)?;
    let mut ledger =
        Ledger::open(&default_ledger(ledger_arg)).map_err(|error| error.to_string())?;
    let target_sha = if let Some(path) = path_arg {
        let report = analyze_file(&path).map_err(|error| error.to_string())?;
        let name = path.file_name().and_then(|value| value.to_str());
        let path_hint = path.to_string_lossy();
        ledger
            .record_target(&report, name, Some(&path_hint))
            .map_err(|error| error.to_string())?;
        report.sha256
    } else if let Some(sha) = sha256 {
        sha
    } else {
        ledger
            .latest_target()
            .map_err(|error| error.to_string())?
            .ok_or_else(|| {
                "no analyzed targets in ledger; pass --path <binary> or run `freverse inspect` first"
                    .to_string()
            })?
            .sha256
    };
    let exported =
        export_report(&ledger, &target_sha, format).map_err(|error| error.to_string())?;
    if let Some(out) = out_arg {
        write_file_nofollow(&out, exported.content.as_bytes())
            .map_err(|error| format!("cannot write `{}`: {error}", out.display()))?;
        println!(
            "wrote {} ({} bytes, sha256 {})",
            out.display(),
            exported.bytes,
            exported.content_sha256
        );
    } else {
        print!("{}", exported.content);
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// panel
// ---------------------------------------------------------------------------

fn cmd_panel(args: &[String]) -> Result<ExitCode, String> {
    let mut panel = None;
    let mut ledger_arg = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--panel" => panel = Some(value_after(args, &mut index, "--panel")?),
            "--ledger" => {
                ledger_arg = Some(PathBuf::from(value_after(args, &mut index, "--ledger")?))
            }
            "-h" | "--help" => {
                println!(
                    "USAGE: freverse panel --panel <id> [--ledger <path>]\n\nPanels: binary_status, sections_entropy, findings_notes, reverse_actions"
                );
                return Ok(ExitCode::SUCCESS);
            }
            other => return Err(format!("unknown argument `{other}` for panel")),
        }
        index += 1;
    }
    let panel = panel.ok_or_else(|| "panel requires --panel <id>".to_string())?;
    let ledger_path = default_ledger(ledger_arg);
    let ledger = if ledger_path.exists() {
        Some(Ledger::open(&ledger_path).map_err(|error| error.to_string())?)
    } else {
        None
    };
    let snapshot = render_panel(ledger.as_ref(), &panel).map_err(|error| error.to_string())?;
    let encoded = snapshot
        .to_json_string_bounded()
        .map_err(|error| error.to_string())?;
    println!("{encoded}");
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------------------
// mcp serve
// ---------------------------------------------------------------------------

fn cmd_mcp(args: &[String]) -> Result<ExitCode, String> {
    let Some((first, rest)) = args.split_first() else {
        return Err("usage: freverse mcp serve [--workspace <path>] [--ledger <path>]".to_string());
    };
    if first == "-h" || first == "--help" {
        println!("USAGE: freverse mcp serve [--workspace <path>] [--ledger <path>]");
        return Ok(ExitCode::SUCCESS);
    }
    if first != "serve" {
        return Err(format!(
            "unknown mcp subcommand `{first}`; expected `serve`"
        ));
    }
    let mut workspace = None;
    let mut ledger = None;
    let mut index = 0;
    while index < rest.len() {
        match rest[index].as_str() {
            "--workspace" => {
                workspace = Some(PathBuf::from(value_after(rest, &mut index, "--workspace")?));
            }
            "--ledger" => {
                ledger = Some(PathBuf::from(value_after(rest, &mut index, "--ledger")?));
            }
            other => return Err(format!("unknown argument `{other}` for mcp serve")),
        }
        index += 1;
    }
    let server = freverse_mcp::FreverseMcpServer::from_paths(workspace, ledger)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("cannot start async runtime: {error}"))?;
    runtime
        .block_on(freverse_mcp::serve_stdio(server))
        .map_err(|error| error.to_string())?;
    Ok(ExitCode::SUCCESS)
}
