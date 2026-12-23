// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! `freverse-mcp` stdio entry point.
//!
//! Protocol traffic uses stdout; diagnostics go to stderr so JSON-RPC frames
//! are never corrupted.

use std::path::PathBuf;

use freverse_core::ledger::Ledger;
use freverse_core::panels::render_panel;
use freverse_mcp::{
    FreverseMcpServer, SERVER_NAME, SERVER_VERSION, ServerContext, render_lock, serve_stdio,
    tool_specs,
};

const HELP: &str = "\
freverse-mcp: native stdio MCP server for the freverse vertical

USAGE:
    freverse-mcp [OPTIONS]

OPTIONS:
    --workspace <PATH>     Workspace root for artifact paths (default: cwd or FREVERSE_WORKSPACE)
    --ledger <PATH>        Evidence ledger SQLite path (default: <workspace>/.freverse/ledger.sqlite or FREVERSE_LEDGER)
    --print-schema-lock    Print the SHA-256 tool schema lock and exit
    --print-panel <ID>     Print one panel snapshot as JSON and exit
    --version              Print the version and exit
    -h, --help             Print this help and exit
";

#[derive(Default)]
struct Options {
    workspace: Option<PathBuf>,
    ledger: Option<PathBuf>,
    print_panel: Option<String>,
}

fn parse_args() -> Result<Option<Options>, String> {
    let mut args = std::env::args().skip(1);
    let mut options = Options::default();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--workspace" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--workspace requires a path".to_string())?;
                options.workspace = Some(PathBuf::from(value));
            }
            "--ledger" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--ledger requires a path".to_string())?;
                options.ledger = Some(PathBuf::from(value));
            }
            "--print-panel" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--print-panel requires a panel id".to_string())?;
                options.print_panel = Some(value);
            }
            "--print-schema-lock" => {
                print!("{}", render_lock(&tool_specs()));
                return Ok(None);
            }
            "--version" => {
                println!("{SERVER_NAME} {SERVER_VERSION}");
                return Ok(None);
            }
            "-h" | "--help" => {
                print!("{HELP}");
                return Ok(None);
            }
            other => return Err(format!("unknown argument `{other}`; try --help")),
        }
    }
    if options.workspace.is_none() {
        options.workspace = std::env::var_os("FREVERSE_WORKSPACE").map(PathBuf::from);
    }
    if options.ledger.is_none() {
        options.ledger = std::env::var_os("FREVERSE_LEDGER").map(PathBuf::from);
    }
    Ok(Some(options))
}

fn run_print_panel(options: &Options, panel: &str) -> Result<std::process::ExitCode, String> {
    let context = ServerContext::new(options.workspace.clone(), options.ledger.clone())?;
    freverse_mcp::tools::validate_registry()?;
    let ledger = if context.ledger_path.exists() {
        Some(Ledger::open(&context.ledger_path).map_err(|error| error.to_string())?)
    } else {
        None
    };
    let snapshot = render_panel(ledger.as_ref(), panel).map_err(|error| error.to_string())?;
    let encoded = snapshot
        .to_json_string_bounded()
        .map_err(|error| error.to_string())?;
    println!("{encoded}");
    Ok(std::process::ExitCode::SUCCESS)
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let options = match parse_args() {
        Ok(Some(options)) => options,
        Ok(None) => return std::process::ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("freverse-mcp: {message}");
            return std::process::ExitCode::FAILURE;
        }
    };
    if let Some(panel) = options.print_panel.clone() {
        return match run_print_panel(&options, &panel) {
            Ok(code) => code,
            Err(message) => {
                eprintln!("freverse-mcp: {message}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    let server = match FreverseMcpServer::from_paths(options.workspace, options.ledger) {
        Ok(server) => server,
        Err(message) => {
            eprintln!("freverse-mcp: {message}");
            return std::process::ExitCode::FAILURE;
        }
    };
    match serve_stdio(server).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("freverse-mcp: {message}");
            std::process::ExitCode::FAILURE
        }
    }
}
