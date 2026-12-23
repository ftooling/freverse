// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Furkan Köykıran

//! Native stdio MCP server for `freverse` (`f*ckreverse`).
//!
//! Ten typed tools expose static ELF/PE/Mach-O inspection, sections with
//! Shannon entropy, imports/exports/symbols, bounded string extraction, an
//! honest external disassembly adapter, the SQLite evidence ledger,
//! deterministic reports and declarative `fcode` UI panel snapshots. Every
//! tool schema is locked by SHA-256 in `schema-lock.json`; the server refuses
//! to start when a schema drifts.

pub mod schema_lock;
pub mod server;
pub mod tools;

pub use freverse_core as core;
pub use rmcp::model::Tool;
pub use schema_lock::{SCHEMA_LOCK_JSON, SchemaLockFile, render_lock, schema_sha256};
pub use server::{FreverseMcpServer, serve_stdio};
pub use tools::{SERVER_NAME, SERVER_VERSION, ServerContext, ToolError, ToolSpec, tool_specs};

/// Human readable product name.
pub const DISPLAY_NAME: &str = "freverse";
/// Playful wordmark.
pub const PLAYFUL_NAME: &str = "f*ckreverse";
/// Package identifier for diagnostics.
pub const CRATE_NAME: &str = "freverse-mcp";
/// Usage instructions advertised during MCP `initialize`.
pub const SERVER_INSTRUCTIONS: &str = "Static-first binary analysis workbench for ELF, PE and Mach-O artifacts. M0 is static-only: inspected artifacts are parsed as bytes and never executed, and dynamic execution fails closed. Paths are confined to the configured workspace root. Record evidence-backed notes and hypotheses in .freverse/ledger.sqlite, export deterministic reports, and cite limits instead of guessing.";
