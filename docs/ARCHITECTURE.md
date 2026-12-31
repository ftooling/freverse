# freverse Architecture (M0)

`freverse` turns built artifacts into cited static evidence and tracks
follow-up notes and hypotheses in a local SQLite ledger. M0 is deliberately
static-only and fail-closed. Reports use a normalized multi-target envelope
with an explicit target kind (`native`, `web_bundle`, `wasm`, `android`,
`ios`, `unknown`), target-specific metadata and provenance.

## Research synthesis

### Binary parsing foundation

- **Chosen: `goblin` 0.10 (MIT)**. Pure Rust, zero-copy, endian-aware ELF32/64,
  PE32/PE32+ and Mach-O 32/64 plus universal binaries, and fuzzed upstream
  (the crate documents 100 million fuzzing runs). No C toolchain or external
  runtime is needed to parse artifacts.
- **Rejected: `object` 0.3x**. Its own documentation warns that it is intended
  for trusted inputs (compiler toolchains), not malware analysis or services
  exposed to arbitrary inputs, and notes limited denial-of-service hardening
  plus use of `unsafe` internally.
- **Not in M0: Capstone / Unicorn / iced-x86**. Capstone and Unicorn are C
  libraries with FFI; native disassembly, CFG recovery and emulation are later
  milestones. M0 keeps the core pure Rust and delegates bounded static
  disassembly to honest external tool probes (`objdump`, `radare2`/`r2`,
  `rizin`).
- Supporting crates: `sha2` (identity and proof hashes), `rusqlite` with
  bundled SQLite (ledger), `serde`/`serde_json`, `jiff`, `thiserror`.

### Reverse-engineering MCP practices adopted

- **Evidence records with limits.** Every result carries the target SHA-256
  and explicit limits or truncation flags instead of silent truncation.
- **Typed tools over raw shell.** All adapters take typed arguments, run
  directly through `Command` with no shell, validate symbol names against
  option injection, and cap output and wall time.
- **Read-only and static defaults.** The artifact is never executed. Dynamic
  execution is reported as `disabled` and any request fails closed with
  `dynamic_disabled`.
- **Honest tool probing.** `reverse_doctor` probes binary tools, capture real
  versions when available, and reports missing tools without fabricating
  output. Ghidra is probed via `GHIDRA_HOME/support/analyzeHeadless` or `PATH`
  but not driven in M0.
- **Fail closed on paths and files.** MCP artifact paths are canonicalized and
  confined to the workspace root. Report outputs reject traversal, absolute
  paths and symbolic links.
- **Untrusted input stays data.** Strings, symbol names and disassembly are
  inert evidence. Notes are separate from hypotheses with explicit confidence
  and status.
- **Human approval for mutation.** M0 never patches or executes artifacts or
  rebuilds; later milestones will require operator approval after verification.

## Components

```text
freverse CLI / freverse-mcp (rmcp 3.14, SHA-256 schema-lock.json)
        |
        v
freverse-core
  binary.rs    goblin ELF/PE/Mach-O parsing, SHA-256, magic, entropy,
               mitigations, packed heuristics, bounded symbols/sections,
               normalized TargetKind and TargetMetadata envelope, provenance
  strings.rs   bounded ASCII/UTF-16LE scanning with offsets
  external.rs  honest PATH/GHIDRA_HOME probing, bounded objdump/r2/rizin adapter
  safety.rs    static-only boundary, dynamic execution disabled
  ledger.rs    SQLite (.freverse/ledger.sqlite): targets, functions, notes,
               hypotheses, target kind/metadata schema migration
  report.rs    deterministic Markdown and JSON reports
  panels.rs    binary_status, sections_entropy, findings_notes, reverse_actions
```

### Target kinds and schema version

`BinaryReport` (also exported as `ArtifactReport`) is a versioned normalized
envelope. `BINARY_SCHEMA_VERSION` is `2` in M0 and adds:

- `target_kind`: one of `native`, `web_bundle`, `wasm`, `android`, `ios` or
  `unknown`, serialized in snake case. Aliases such as `web`, `apk`, `dex`,
  `aab` and `ipa` are accepted by parsers and normalized to the stable wire
  label.
- `target_metadata`: a tagged union keyed by `target_kind` with per-kind
  metadata (`NativeMetadata`, `WebBundleMetadata`, `WasmMetadata`,
  `AndroidMetadata`, `IosMetadata`, `UnknownMetadata`).
- `provenance`: producing tool, adapter, version and optional applied limits.
- The original flat ELF/PE/Mach-O fields remain for backward compatibility.

Schema version 1 JSON without `target_kind`, `target_metadata` or `provenance`
still deserializes through serde defaults: `target_kind` defaults to `native`
and `target_metadata` defaults to an empty `Native` envelope. M0 performs deep
binary parsing only for native ELF/PE/Mach-O inputs; the other target kinds are
normalized labels and metadata containers that keep future adapters and ledger
queries stable without implying dynamic analysis.

### Ledger schema

Ledger schema version is `2`. Opening a v1 database migrates it in place:
`targets` gains `target_kind` (default `native`) and `metadata_json` (default
`{}`), an `idx_targets_kind` index is created, `metadata_json` is backfilled
from stored `summary_json` where possible, and `schema_meta.schema_version` is
updated to `2`. Existing SHA-256 deduplicated rows and `analysis_count` are
preserved, and re-analyzing a legacy target records the v2 envelope.

- `targets`: SHA-256 primary key, size, format, arch, endianness, entry point,
  packed flag, name/path hints, full report JSON, normalized `target_kind`,
  serialized `metadata_json`, first/last seen and `analysis_count`.
- `functions`: target SHA-256, optional address/size, name, kind and source
  (`function`, `export`, `import`, `object`, `symbol`, ...).
- `notes`: optional target SHA-256, title, body, created timestamp.
- `hypotheses`: optional target SHA-256, title, body, confidence
  (`low`/`medium`/`high`), status (`open`/`supported`/`refuted`) and timestamp.

The ledger exposes `list_targets` and `list_targets_by_kind` (also available as
`freverse targets --kind <kind>`) newest-first with an optional kind filter and
bounded `limit`. The `ledger_list_targets` MCP tool mirrors this query over
stdio with `kind` (`all` by default) and `limit` (1..=1000, default 100).

### Budgets

- Input size: 256 MiB cap for inspection and string scanning.
- Report caps: 512 sections, 2048 imports, 2048 exports, 4096 symbols, with
  explicit truncation flags.
- Strings: `min_len` 4..=64, `limit` 1..=5000, 1024 characters per string,
  offset-ordered results.
- Ledger functions per target: 4096.
- Disassembly adapter: 10 second timeout, 2 MiB output cap, 1..=1000 returned
  lines, symbol names limited to ASCII alphanumerics plus `_ . $ @ ?`.
- Panels stay within the shared 256 KiB contract (200 section rows, 100 note
  rows, 8192-character values).
- MCP schemas are locked in `crates/freverse-mcp/schema-lock.json`; the server
  refuses to start on drift.

## Static-only boundary

M0 has no dynamic analysis path. `DYNAMIC_EXECUTION_ENABLED` is `false`,
`request_dynamic_analysis` always returns `dynamic_disabled`, `reverse_doctor`
surfaces the policy, and the MCP registry contains no execute/run/debug tool.
Normalized target kinds (`web_bundle`, `wasm`, `android`, `ios`, `unknown`)
do not add any execute, install, emulate or debug path; artifacts are never
executed and metadata stays inert evidence. Future dynamic work requires a
sandboxed runner and an explicit operator capability; it never falls back to
host execution.
