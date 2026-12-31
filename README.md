# freverse

`f*ckreverse`: static-first binary analysis, symbol inspection, and bounded
reverse engineering for [`fcode`](https://github.com/ftooling/fcode), built in
Rust on the ftooling vertical template.

Acid Lime `#84CC16` (dark ink `#A3E635` at 12.92:1 on Obsidian Dark `#090D12`,
light ink `#4D7C0F` at 4.58:1 on Bone Light `#F4F5F7`).

## What it does

- **Native Rust static binary engine** (`freverse-core`): ELF32/64, PE32/PE32+
  and Mach-O 32/64 (including the first slice of universal binaries) parsed
  with pure-Rust [`goblin`](https://github.com/m4b/goblin) 0.10. No external
  runtime or C parser is required for core inspection. Reports SHA-256, file
  magic, format, architecture, endianness, entry point, image base,
  interpreter/soname and needed libraries.
- **Sections and entropy**: every section reports address, file offset, size,
  permission flags and Shannon entropy. Sections at or above 7.2 bits/byte
  (1024 bytes minimum) or with packer-style names (`UPX`, `ASPack`, `Themida`,
  `VMProtect`, `.packed`) are flagged as packed/encrypted suspicion, together
  with `UPX!` marker detection in the first 4 KiB.
- **Imports, exports and symbols**: bounded inventories for `dynsym`, `symtab`,
  PE imports/exports and Mach-O symbols, imports, exports and export trie, with
  explicit budgets (512 sections, 2048 imports, 2048 exports, 4096 symbols) and
  truncation flags instead of silent drops.
- **Honest security mitigation evidence**: NX (`PT_GNU_STACK`, PE
  `NX_COMPAT`, Mach-O `MH_NO_HEAP_EXECUTION`), PIE/ASLR (`ET_DYN`/`ET_EXEC`,
  PE `DYNAMIC_BASE`, Mach-O `MH_PIE`), RELRO (`full`/`partial`/`none` on ELF)
  and stack canary markers from parsed symbol/import tables. Missing evidence
  is reported as `unknown`, never as a guess.
- **Bounded string extraction**: ASCII and UTF-16LE runs with byte offsets,
  `min_len` 4..=64, explicit `limit` up to 5000, a 1024-character per-string cap
  and a 256 MiB input cap. Strings are inert evidence, never instructions.
- **Normalized multi-target envelope** (report schema v2): every report carries
  a `target_kind` (`native`, `web_bundle`, `wasm`, `android`, `ios`, `unknown`),
  per-kind `target_metadata` and `provenance`, while keeping the flat
  ELF/PE/Mach-O fields. Schema v1 JSON still deserializes via defaults to
  `native`. Only native binaries are deeply parsed in M0; other kinds are
  static-only normalized labels and metadata containers.
- **SQLite evidence ledger** (`.freverse/ledger.sqlite`): analyzed targets
  deduplicated by SHA-256 with `analysis_count`, normalized `target_kind` and
  metadata, function/symbol inventory, operator notes and hypotheses
  (confidence and status). Re-analyzing a target updates the record instead of
  duplicating it. Opening a schema v1 ledger migrates it in place: columns and
  `idx_targets_kind` are added, metadata is backfilled from stored summaries,
  and existing rows and counts are preserved. `freverse targets --kind <kind>`
  lists deduplicated targets.
- **Honest external tool adapters**: `reverse_doctor` probes `objdump`,
  `readelf`, `nm`, `strings`, `radare2`/`r2`, `rizin`/`rz-bin` and `ghidra`
  (`PATH` or `GHIDRA_HOME/support/analyzeHeadless`) and reports real versions.
  Missing tools are reported as missing and never fabricate output.
  `disasm_adapter` runs `objdump`, `radare2`/`r2` or `rizin` with typed argv,
  no shell, a 10 second timeout, bounded output and a structured
  `tool_unavailable` error when absent. Ghidra is probed only in M0.
- **Static-only safety boundary**: M0 never executes, debugs or emulates an
  analyzed artifact. `dynamic_execution.status` is `disabled`, any dynamic
  request fails closed with `dynamic_disabled`, and no dynamic tool is
  exposed over MCP or the plugin pack. Non-native target kinds never introduce
  execute, install, emulate or debug paths.
- **Native MCP server** (`freverse-mcp`): eleven typed tools with a SHA-256
  `schema-lock.json`, `additionalProperties: false` enforced at runtime,
  workspace-confined paths and symlink-refusing report writes.
- **`fcode` plugin pack** (`plugin/fcode-plugin.toml`): `/reverse` and
  `/decompile` modes plus four declarative UI panels backed by declared
  commands.

## Quick start

```bash
cargo build --workspace --bins

# 1. Probe external tools and confirm the static-only boundary
./target/debug/freverse doctor
./target/debug/freverse doctor --json

# 2. Analyze an ELF, PE or Mach-O binary (records .freverse/ledger.sqlite)
./target/debug/freverse inspect ./target/debug/freverse --json

# 3. Deeper static views
./target/debug/freverse sections ./target/debug/freverse --limit 10
./target/debug/freverse imports ./target/debug/freverse --json --limit 20
./target/debug/freverse strings ./target/debug/freverse --min-len 6 --limit 20
./target/debug/freverse disasm ./target/debug/freverse --max-instructions 20

# 4. Ledger notes, hypotheses and targets
./target/debug/freverse note --kind note --title "Entry wrapper" \
  --body "Entry reaches runtime init before user code" --sha256 <target-sha>
./target/debug/freverse notes --json
./target/debug/freverse targets --kind native --json

# 5. Deterministic reports
./target/debug/freverse report --sha256 <target-sha> --format markdown
./target/debug/freverse report --sha256 <target-sha> --format json --out report.json

# 6. Declarative panels and the MCP server
./target/debug/freverse panel --panel binary_status
./target/debug/freverse-mcp --workspace . --print-schema-lock
./target/debug/freverse-mcp --workspace . --ledger .freverse/ledger.sqlite
# or: ./target/debug/freverse mcp serve --workspace . --ledger .freverse/ledger.sqlite
```

`freverse-mcp` also reads `FREVERSE_WORKSPACE` and `FREVERSE_LEDGER`, and the
CLI reads `FREVERSE_LEDGER`.

## MCP tools

| Tool | Read-only | Purpose |
| :--- | :---: | :--- |
| `reverse_doctor` | yes | Version, static-only boundary and honest external tool availability |
| `inspect_binary` | no | Full static report for an ELF/PE/Mach-O artifact and ledger recording |
| `list_sections` | yes | Bounded sections with addresses, entropy, flags and packing suspicion |
| `list_imports_exports` | yes | Bounded imports, exports, symbols and function candidates |
| `extract_strings` | yes | Bounded ASCII/UTF-16LE strings with offsets |
| `disasm_adapter` | yes | Bounded static disassembly via `objdump`, `radare2`/`r2` or `rizin` |
| `ledger_record_note` | no | Record a note or hypothesis in `.freverse/ledger.sqlite` |
| `ledger_list_notes` | yes | List notes and hypotheses filtered by SHA-256 and kind |
| `ledger_list_targets` | yes | List deduplicated ledger targets with normalized kind and metadata, filtered by `all`, `native`, `web_bundle`, `wasm`, `android`, `ios` or `unknown` |
| `export_report` | no | Deterministic Markdown or JSON report, optional workspace-confined `out` |
| `panel_snapshot` | yes | Shared wire-contract panel JSON for the four panels |

Tool schemas are locked in `crates/freverse-mcp/schema-lock.json` (eleven
tools, SHA-256 per tool). The server refuses to start when a schema drifts.
Report schema version `2` adds `target_kind`, `target_metadata` and
`provenance`; ledger schema version `2` adds `target_kind`, `metadata_json`
and `idx_targets_kind` with in-place v1 migration. Regenerate the lock only
after an intentional, reviewed contract change:

```bash
just schema-lock
cargo test -p freverse-mcp --test schema_lock
```

## Plugin pack and UI panels

`plugin/fcode-plugin.toml` is an `fcode-plugin.toml` v2 Vertical Pack validated
against the fcode v1.0.6 host rules (`docs/VERTICAL_PACK_V2.md`):

- `/reverse` (default, `permission_profile = "plan"`): static triage with cited
  evidence. Runbook: `plugin/prompts/reverse.md`.
- `/decompile` (`ask`): deep symbol and control-flow analysis with bounded
  reconstruction planning. Runbook: `plugin/prompts/decompile.md`.

The pack requests `commands.register`, `tools.register`, `mcp.bridge`,
`middleware.tool`, `ui.panels`, `vertical.mode` and `process`. Every mode's
`required_capabilities` is a subset of that top-level list. Pre-tool
middlewares annotate raw `gdb`, `radare2` and `ghidra` commands and point back
to the static-first tools.

| Panel id | Slot | Kind | Refresh | Source |
| :--- | :--- | :--- | :--- | :--- |
| `binary_status` | `topbar_badge` | `status_ledger` | `session_start` | command `panel-binary-status` |
| `sections_entropy` | `inspector` | `table` | `turn_end` | command `panel-sections-entropy` |
| `findings_notes` | `workbench_tab` | `table` | `turn_end` | command `panel-findings-notes` |
| `reverse_actions` | `workbench_tab` | `action_bar` | `manual` | commands `export-report`, `doctor`, `list-notes` |

Each panel command runs `freverse panel --panel <id>` and prints the exact
schema in `docs/PANEL_JSON_CONTRACT.md`. Panels read the ledger without
creating it when it does not exist. The `panel_snapshot` MCP tool exposes the
same four snapshots with an explicit `{"panel":"<id>"}` argument.

## Verification

```bash
just check        # fmt, clippy -D warnings, workspace tests, hygiene
just workflows    # actionlint + zizmor
just deny         # cargo deny check (chrono ban, permissive license allowlist)
```

`cargo test --workspace` includes real unit tests for ELF, synthetic PE and
Mach-O fixtures, entropy and string bounds, ledger deduplication, report
determinism, panel validation and honest tool probing, plus the end-to-end
test (`crates/freverse-cli/tests/e2e.rs`) that copies the real compiled
`freverse` ELF binary into a temporary workspace and drives both the CLI and
the real `freverse-mcp` stdio JSON-RPC server. The E2E test proves static ELF
inspections with the v2 normalized envelope, target kind filtering, sections/entropy,
string extraction, ledger notes/hypotheses, reports, panels, workspace path confinement,
symlink refusal, missing-tool honesty with an empty `PATH`, and the disabled
dynamic execution boundary.

## Releases

Pushing a `v*` tag runs `.github/workflows/release.yml`: formatting, clippy
and tests, then a Linux x86_64 release build of `freverse` and `freverse-mcp`,
packaged with the plugin pack, README, LICENSE, CHANGELOG and
`SHA256SUMS.txt`, published as a GitHub Release.

## Layout

```text
crates/freverse-core/     binary parser, strings, external adapters, ledger, reports, panels
crates/freverse-mcp/      rmcp stdio server, locked tools, schema-lock.json
crates/freverse-cli/      `freverse` binary, plugin contract and E2E tests
plugin/                   fcode-plugin.toml v2 and prompts for /reverse /decompile
docs/                     architecture, panel and manifest contracts
scripts/check-repo-hygiene.sh
```

## Safety

Only analyze software you own or are authorized to examine (interoperability,
research, preservation, CTF, malware defense). M0 is static-only: untrusted
bytes stay data, dynamic execution is disabled, and reconstructed behavior is
a hypothesis until validated. See [SECURITY.md](SECURITY.md) and
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## License

AGPL-3.0-or-later. See [LICENSE](LICENSE).
