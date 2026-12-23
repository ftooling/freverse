# Changelog

## 0.1.0 - 2026-12-23

- Initial M0 release of `freverse` (`f*ckreverse`), a static-first binary
  analysis and reverse engineering vertical for `fcode`.
- `freverse-core`:
  - pure-Rust `goblin` 0.10 static parsing for ELF32/64, PE32/PE32+ and
    Mach-O 32/64 plus the first slice of universal binaries, with SHA-256,
    file magic, architecture, endianness, entry point, interpreter, soname and
    needed libraries;
  - sections with Shannon entropy, permission flags and packed/encrypted
    suspicion plus `UPX!` header-marker detection;
  - bounded imports/exports/symbols with explicit limits and truncation flags;
  - honest NX, PIE/ASLR, RELRO and stack-canary evidence;
  - bounded ASCII/UTF-16LE string extraction with offsets and per-string caps;
  - SQLite evidence ledger (`.freverse/ledger.sqlite`) for targets,
    functions/symbols, notes and hypotheses with dedup by SHA-256;
  - honest external tool probing (`objdump`, `readelf`, `nm`, `strings`,
    `radare2`/`r2`, `rizin`/`rz-bin`, `ghidra` via `PATH`/`GHIDRA_HOME`) and a
    bounded shell-free disassembly adapter;
  - static-only boundary with dynamic execution disabled and fail-closed;
  - deterministic Markdown and JSON reports plus four declarative panels.
- `freverse-mcp`: ten typed MCP tools with SHA-256 locked `schema-lock.json`,
  workspace path confinement, symlink-refusing report writes and runtime
  argument validation.
- `freverse` CLI: `doctor`, `inspect`, `sections`, `imports`, `strings`,
  `disasm`, `note`, `notes`, `report`, `panel`, `mcp serve`.
- `plugin/fcode-plugin.toml` v2 Vertical Pack with `/reverse` and `/decompile`
  modes, declared commands, tools, middleware annotations, MCP bridge and four
  UI panels (`binary_status`, `sections_entropy`, `findings_notes`,
  `reverse_actions`).
- Real E2E test analyzing the compiled `freverse` ELF binary over both CLI and
  MCP stdio JSON-RPC, plus synthetic PE/Mach-O fixtures and pinned CI/release
  workflows.
