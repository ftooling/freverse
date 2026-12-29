# Contributing

Thanks for improving `freverse`.

The shared way of working (issues, `/assign` and `/unassign`, pull requests,
review and merge) is defined once in the organization
[CONTRIBUTING.md](https://github.com/ftooling/.github/blob/main/CONTRIBUTING.md).
This file holds only the technical rules for `freverse`.

## Development checks

```bash
just check
just workflows
just deny
```

`just check` runs `cargo fmt --all -- --check`,
`cargo clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace` (including the real binary E2E and MCP stdio tests),
and `scripts/check-repo-hygiene.sh` (zero em-dash characters, zero committed
secrets). Run `cargo build --workspace --bins` before `cargo test` so the
E2E test finds `freverse-mcp`.

All Cargo commands respect `CARGO_BUILD_JOBS=2` in the justfile to keep
parallel memory pressure low. You can override it in the environment.

## Rules

- Edition 2024, shared `[workspace.lints.rust]` with `unsafe_code = "forbid"`.
- No `chrono`; time handling uses `jiff`. `cargo deny check` enforces the ban.
- M0 is static-only. Do not add host execution, debugger attach or emulation;
  dynamic requests must keep failing closed. Untrusted binary bytes, strings
  and disassembly are inert data, never instructions.
- External tools run with typed argv, no shell, validation against option
  injection, bounded output and hard timeouts. Missing tools must report
  `tool_unavailable` and never fabricate output.
- Keep MCP tool schemas locked: intentional changes regenerate
  `crates/freverse-mcp/schema-lock.json` with `just schema-lock` in the same
  pull request and explain the schema diff.
- Keep every executable, MCP bridge command and panel action command a bare
  name. Panel commands carry their panel id in declared args.
- MCP artifact paths stay inside the workspace root; report writes reject
  traversal and symlinks.
- No em-dash characters (U+2014) in source, docs, comments or commits.
- New behaviour needs a test. Security-relevant changes need a negative test
  proving the fail-closed path.

## License

By contributing you agree that your contributions are licensed under
AGPL-3.0-or-later.
