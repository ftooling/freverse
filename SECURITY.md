# Security Policy

## Supported versions

Security fixes land on the `main` branch. Report vulnerabilities privately via
the repository's GitHub security advisory form.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Include:

- affected component and version or commit,
- reproduction steps or a proof of concept (a malformed ELF/PE/Mach-O fixture
  or crafted argument is welcome),
- impact assessment and any known preconditions,
- whether you need coordinated disclosure timing.

## Design commitments

- **Static-only M0.** Artifacts are read as bytes and never executed, debugged
  or emulated. Dynamic analysis requests fail closed with `dynamic_disabled`.
- **Fail closed at boundaries.** MCP schemas reject unknown arguments and drift
  via SHA-256 `schema-lock.json`; artifact paths are canonicalized and confined
  to the workspace root; report output rejects traversal, absolute paths and
  symbolic links; panel snapshots are validated against the shared contract.
- **Bounded untrusted input.** Input size is capped at 256 MiB, parser output
  and string extraction use explicit budgets with truncation flags, external
  tools run with typed argv, no shell, validated symbol names, 10 second
  timeouts and bounded output.
- **Honest external tools.** Missing `objdump`, `readelf`, `nm`, `strings`,
  `radare2`/`r2`, `rizin`/`rz-bin` or `ghidra` installations are reported as
  missing; no output or version is fabricated.
- **Untrusted content stays data.** Strings, symbol names and disassembly are
  inert evidence. Notes and hypotheses are recorded separately, and
  decompiler or reconstruction claims remain hypotheses until verified.
- **No secrets in logs or ledgers.** Do not store credentials or target data
  in notes; reports are deterministic documents for human review.

## Authorized use

Use `freverse` only on software you own or are authorized to examine for
interoperability, research, preservation, CTF, malware defense or security
assessment. Do not use it to bypass licenses or protections or to attack
third-party systems.
