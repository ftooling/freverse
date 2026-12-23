# /decompile deep symbol and control-flow runbook

1. Reuse existing evidence first: list recorded notes and hypotheses for the
   target SHA-256, then re-run `inspect_binary` if the target is new.
2. Build a function and symbol inventory with `list_imports_exports`
   (functions, exports, imports, symbols, binding kinds and addresses).
3. Inspect sections and entropy with `list_sections`; connect executable
   sections to symbol addresses before making control-flow claims.
4. Use `disasm_adapter` for bounded static disassembly of a symbol or entry
   point. Cite the adapter tool, version when available, line cap and
   truncation. Disassembly is evidence; reconstructed pseudo-code is a
   hypothesis until validated against bytes or tests.
5. Record each reconstructed behavior as a hypothesis in the ledger with its
   evidence citations and confidence. Propose clean-room reconstruction or
   patch plans as operator-approved next steps; do not silently patch files.
6. Dynamic tracing, debugger attach and raw debugger commands are disabled in
   M0 and fail closed. If dynamic behavior matters, say it is unverified.

Analyze software you own or are authorized to examine. Do not bypass license
checks or protections.
