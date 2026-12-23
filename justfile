# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Furkan Köykıran

set shell := ["bash", "-euo", "pipefail", "-c"]
export CARGO_BUILD_JOBS := "2"

default: check

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all -- --check

clippy:
    cargo clippy --workspace --all-targets -- -D warnings

build:
    cargo build --workspace --bins

test:
    cargo test --workspace

hygiene:
    bash scripts/check-repo-hygiene.sh

workflows:
    actionlint
    zizmor .github/workflows

deny:
    cargo deny check

schema-lock:
    cargo run --quiet -p freverse-mcp -- --print-schema-lock > crates/freverse-mcp/schema-lock.json

schema-lock-check:
    cargo run --quiet -p freverse-mcp -- --print-schema-lock | diff -u crates/freverse-mcp/schema-lock.json -

check: fmt-check clippy test schema-lock-check hygiene
