#!/usr/bin/env bash
# Build+run native coverage-guided fuzzers for jiter — the pure-Rust JSON parser that
# pydantic-core (hence FastAPI request-body validation) delegates JSON parsing to.
# pydantic-core's own validate_json() needs an embedded CPython (PyO3), so the honest
# native Rust parse surface is jiter::JsonValue::parse, fuzzed by jiter's in-repo
# differential targets (compare_to_serde, compare_skip) under cargo-fuzz + ASan.
#
# Requires: rustup nightly (cargo fuzz needs -Zsanitizer), cargo-fuzz.
#   rustup toolchain install nightly ; cargo +nightly install cargo-fuzz
set -euo pipefail
WORK="${1:-/tmp/jiter-fuzz}"
JITER_VER="${JITER_VER:-v0.11.1}"    # the version pydantic-core 2.41.5 pins
TARGET="${2:-compare_to_serde}"      # or compare_skip
SECS="${3:-120}"
mkdir -p "$WORK" && cd "$WORK"
if [ ! -d jiter ]; then
  git clone https://github.com/pydantic/jiter.git
fi
cd jiter && git checkout "$JITER_VER"
cargo +nightly fuzz run --fuzz-dir crates/fuzz "$TARGET" -- -max_total_time="$SECS" -print_final_stats=1
