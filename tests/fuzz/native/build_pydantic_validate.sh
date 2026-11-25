#!/usr/bin/env bash
# Embedded-CPython fuzzer for pydantic-core's VALIDATION logic (the one surface the
# jiter-only fuzzer did NOT reach). pydantic-core is built as a cargo-fuzz PATH dependency,
# so its Rust validators ARE instrumented (libFuzzer coverage + ASan); CPython is embedded
# via pyo3 auto-initialize + append_to_inittab!. STATIC/LOCAL only.
#
# Requires: rustup nightly + cargo-fuzz, clang, and a SHARED libpython for the pinned
# interpreter (Debian: `apt-get install python3.13-dev` provides libpython3.13.so).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${1:-/tmp/pyd-fuzz}"
SECS="${2:-240}"
PC_VER="${PC_VER:-v2.41.5}"          # the pydantic-core the FastAPI stack pins
PYBIN="${PYO3_PYTHON:-$(command -v python3.13 || command -v python3)}"
mkdir -p "$WORK" && cd "$WORK"
[ -d pydantic-core ] || git clone https://github.com/pydantic/pydantic-core.git
( cd pydantic-core && git checkout "$PC_VER" )
# lay down the cargo-fuzz crate
mkdir -p pyd-fuzz/fuzz/fuzz_targets pyd-fuzz/src; : > pyd-fuzz/src/lib.rs
cat > pyd-fuzz/Cargo.toml <<EOF
[package]
name = "pyd-fuzz"
version = "0.0.0"
edition = "2021"
publish = false
[lib]
path = "src/lib.rs"
EOF
sed "s|path = \"../../pydantic-core\"|path = \"$WORK/pydantic-core\"|" "$HERE/pydantic-validate/fuzz-Cargo.toml" > pyd-fuzz/fuzz/Cargo.toml
cp "$HERE/pydantic-validate/validate_json.rs" pyd-fuzz/fuzz/fuzz_targets/validate_json.rs
mkdir -p pyd-fuzz/corpus/validate_json && cp "$HERE/pydantic-validate/seeds/"*.json pyd-fuzz/corpus/validate_json/ 2>/dev/null || true
cd pyd-fuzz
export PYO3_PYTHON="$PYBIN" PYTHONMALLOC=malloc ASAN_OPTIONS=detect_leaks=0
echo "building (pydantic-core compiled with ASan+libFuzzer; first build takes several min)..."
cargo +nightly fuzz build --fuzz-dir fuzz validate_json
cargo +nightly fuzz run --fuzz-dir fuzz validate_json corpus/validate_json -- -max_total_time="$SECS" -print_final_stats=1
