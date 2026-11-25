#!/usr/bin/env bash
# Build a native libFuzzer+ASan+UBSan harness for llhttp — the C HTTP parser that
# httptools (hence FastAPI/uvicorn) vendors. Atheris cannot instrument this C code,
# so this is the real memory-safety surface for the default 0-auth request path.
#
# Requires: clang (>=12, with compiler-rt fuzzer), node (to generate llhttp's C from TS).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${1:-/tmp/llhttp-fuzz}"
LLHTTP_REF="${LLHTTP_REF:-release}"   # httptools tracks llhttp's 'release' branch
mkdir -p "$WORK" && cd "$WORK"
if [ ! -d llhttp ]; then
  git clone --depth 1 https://github.com/nodejs/llhttp.git
fi
cd llhttp
npm ci && npm run build          # generates build/c/llhttp.c + build/llhttp.h
clang -g -O1 -fsanitize=fuzzer,address,undefined \
  -I build -I src/native \
  "$HERE/llhttp/fuzz_parser.c" build/c/llhttp.c src/native/api.c src/native/http.c \
  -o "$WORK/llhttp_fuzz"
echo "built: $WORK/llhttp_fuzz  (llhttp $(node -p "require('./package.json').version"))"
echo "run:   $WORK/llhttp_fuzz -max_total_time=180 '$HERE/llhttp/seeds'"
