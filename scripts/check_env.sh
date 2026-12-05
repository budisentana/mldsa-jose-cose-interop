#!/usr/bin/env bash
# Builds each language harness and runs its ML-DSA smoke check.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

echo "== Python"
cd "$ROOT/python"
[ -x .venv/bin/python ] && .venv/bin/python -c "import sys" 2>/dev/null || python3 -m venv --clear .venv
.venv/bin/python -m pip install -q -r requirements.txt
.venv/bin/python env_check.py

echo "== Node"
cd "$ROOT/node"
npm ci --silent
./node_modules/.bin/node env_check.mjs

echo "== Go"
cd "$ROOT/go"
go run ./cmd/envcheck

echo "== Rust"
cd "$ROOT/rust"
cargo run -q --release --locked --bin envcheck

echo "== Java"
cd "$ROOT/java"
mvn -q -B compile
CP="$(mvn -q -B dependency:build-classpath -Dmdep.outputFile=/dev/stdout)"
java -cp "target/classes:$CP" interop.EnvCheck
