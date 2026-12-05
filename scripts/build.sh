#!/usr/bin/env bash
# Builds every harness CLI. Run once before driver/run_t0_t2.py.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

cd "$ROOT/python"
[ -x .venv/bin/python ] && .venv/bin/python -c "import sys" 2>/dev/null || python3 -m venv --clear .venv
.venv/bin/python -m pip install -q -r requirements.txt

cd "$ROOT/node"
npm ci --silent

cd "$ROOT/go"
mkdir -p bin
go build -o bin/cli ./cmd/cli

cd "$ROOT/rust"
cargo build -q --release --locked --bin cli

cd "$ROOT/java"
mvn -q -B compile
mvn -q -B dependency:build-classpath -Dmdep.outputFile=cp.txt >/dev/null
echo "build ok"
