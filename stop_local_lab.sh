#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PID_FILE="$ROOT/.lab_pids.json"

if [[ ! -f "$PID_FILE" ]]; then
  echo "No running lab PID file found."
  exit 0
fi

PYTHON_BIN="python3"
if [[ -x "$ROOT/.venv/bin/python" ]]; then
  PYTHON_BIN="$ROOT/.venv/bin/python"
fi

PIDS=$("$PYTHON_BIN" -c 'import json,sys; d=json.load(open(sys.argv[1])); print(" ".join(str(p) for p in d.get("pids", [])))' "$PID_FILE")

for pid in $PIDS; do
  if kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid" 2>/dev/null || true
  fi
done

sleep 1
for pid in $PIDS; do
  if kill -0 "$pid" 2>/dev/null; then
    kill -KILL "$pid" 2>/dev/null || true
  fi
done

rm -f "$PID_FILE"
echo "Stopped PayHub Local Lab processes."
