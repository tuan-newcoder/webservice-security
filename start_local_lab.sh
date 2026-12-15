#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PID_FILE="$ROOT/.lab_pids.json"
MODE="vulnerable"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode|-m)
      MODE="${2:-}"
      shift 2
      ;;
    vulnerable|patched)
      MODE="$1"
      shift
      ;;
    *)
      echo "Usage: $0 [--mode vulnerable|patched]" >&2
      exit 1
      ;;
  esac
done

if [[ "$MODE" != "vulnerable" && "$MODE" != "patched" ]]; then
  echo "Invalid mode: '$MODE'. Must be 'vulnerable' or 'patched'." >&2
  exit 1
fi

if [[ -f "$PID_FILE" ]]; then
  "$ROOT/stop_local_lab.sh"
fi

if [[ -x "$ROOT/.venv/bin/python" ]]; then
  PYTHON_BIN="$ROOT/.venv/bin/python"
elif command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="$(command -v python3)"
else
  echo "python3 not found in PATH" >&2
  exit 1
fi

export SECURITY_MODE="$MODE"
if [[ "$MODE" == "patched" ]]; then
  export WAF_MODE="On"
  export RATE_LIMIT_ENABLED="true"
else
  export WAF_MODE="DetectionOnly"
  export RATE_LIMIT_ENABLED="false"
fi
export BIND_HOST="127.0.0.1"
export LOG_DIR="$ROOT/logs"
export APP_LOG_PATH="$LOG_DIR/app_security.jsonl"
mkdir -p "$LOG_DIR"

cd "$ROOT"
nohup node "services/rest-service/src/app.js" >"$LOG_DIR/rest.out.log" 2>"$LOG_DIR/rest.err.log" &
PID_REST=$!
nohup "$PYTHON_BIN" "services/soap-service/app.py" >"$LOG_DIR/soap.out.log" 2>"$LOG_DIR/soap.err.log" &
PID_SOAP=$!
nohup "$PYTHON_BIN" "siem-monitoring/siem_server.py" >"$LOG_DIR/siem.out.log" 2>"$LOG_DIR/siem.err.log" &
PID_SIEM=$!
nohup node "edge-gateway/gateway-server.js" >"$LOG_DIR/gw.out.log" 2>"$LOG_DIR/gw.err.log" &
PID_GW=$!

cat >"$PID_FILE" <<EOF
{
  "mode": "$MODE",
  "pids": [$PID_REST, $PID_SOAP, $PID_SIEM, $PID_GW]
}
EOF

"$PYTHON_BIN" - <<'PY'
import socket, time, sys
ports = (3000, 3001, 8000, 8443)
deadline = time.time() + 15.0
while time.time() < deadline:
    ready = 0
    for p in ports:
        try:
            with socket.create_connection(("127.0.0.1", p), timeout=0.25):
                ready += 1
        except OSError:
            pass
    if ready == len(ports):
        sys.exit(0)
    time.sleep(0.25)
print("Warning: some lab ports did not become ready within 15s. Check logs/*.err.log.", file=sys.stderr)
PY

echo "PayHub Local Lab started in [$MODE] mode!"
echo "  - Edge Gateway HTTPS : https://127.0.0.1:8443"
echo "  - Swagger UI         : https://127.0.0.1:8443/api-docs"
echo "  - SIEM SOC Dashboard : http://127.0.0.1:8000 (or https://127.0.0.1:8443/soc/)"
