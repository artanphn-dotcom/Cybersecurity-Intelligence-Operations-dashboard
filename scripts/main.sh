#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
LOG_FILE="$ROOT_DIR/logs/execution.log"
LOCK_FILE="$ROOT_DIR/data/.run.lock"
PYTHON_BIN="${PYTHON_BIN:-python3}"
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
STARTED_AT="$(date -u +%FT%TZ)"

mkdir -p "$ROOT_DIR/logs" "$ROOT_DIR/data" "$ROOT_DIR/reports"
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  printf '%s already running; exiting\n' "$STARTED_AT" >> "$LOG_FILE"
  exit 0
fi

log() {
  printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$LOG_FILE"
}

on_error() {
  local code=$?
  log "run_id=$RUN_ID failed exit_code=$code line=$1"
  exit "$code"
}
trap 'on_error $LINENO' ERR

log "run_id=$RUN_ID started"
if ! "$PYTHON_BIN" -c 'import defusedxml' >/dev/null 2>&1; then
  log "Python package defusedxml is required; run ./install.sh"
  exit 1
fi

COLLECT_OUTPUT="$("$ROOT_DIR/scripts/collect_sources.sh" "$RUN_ID" 2>&1 | tee -a "$LOG_FILE")"
RUN_ID_COUNT="$(printf '%s\n' "$COLLECT_OUTPUT" | grep -cF "$RUN_ID" || true)"
if [[ "${RUN_ID_COUNT:-0}" -lt 1 ]]; then
  log "collection did not report run_id=$RUN_ID"
  exit 1
fi

"$PYTHON_BIN" "$ROOT_DIR/scripts/process_data.py" --root "$ROOT_DIR" --run-id "$RUN_ID" | tee -a "$LOG_FILE"
"$PYTHON_BIN" "$ROOT_DIR/scripts/generate_report.py" --root "$ROOT_DIR" --run-id "$RUN_ID" | tee -a "$LOG_FILE"
[[ -s "$ROOT_DIR/reports/index.html" ]] || { log "generated report is missing or empty; publish skipped"; exit 1; }
"$ROOT_DIR/scripts/publish.sh"
log "run_id=$RUN_ID completed report=$ROOT_DIR/reports/index.html"
