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

# --- Data retention: keep raw folders and status files from the last 2 days ---
RETENTION_CUTOFF="$(date -u -d '2 days ago' +%Y%m%dT%H%M%SZ 2>/dev/null || date -u -v-2d +%Y%m%dT%H%M%SZ)"
pruned=0
for old in "$ROOT_DIR/data/raw"/[0-9]*; do
  [[ -d "$old" ]] || continue
  base="$(basename "$old")"
  # Compare lexicographically: run IDs are YYYYMMDDTHHMMSSZ and sort in time order.
  if [[ "$base" < "$RETENTION_CUTOFF" ]]; then
    rm -rf -- "$old"
    pruned=$((pruned + 1))
  fi
done
pruned_status=0
for old in "$ROOT_DIR/data/status"/status-*.jsonl "$ROOT_DIR/data/status"/collection-*.env; do
  [[ -e "$old" ]] || continue
  base="$(basename "$old")"
  # Strip the prefix to get the run ID, then compare.
  run_id_part="${base#status-}"; run_id_part="${run_id_part#collection-}"; run_id_part="${run_id_part%.jsonl}"; run_id_part="${run_id_part%.env}"
  if [[ "$run_id_part" < "$RETENTION_CUTOFF" ]]; then
    rm -f -- "$old"
    pruned_status=$((pruned_status + 1))
  fi
done
log "retention: cutoff=$RETENTION_CUTOFF pruned $pruned raw folder(s), $pruned_status status file(s)"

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
