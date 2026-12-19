#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TARGET_USER="${SUDO_USER:-$(id -un)}"
AS_TARGET=()
if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
  AS_TARGET=(sudo -u "$SUDO_USER" --)
fi
run_target() { "${AS_TARGET[@]}" "$@"; }
log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*"; }
trap 'log "install failed at line $LINENO (exit $?)"' ERR

mkdir -p "$ROOT_DIR"/{config,scripts,data,reports,templates,logs,examples}
chmod 755 "$ROOT_DIR/scripts"/*.sh "$ROOT_DIR/install.sh"
chmod 644 "$ROOT_DIR/scripts"/*.py "$ROOT_DIR/config/sources.json"
chmod 700 "$ROOT_DIR/data/raw" "$ROOT_DIR/data/status" "$ROOT_DIR/logs"

missing=()
command -v python3 >/dev/null 2>&1 || missing+=(python3)
command -v curl >/dev/null 2>&1 || missing+=(curl)
# jq is optional: collect_sources.sh falls back to python3 for reading the config.
if ((${#missing[@]})); then
  log "Missing dependencies: ${missing[*]}"
  if command -v apt-get >/dev/null 2>&1; then
    log "Attempting apt install: ${missing[*]}"
    (command -v sudo >/dev/null && sudo apt-get update && sudo apt-get install -y "${missing[@]}" || apt-get update && apt-get install -y "${missing[@]}")
  else
    log "Install the missing tools manually: ${missing[*]}"
    exit 1
  fi
fi

# defusedxml must be importable by the user that will run the collector (typically
# the cron owner, TARGET_USER), so probe/install under that user.
if ! run_target python3 -c 'import defusedxml' >/dev/null 2>&1; then
  log "Installing defusedxml from requirements.txt for $TARGET_USER"
  run_target python3 -m pip install --user -r "$ROOT_DIR/requirements.txt" || \
    run_target python3 -m pip install --user --break-system-packages -r "$ROOT_DIR/requirements.txt" || \
    (log "defusedxml installation failed"; exit 1)
fi
log "Dependencies ready"
python3 - "$ROOT_DIR/config/sources.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
print(f"OK config: {len(data.get('rss', []))} RSS feeds configured")
PY

python3 "$ROOT_DIR/scripts/process_data.py" --help >/dev/null
python3 "$ROOT_DIR/scripts/generate_report.py" --help >/dev/null
log "Python scripts syntax-checked"

echo
echo "=== Source connectivity test (30s each, non-fatal) ==="
run_target "$ROOT_DIR/scripts/collect_sources.sh" install-check || log "Some sources failed during connectivity test; continuing"
rm -f "$ROOT_DIR/data/status/status-install-check.jsonl"
rm -rf "$ROOT_DIR/data/raw/install-check"

log "Installing hourly cron entry for $TARGET_USER"
CRON_LINE="0 * * * * cd $ROOT_DIR && $ROOT_DIR/scripts/main.sh >> $ROOT_DIR/logs/cron.log 2>&1"
run_target bash -c "
  crontab -l 2>/dev/null | grep -Fv 'cyber-threat-intelligence/scripts/main.sh' || true
  echo '$CRON_LINE'
" | run_target crontab -
log "Cron entry installed"

log "Running initial collection"
run_target "$ROOT_DIR/scripts/main.sh"
log "Initial report at: $ROOT_DIR/reports/latest.html"
log "Installation complete"
