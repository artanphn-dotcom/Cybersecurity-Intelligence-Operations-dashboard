#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG="$ROOT_DIR/config/sources.json"
RAW_DIR="$ROOT_DIR/data/raw"
STATUS_DIR="$ROOT_DIR/data/status"
FETCH="$ROOT_DIR/scripts/fetch.sh"
PYTHON_BIN="${PYTHON_BIN:-python3}"
RUN_ID="${1:-$(date -u +%Y%m%dT%H%M%SZ)}"
RUN_DIR="$RAW_DIR/$RUN_ID"
mkdir -p "$RUN_DIR" "$STATUS_DIR"

printf 'run_id=%s\nstarted_at=%s\n' "$RUN_ID" "$(date -u +%FT%TZ)" > "$STATUS_DIR/collection-$RUN_ID.env"

record_status() {
  local source_id="$1" source_name="$2" status="$3" detail="${4:-}" file="${5:-}"
  python3 - "$STATUS_DIR/status-$RUN_ID.jsonl" "$source_id" "$source_name" "$status" "$detail" "$file" <<'PY'
import json, sys
out, source_id, name, status, detail, path = sys.argv[1:]
with open(out, 'a', encoding='utf-8') as f:
    f.write(json.dumps({
        'source_id': source_id, 'source_name': name, 'status': status,
        'detail': detail, 'path': path,
        'collected_at': __import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat()
    }, ensure_ascii=False) + '\n')
PY
}

collect_one() {
  local id="$1" name="$2" type="$3" url="$4" timeout="$5" retries="$6" last_success="${7:-}"
  local safe_id file
  safe_id="$(printf '%s' "$id" | tr -c 'A-Za-z0-9._-' '_')"
  file="$RUN_DIR/$safe_id.data"
  # NVD API: use the last-successful timestamp for an incremental window to avoid
  # re-pulling the same day and hitting NVD rate limits. On first run or if no
  # prior success is recorded, fall back to a full 24-hour window.
  # NVD expects ISO8601 with an explicit UTC offset (+00:00); colons are
  # percent-encoded (%3A) so curl does not parse them as a proxy port.
  # resultsPerPage is capped at 200: NVD rate-limits requests that ask for very
  # large result sets, and 24h windows rarely return more than a few hundred CVEs.
  # cnaID was removed: the NVD API rejects it (404).
  if [[ "$type" == "nvd" ]]; then
    local start end
    if [[ -n "$last_success" ]]; then
      start="$last_success"
    else
      start="$(date -u -d '24 hours ago' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v-24H +%Y-%m-%dT%H:%M:%SZ)"
    fi
    end="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    start="$(printf '%s' "$start" | sed 's/:/%3A/g')"
    end="$(printf '%s' "$end" | sed 's/:/%3A/g')"
    url="${url}?pubStartDate=${start}&pubEndDate=${end}&resultsPerPage=200"
  fi
  if "$FETCH" "$url" "$file" "$timeout" "$retries"; then
    record_status "$id" "$name" "ok" "" "$file"
    printf 'OK   %s\n' "$name"
  else
    record_status "$id" "$name" "failed" "request failed after retries" ""
    printf 'FAIL %s\n' "$name" >&2
  fi
}

emit_source_rows() {
  # Parse config/sources.json to emit rows of [source_id, source_name, type, url, timeout, retries].
  # Prefers jq for speed (available on most Linux systems); falls back to Python if jq is missing.
  # This ensures the collector is portable across systems without jq pre-installed.
  if command -v jq >/dev/null 2>&1; then
    jq -r '(.rss // [])[] | select(.enabled == true) | [(.name | ascii_downcase | gsub("[^a-z0-9]+"; "_")), .name, .type, .url, (.timeout // 30), (.retries // 3)] | @tsv' "$CONFIG"
    jq -r 'to_entries[] | select(.key != "rss" and .value.enabled == true) | [.key, .value.name, .value.type, .value.url, (.value.timeout // 30), (.value.retries // 3)] | @tsv' "$CONFIG"
  else
    python3 - "$CONFIG" <<'PY'
import json, re, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
def slug(name):
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
for entry in data.get("rss", []):
    if not entry.get("enabled", False):
        continue
    print("\t".join([slug(entry["name"]), entry["name"], entry.get("type", "rss"), entry["url"], str(entry.get("timeout", 30)), str(entry.get("retries", 3))]))
for key, value in data.items():
    if key == "rss" or not isinstance(value, dict) or not value.get("enabled", False):
        continue
    print("\t".join([key, value.get("name", key), value.get("type", key), value["url"], str(value.get("timeout", 30)), str(value.get("retries", 3))]))
PY
  fi
}

while IFS=$'\t' read -r id name type url timeout retries; do
  [[ -n "$id" ]] || continue
  # For NVD, pass the last successful fetch time so the collector uses an incremental window.
  last_success=""
  if [[ "$type" == "nvd" ]]; then
    last_success="$("$PYTHON_BIN" -c "
import sqlite3, sys
try:
    conn = sqlite3.connect('$ROOT_DIR/data/intelligence.db')
    conn.row_factory = sqlite3.Row
    row = conn.execute('SELECT last_success FROM source_state WHERE source_id = ?', ('nvd',)).fetchone()
    print(row['last_success'] if row and row['last_success'] else '')
except Exception:
    print('')
" 2>/dev/null || true)"
  fi
  collect_one "$id" "$name" "$type" "$url" "$timeout" "$retries" "$last_success" || true
done < <(emit_source_rows)
printf 'finished_at=%s\n' "$(date -u +%FT%TZ)" >> "$STATUS_DIR/collection-$RUN_ID.env"
printf '%s\n' "$RUN_ID"
