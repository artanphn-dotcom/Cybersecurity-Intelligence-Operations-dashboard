#!/usr/bin/env bash
set -Eeuo pipefail

fetch_url() {
  local url="$1" output="$2" timeout="${3:-30}" retries="${4:-3}" attempt=1
  local delay=2 code
  mkdir -p "$(dirname -- "$output")"
  while (( attempt <= retries )); do
    code="$(curl --silent --location \
      --connect-timeout 10 --max-time "$timeout" \
      --retry 0 --user-agent "cyber-threat-intelligence/1.0" \
      --output "$output" --write-out '%{http_code}' -- "$url" || printf '000')"
    if [[ "$code" =~ ^[23] ]]; then
      return 0
    fi
    rm -f -- "$output"
    if (( attempt < retries )); then
      # 429 (rate-limited) and 000 (timeout/connection reset) back off longer;
      # other 4xx/5xx wait a short fixed interval before retrying.
      if [[ "$code" == "429" || "$code" == "000" ]]; then
        sleep "$delay"; delay=$((delay * 4))
      else
        sleep 2
      fi
    fi
    attempt=$((attempt + 1))
  done
  return 1
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  fetch_url "$@"
fi
