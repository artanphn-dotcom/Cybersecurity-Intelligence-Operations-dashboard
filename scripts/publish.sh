#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
SOURCE="$ROOT_DIR/reports/index.html"
PUBLIC="$ROOT_DIR/index.html"
LOG_FILE="$ROOT_DIR/logs/execution.log"
LOCK_FILE="$ROOT_DIR/data/.publish.lock"
BRANCH="$(git -C "$ROOT_DIR" symbolic-ref --quiet --short HEAD)"

log() {
  printf '[%s] publish: %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$LOG_FILE"
}

fail() {
  log "ERROR: $*"
  exit 1
}

[[ -n "$BRANCH" ]] || fail "detached HEAD; cannot determine branch"
[[ "$BRANCH" == "main" ]] || fail "publishing is restricted to main; current branch is $BRANCH"
[[ -s "$SOURCE" ]] || fail "generated report is missing or empty: $SOURCE"

mkdir -p "$ROOT_DIR/logs" "$ROOT_DIR/data"
exec 8>"$LOCK_FILE"
flock -n 8 || { log "another publish is already running; skipping"; exit 0; }

# This publisher is only allowed to push index.html — the public dashboard.
# Manual commits of other files are left in place; a human pushes them
# separately instead of the cron pipeline sweeping them up.
push_public_commits() {
  local remote_ref="origin/$BRANCH" ahead
  if ! git -C "$ROOT_DIR" rev-parse --verify "$remote_ref" >/dev/null 2>&1; then
    log "remote tracking ref $remote_ref is unavailable; attempting push"
    git -C "$ROOT_DIR" push origin "$BRANCH" >> "$LOG_FILE" 2>&1 || fail "git push failed"
    log "published pending commits to origin/$BRANCH"
    return 0
  fi
  ahead="$(git -C "$ROOT_DIR" rev-list --count "$remote_ref..$BRANCH")"
  if (( ahead > 0 )); then
    # Verify every pending commit only touches index.html.
    local bad
    bad="$(git -C "$ROOT_DIR" diff --name-only "$remote_ref..$BRANCH" | grep -v '^index.html$' || true)"
    if [[ -n "$bad" ]]; then
      log "pending commits include non-dashboard files ($bad); leaving them for a manual push"
      return 0
    fi
    git -C "$ROOT_DIR" push origin "$BRANCH" >> "$LOG_FILE" 2>&1 || fail "git push failed"
    log "published $ahead pending commit(s) to origin/$BRANCH"
  else
    log "no dashboard change and no pending commits; nothing to publish"
  fi
}

if [[ -f "$PUBLIC" ]] && cmp -s "$SOURCE" "$PUBLIC"; then
  push_public_commits
  exit 0
fi

cp -- "$SOURCE" "$PUBLIC"
[[ -s "$PUBLIC" ]] || fail "root dashboard copy is missing or empty: $PUBLIC"

# Stage exactly the public dashboard. Do not stage runtime, database, log, or config files.
git -C "$ROOT_DIR" add -- "$PUBLIC"
staged="$(git -C "$ROOT_DIR" diff --cached --name-only --diff-filter=ACMRTUXB)"
[[ "$staged" == "index.html" ]] || {
  git -C "$ROOT_DIR" reset -- "$PUBLIC" >/dev/null 2>&1 || true
  fail "unexpected staged files: ${staged:-none}"
}

if git -C "$ROOT_DIR" diff --cached --quiet -- "$PUBLIC"; then
  git -C "$ROOT_DIR" reset -- "$PUBLIC" >/dev/null 2>&1 || true
  push_public_commits
  exit 0
fi

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
git -C "$ROOT_DIR" commit --only index.html -m "Update public threat intelligence dashboard (run ${RUN_ID})" >> "$LOG_FILE" 2>&1 || fail "git commit failed"
git -C "$ROOT_DIR" push origin "$BRANCH" >> "$LOG_FILE" 2>&1 || fail "git push failed; local commit was created but not published"
log "published index.html to origin/$BRANCH (run ${RUN_ID})"
