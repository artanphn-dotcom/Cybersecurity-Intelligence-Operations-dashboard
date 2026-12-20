#!/usr/bin/env python3
"""Normalize source payloads, correlate KEV data, and persist intelligence in SQLite."""
from __future__ import annotations

import argparse
import calendar
import datetime as dt
import hashlib
import html
import json
import re
import sqlite3
import sys
import time
import urllib.parse
try:
    from defusedxml import ElementTree as ET
except ImportError:  # Fail closed rather than parsing untrusted XML unsafely.
    ET = None  # type: ignore[assignment]
from pathlib import Path
from typing import Any

UTC = dt.timezone.utc
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
CVSS_RE = re.compile(r"(?:CVSS|v3\.1|v3 score)[^0-9]{0,12}(\d{1,2}\.\d)", re.I)

# --- News classification ----------------------------------------------------
# Order matters: first matching category wins. Each category lists the
# keywords that place a story there. Severity is scored from the same text.
NEWS_CATEGORIES = (
    ("Microsoft 365 / Outlook", ("microsoft 365", "m365", "outlook", "teams", "exchange server", "msteams", "microsoft admin", "powerplatform", "power bi", "dynamics 365")),
    ("SaaS / Applications", ("saas", "chatgpt", "copilot", "openai", "anthropic", "zoom", "slack", "notion", "asana", "hubspot", "salesforce", "workday", "figma", "linear", "airtable", "jira", "confluence", "github", "gitlab", "linear.app", "canva")),
    ("Cloud", ("aws", "azure", "gcp", "google cloud", "cloudflare", "vmware", "kubernetes", "k8s", "docker", "container", "serverless", "s3 bucket", "cloud storage", "virtual machine", "hypervisor", "vcenter", "vcenter", "oracle cloud", "ibm cloud", "digitalocean", "hetzner", "hetzner cloud", "cloud", "virtualiz")),
    ("Infrastructure", ("router", "firewall", "switch", "load balancer", "network device", "iis", "web server", "apache", "nginx", "data center", "datacentre", "dns", "ssl", "certificate", "cable", "subsea", "isp", "modem", "ont", "modbus", "scada", "ics", "siem", "soc", "edge device", "gateway", "appliance", "server", "database", "kernel", "linux", "windows server", "postgres", "mysql", "mongodb", "redis", "oracle database")),
    ("Cybersecurity", ("security", "cve", "vulnerab", "exploit", "cisa", "kev", "patch", "advisory", "threat", "attacker", "hack", "ransomware", "malware", "phishing", "breach", "zero-day", "cyberattack", "intrusion", "ddos", "botnet", "spyware", "attack")),
    ("General IT", ("software", "technology", "outage", "maintenance", "service", "data", "update", "release", "feature", "roadmap", "research", "study", "survey")),
)

# Signal words that push a story up in severity, strongest first.
SEVERITY_SIGNALS = (
    ("CRITICAL", ("active exploit", "exploit in the wild", "actively exploit", "zero-day", "zero day", "zeroday", "critical vulnerability", "critical flaw", "critical bug", "rce", "remote code execution", "unauthenticated", "nation-state", "nation state", "apsc", "critical infrastructure", "data exfiltrat", "backdoor", "admin backdoor", "arbitrary code execution", "unrestricted file upload", "critical cvss", "9.8", "10.0")),
    ("HIGH", ("exploit", "breach", "ransomware", "ransom", "phishing", "malware", "backdoor", "vulnerab", "cve", "cvss", "patch", "advisory", "disrupt", "offline", "taken offline", "compromis", "leak", "expos", "attacker", "attack", "zero", "supply chain", "skimmer", "botnet", "ddos", "intrusion", "root access", "privilege escalation", "sandbox escape", "path traversal")),
    ("MEDIUM", ("maintenance", "scheduled", "resolved", "service", "incident", "degradation", "latency", "error", "issue", "update", "release", "feature", "roadmap", "predict", "research", "sponsored", "study", "survey")),
)


def classify_news(title: str, summary: str) -> tuple[str, str, str]:
    """Return (severity, category, impact) for a story with no CVSS score."""
    text = f" {title} {summary} ".lower()
    # Category: first match wins; fall back to General IT for anything that is
    # clearly not a plain product-status note.
    category = "General IT"
    for cat, needles in NEWS_CATEGORIES:
        if any(n in text for n in needles):
            category = cat
            break
    # Severity: start at MEDIUM and escalate on the first matching signal set.
    severity = "MEDIUM"
    for level, needles in SEVERITY_SIGNALS:
        if any(n in text for n in needles):
            severity = level
            break
    else:
        severity = "INFORMATIONAL"
    # Impact is the editorial actionability tier, separate from CVSS severity.
    if severity in ("CRITICAL", "HIGH"):
        impact = "IMMEDIATE" if severity == "CRITICAL" else "ELEVATED"
    elif "maintain" in text or "resolved" in text or "scheduled" in text:
        impact = "MONITOR"
    else:
        impact = "MONITOR"
    return severity, category, impact



def now_utc() -> dt.datetime:
    return dt.datetime.now(UTC)


def iso(value: dt.datetime) -> str:
    return value.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_date(value: Any) -> dt.datetime | None:
    if not value:
        return None
    if isinstance(value, (int, float)):
        try:
            return dt.datetime.fromtimestamp(value, UTC)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
        return (parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed).astimezone(UTC)
    except ValueError:
        pass
    for fmt in ("%a, %d %b %Y %H:%M:%S %z", "%a, %d %b %Y %H:%M:%S GMT", "%Y-%m-%d"):
        try:
            parsed = dt.datetime.strptime(str(value), fmt)
            return (parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed).astimezone(UTC)
        except ValueError:
            continue
    return None


def text_content(element: ET.Element | None) -> str:
    if element is None:
        return ""
    return " ".join("".join(element.itertext()).split())


def child_text(element: ET.Element, names: tuple[str, ...]) -> str:
    for child in list(element):
        local = child.tag.rsplit("}", 1)[-1].lower()
        if local in names:
            value = text_content(child)
            if value:
                return value
    return ""


def parse_rss(payload: bytes) -> list[dict[str, Any]]:
    if ET is None:
        raise RuntimeError("defusedxml is required to parse RSS safely")
    text = payload.lstrip()
    if not text.startswith(b"<?xml") and not text.startswith(b"<"):
        return []
    try:
        root = ET.fromstring(text)
    except (ET.ParseError, ValueError, RecursionError):
        return []
    entries = [e for e in root.iter() if e.tag.rsplit("}", 1)[-1].lower() in {"item", "entry"}]
    result: list[dict[str, Any]] = []
    for item in entries:
        title = child_text(item, ("title",))
        summary = child_text(item, ("description", "summary", "content", "encoded"))
        link = child_text(item, ("link",))
        if not link:
            for node in list(item):
                if node.tag.rsplit("}", 1)[-1].lower() == "link" and node.attrib.get("href"):
                    link = node.attrib["href"]
                    break
        published = child_text(item, ("pubdate", "published", "updated", "date"))
        result.append({"title": title, "description": summary, "url": link, "published": published})
    return result


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def severity_from_cvss(score: float | None) -> str:
    if score is None:
        return "INFORMATIONAL"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "INFORMATIONAL"


def clean_text(value: Any, limit: int = 4000) -> str:
    raw = re.sub(r"<[^>]+>", " ", str(value or ""))
    return " ".join(raw.split())[:limit]


def source_key(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")


def read_status(status_file: Path) -> list[dict[str, Any]]:
    rows = []
    if not status_file.exists():
        return rows
    for line in status_file.read_text(encoding="utf-8").splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def db_connect(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS items (
      id TEXT PRIMARY KEY,
      kind TEXT NOT NULL,
      dedupe_key TEXT NOT NULL DEFAULT '',
      title TEXT NOT NULL,
      summary TEXT NOT NULL DEFAULT '',
      url TEXT NOT NULL DEFAULT '',
      source TEXT NOT NULL,
      published_at TEXT,
      updated_at TEXT,
      cvss REAL,
      severity TEXT NOT NULL DEFAULT 'INFORMATIONAL',
      cve_id TEXT,
      affected TEXT NOT NULL DEFAULT '',
      cwe TEXT NOT NULL DEFAULT '',
      exploited INTEGER NOT NULL DEFAULT 0,
      kev_due_date TEXT NOT NULL DEFAULT '',
      impact TEXT NOT NULL DEFAULT 'MONITOR',
      category TEXT NOT NULL DEFAULT 'General IT',
      tags TEXT NOT NULL DEFAULT '[]',
      first_seen TEXT NOT NULL,
      last_seen TEXT NOT NULL,
      raw_json TEXT NOT NULL DEFAULT '{}'
    );
    CREATE INDEX IF NOT EXISTS idx_items_kind_published ON items(kind, published_at);
    CREATE INDEX IF NOT EXISTS idx_items_cve ON items(cve_id);
    CREATE TABLE IF NOT EXISTS runs (
      run_id TEXT PRIMARY KEY, started_at TEXT, completed_at TEXT, item_count INTEGER,
      cve_count INTEGER, incident_count INTEGER, source_failures INTEGER, report_path TEXT
    );
    CREATE TABLE IF NOT EXISTS source_state (
      source_id TEXT PRIMARY KEY,
      source_name TEXT NOT NULL DEFAULT '',
      last_success TEXT,
      last_failure TEXT,
      consecutive_failures INTEGER NOT NULL DEFAULT 0,
      note TEXT
    );
    """)
    return conn


def get_source_state_row(conn: sqlite3.Connection, source_id: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM source_state WHERE source_id = ?", (source_id,)).fetchone()


def get_source_state(conn: sqlite3.Connection, source_id: str) -> str:
    row = get_source_state_row(conn, source_id)
    return row["last_success"] if row and row["last_success"] else ""


def record_source_state(conn: sqlite3.Connection, source_id: str, source_name: str, ok: bool, now: str) -> None:
    """Update source health: reset on success, increment on failure."""
    row = get_source_state_row(conn, source_id)
    if ok:
        last_success, last_failure, consecutive = now, "", 0
    else:
        last_success = row["last_success"] if row else ""
        last_failure, consecutive = now, (row["consecutive_failures"] if row else 0) + 1
    note = "ok" if ok else (f"down since {last_failure}" if consecutive == 1 else f"failed {consecutive} consecutive run(s)")
    conn.execute(
        "INSERT INTO source_state (source_id, source_name, last_success, last_failure, consecutive_failures, note) "
        "VALUES (?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(source_id) DO UPDATE SET source_name=excluded.source_name, last_success=excluded.last_success, "
        "last_failure=excluded.last_failure, consecutive_failures=excluded.consecutive_failures, note=excluded.note",
        (source_id, source_name, last_success, last_failure, consecutive, note),
    )


def _column_exists(conn: sqlite3.Connection, table: str, name: str) -> bool:
    return conn.execute("SELECT 1 FROM pragma_table_info(?) WHERE name = ?", (table, name)).fetchone() is not None


def upsert(conn: sqlite3.Connection, item: dict[str, Any]) -> None:
    existing = conn.execute("SELECT first_seen FROM items WHERE id = ?", (item["id"],)).fetchone()
    first_seen = existing["first_seen"] if existing else item["first_seen"]
    item["first_seen"] = first_seen
    columns = [c for c in item if _column_exists(conn, "items", c)]
    if not columns:
        return # Should not happen, but skip if no valid columns to insert/update.
    placeholders = ",".join("?" for _ in columns)
    updates = ",".join(f"{col}=excluded.{col}" for col in columns if col not in {"id", "first_seen"})
    conn.execute(f"INSERT INTO items ({','.join(columns)}) VALUES ({placeholders}) ON CONFLICT(id) DO UPDATE SET {updates}", [item[col] for col in columns])


def make_id(kind: str, title: str, url: str) -> str:
    return hashlib.sha256(f"{kind}|{title.lower().strip()}|{url}".encode()).hexdigest()


def dedupe_key_for(kind: str, cve_id: str, title: str) -> str:
    """Stable key used to collapse the same story across feeds.

    CVE/KEV keep their stable identifier; news dedupes on normalized title
    so the same story reported by two publishers appears once.
    """
    if kind == "cve":
        return f"cve:{cve_id}"
    if kind == "kev":
        return f"kev:{cve_id}"
    normalized_title = re.sub(r"[^a-z0-9]+", " ", title.lower()).strip()
    return f"story:{normalized_title}"


def nvd_items(path: Path, source: str, cutoff: dt.datetime) -> list[dict[str, Any]]:
    try:
        payload = load_json(path)
    except (OSError, json.JSONDecodeError):
        return []
    result = []
    for wrapper in payload.get("vulnerabilities", []):
        cve = wrapper.get("cve", {})
        cve_id = cve.get("id", "")
        published = parse_date(cve.get("published"))
        modified = parse_date(cve.get("lastModified"))
        if not cve_id or not published or published < cutoff:
            continue
        desc = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        metrics = cve.get("metrics", {})
        cvss = None
        vector = ""
        for metric_name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(metric_name):
                metric = metrics[metric_name][0]
                data = metric.get("cvssData", {})
                cvss = data.get("baseScore")
                vector = data.get("vectorString", "")
                break
        products = []
        for node in cve.get("configurations", []):
            for item in node.get("nodes", []):
                for match in item.get("cpeMatch", []):
                    criteria = match.get("criteria", "")
                    parts = criteria.split(":")
                    if len(parts) > 4 and parts[3] != "*":
                        products.append(f"{parts[3]} {parts[4] if len(parts) > 4 else ''}".strip())
        cwes = []
        for weakness in cve.get("weaknesses", []):
            cwes.extend(d.get("value", "") for d in weakness.get("description", []) if d.get("lang") == "en")
        _, category, _ = classify_news(cve_id, desc)
        result.append({
            "id": cve_id, "kind": "cve", "title": cve_id, "summary": clean_text(desc),
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}", "source": source,
            "published_at": iso(published), "updated_at": iso(modified or published),
            "cvss": cvss, "severity": severity_from_cvss(cvss), "cve_id": cve_id,
            "affected": ", ".join(sorted(set(products)))[:1000], "cwe": ", ".join(sorted(set(cwes))),
            "exploited": 0, "kev_due_date": "", "impact": "PATCH" if (cvss or 0) >= 7 else "MONITOR",
            "category": category, "tags": json.dumps(["cve", severity_from_cvss(cvss).lower(), "nvd"]),
            "first_seen": iso(now_utc()), "last_seen": iso(now_utc()),
            "dedupe_key": dedupe_key_for("cve", cve_id, cve_id),
            "raw_json": json.dumps({"vector": vector}, ensure_ascii=False)
        })
    return result


def kev_items(path: Path, source: str) -> list[dict[str, Any]]:
    try:
        payload = load_json(path)
    except (OSError, json.JSONDecodeError):
        return []
    result = []
    for entry in payload.get("vulnerabilities", []):
        cve_id = entry.get("cveID", "")
        if not cve_id:
            continue
        published = parse_date(entry.get("dateAdded")) or now_utc()
        due = entry.get("dueDate", "")
        result.append({
            "id": f"kev:{cve_id}", "kind": "kev", "title": f"{cve_id} in CISA KEV",
            "summary": clean_text(entry.get("shortDescription", "")), "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "source": source, "published_at": iso(published), "updated_at": iso(published), "cvss": None,
            "severity": "CRITICAL", "cve_id": cve_id, "affected": clean_text(entry.get("product", "")),
            "cwe": "", "exploited": 1, "kev_due_date": due, "impact": "IMMEDIATE",
            "category": "Cybersecurity",
            "tags": json.dumps(["kev", "exploited", "critical"]), "first_seen": iso(now_utc()), "last_seen": iso(now_utc()),
            "dedupe_key": dedupe_key_for("kev", cve_id, cve_id),
            "raw_json": json.dumps(entry, ensure_ascii=False)
        })
    return result


def rss_items(path: Path, source: str, cutoff: dt.datetime) -> list[dict[str, Any]]:
    try:
        entries = parse_rss(path.read_bytes())
    except (OSError, RuntimeError, ValueError):
        return []
    result = []
    for entry in entries:
        published = parse_date(entry.get("published"))
        if not published or published < cutoff or not entry.get("title"):
            continue
        title = clean_text(entry["title"], 500)
        summary = clean_text(entry.get("description", ""))
        url = entry.get("url", "")
        # Drop obvious non-security/status noise from mixed publisher feeds.
        title_summary = f"{title} {summary}".lower()
        security_terms = ("security", "cyber", "cve", "vulnerab", "exploit", "attack", "breach", "malware", "phishing", "ransom", "threat", "zero-day", "backdoor", "patch", "advisory", "hack", "ddos", "botnet", "privacy", "data leak")
        status_terms = ("maintenance", "scheduled maintenance", "service degradation", "service status", "resolved", "outage", "incident")
        if not any(term in title_summary for term in security_terms) and not any(term in title_summary for term in status_terms):
            continue
        cves = sorted(set(x.upper() for x in CVE_RE.findall(f"{title} {summary}")))
        lower = f"{title} {summary}".lower()
        tags = ["news"]
        for term, tag in (("ransomware", "ransomware"), ("zero-day", "zero-day"), ("zeroday", "zero-day"), ("breach", "breach"), ("phishing", "phishing"), ("malware", "malware"), ("exploit", "exploit"), ("active exploitation", "exploited")):
            if term in lower and tag not in tags:
                tags.append(tag)
        # If the article cites a CVSS number, use it directly; otherwise classify.
        cvss_matches = CVSS_RE.findall(f"{title} {summary}")
        cvss_score = float(cvss_matches[-1]) if cvss_matches else None
        if cvss_score is not None:
            severity = severity_from_cvss(cvss_score)
        else:
            severity, _, _ = classify_news(title, summary)
        _, category, impact = classify_news(title, summary)
        if cvss_score is not None:
            impact = "IMMEDIATE" if cvss_score >= 9.0 else "ELEVATED" if cvss_score >= 7.0 else "MONITOR"
        for sig in ("ransomware", "zero-day", "exploited", "breach"):
            if sig in tags:
                impact = "IMMEDIATE" if impact != "IMMEDIATE" else impact
                break
        result.append({
            "id": make_id("incident", title, url), "kind": "incident", "title": title,
            "summary": summary, "url": url, "source": source, "published_at": iso(published), "updated_at": iso(published),
            "cvss": cvss_score, "severity": severity, "cve_id": cves[0] if cves else "",
            "affected": "", "cwe": "", "exploited": int("exploited" in tags or "zero-day" in tags), "kev_due_date": "",
            "impact": impact, "category": category, "tags": json.dumps(tags),
            "first_seen": iso(now_utc()), "last_seen": iso(now_utc()),
            "dedupe_key": dedupe_key_for("incident", "", title),
            "raw_json": json.dumps(entry, ensure_ascii=False)
        })
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--run-id", required=True)
    args = parser.parse_args()
    root: Path = args.root.resolve()
    run_dir = root / "data" / "raw" / args.run_id
    conn = db_connect(root / "data" / "intelligence.db")
    # Backfill the category column on databases created before it was added.
    conn.execute("ALTER TABLE items ADD COLUMN category TEXT NOT NULL DEFAULT 'General IT'") if not _column_exists(conn, "items", "category") else None
    conn.execute("ALTER TABLE items ADD COLUMN dedupe_key TEXT NOT NULL DEFAULT ''") if not _column_exists(conn, "items", "dedupe_key") else None
    conn.execute("CREATE INDEX IF NOT EXISTS idx_items_dedupe_key ON items(dedupe_key)")
    # Backfill source_state table with new columns on databases created before it was expanded.
    conn.execute("ALTER TABLE source_state ADD COLUMN source_name TEXT NOT NULL DEFAULT ''") if not _column_exists(conn, "source_state", "source_name") else None
    conn.execute("ALTER TABLE source_state ADD COLUMN last_failure TEXT") if not _column_exists(conn, "source_state", "last_failure") else None
    conn.execute("ALTER TABLE source_state ADD COLUMN consecutive_failures INTEGER NOT NULL DEFAULT 0") if not _column_exists(conn, "source_state", "consecutive_failures") else None
    # Backfill dedupe_key on rows created before the column existed so the
    # report generator can trust the DB as the single source of truth.
    stale = conn.execute("SELECT id, kind, cve_id, title FROM items WHERE dedupe_key = ''").fetchall()
    for row in stale:
        key = dedupe_key_for(row["kind"], row["cve_id"] or "", row["title"] or "")
        conn.execute("UPDATE items SET dedupe_key = ? WHERE id = ?", (key, row["id"]))
    conn.commit()
    cutoff_hours = 24
    source_names: dict[str, str] = {}
    try:
        source_config = load_json(root / "config" / "sources.json")
        cutoff_hours = int(source_config.get("window_hours", 24))
        for entry in source_config.get("rss", []):
            source_names[re.sub(r"[^a-z0-9]+", "_", entry["name"].lower()).strip("_")] = entry["name"]
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError):
        pass
    cutoff = now_utc() - dt.timedelta(hours=cutoff_hours)
    collected: list[dict[str, Any]] = []
    for path in run_dir.glob("*.data"):
        key = path.stem
        if key == "nvd":
            collected.extend(nvd_items(path, "NIST NVD", cutoff))
        elif key == "cisa_kev":
            collected.extend(kev_items(path, "CISA KEV"))
        else:
            collected.extend(rss_items(path, source_names.get(key, key.replace("_", " ").title()), cutoff))
    # One source of truth: collapse repeated feed entries by a stable key so the
    # DB itself enforces the invariant and the report generator can trust it.
    # CVE/KEV keep their stable identifier; news dedupes on normalized title.
    deduped: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in collected:
        key = item.get("dedupe_key", "")
        if not key:
            key = dedupe_key_for(item["kind"], item.get("cve_id", ""), item.get("title", ""))
            item["dedupe_key"] = key
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    collected = deduped
    kev_ids = {row["cve_id"] for row in collected if row["kind"] == "kev"}
    if kev_ids:
        # Match against the full historical KEV catalog, not just this run's KEV items.
        kev_ids = {row["cve_id"] for row in conn.execute("SELECT cve_id FROM items WHERE kind = 'kev' AND cve_id IS NOT NULL")}
        for item in collected:
            if item["kind"] == "cve" and item["cve_id"] in kev_ids:
                item["exploited"] = 1
                item["impact"] = "IMMEDIATE"
                item["tags"] = json.dumps(sorted(set(json.loads(item["tags"]) + ["kev", "exploited"])))
    for item in collected:
        upsert(conn, item)
    # Track per-source health in source_state so the report can surface which
    # feeds have been dead for how long, not just "N failed in the last run".
    status_rows = read_status(root / "data" / "status" / f"status-{args.run_id}.jsonl")
    now = iso(now_utc())
    for row in status_rows:
        sid = row.get("source_id", "")
        if not sid:
            continue
        record_source_state(conn, sid, row.get("source_name", sid), row.get("status") == "ok", now)
    failures = sum(1 for row in status_rows if row.get("status") != "ok")
    conn.execute("INSERT OR REPLACE INTO runs VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (args.run_id, iso(now_utc()), iso(now_utc()), len(collected), sum(i["kind"] == "cve" for i in collected), sum(i["kind"] == "incident" for i in collected), failures, ""))
    # Prune run metadata older than 14 days; item history is kept indefinitely.
    conn.execute("DELETE FROM runs WHERE started_at < ?", (iso(now_utc() - dt.timedelta(days=14)),))
    conn.commit()
    print(json.dumps({"run_id": args.run_id, "items": len(collected), "failures": failures}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
