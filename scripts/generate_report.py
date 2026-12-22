#!/usr/bin/env python3
"""Generate a self-contained SOC-style HTML dashboard from the SQLite history."""
from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any

UTC = dt.timezone.utc


def esc(value: Any) -> str:
    return html.escape(str(value or ""), quote=True)


def short(value: str, length: int = 260) -> str:
    value = " ".join(str(value or "").split())
    return value if len(value) <= length else value[: length - 1].rstrip() + "…"


def db_rows(conn: sqlite3.Connection, query: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
    return conn.execute(query, params).fetchall()


def relevance_for(row: sqlite3.Row) -> str:
    text = f"{row['title']} {row['summary']} {row['affected']} {row['category']}".lower()
    relevant = ("windows", "macos", "android", "ios", "chrome", "firefox", "browser", "router", "wifi", "password", "identity", "email", "outlook", "microsoft 365", "personal data", "credential", "home network")
    potential = ("cloud", "saas", "github", "kubernetes", "linux", "apache", "nginx", "database", "vpn", "firewall", "server", "supply chain", "phishing", "ransomware")
    if any(term in text for term in relevant):
        return "Relevant"
    if any(term in text for term in potential):
        return "Potentially Relevant"
    return "General Awareness"


def threat_explanation(row: sqlite3.Row) -> str:
    if row['exploited']:
        return "Known or suspected exploitation signal. Confirm whether the affected product exists in your environment and prioritize vendor guidance."
    if row['kind'] == 'cve' and row['cvss'] is not None:
        return f"CVSS {row['cvss']} indicates technical severity; exposure depends on whether the affected product and vulnerable configuration are present."
    if row['severity'] in ('CRITICAL', 'HIGH'):
        return "Editorially prioritized from source language such as exploitation, breach, ransomware, or remote code execution. Review the original source before acting."
    return "General security awareness item. Keep it for context unless it matches your products, accounts, or services."


def normalized_stories(rows: list[sqlite3.Row]) -> list[sqlite3.Row]:
    """Collapse duplicate stories using the stable dedupe_key stored in the DB.

    The ingest step (process_data.py) is the single source of truth for
    deduplication: CVE/KEV rows keep their stable identifier, news rows
    dedupe on normalized title. This function only reads the key back.
    """
    seen: set[str] = set()
    result: list[sqlite3.Row] = []
    for row in rows:
        key = row['dedupe_key'] if 'dedupe_key' in row.keys() else ''
        if not key:
            # Fallback for legacy rows before the column was backfilled.
            if row['kind'] in ('cve', 'kev') and row['cve_id']:
                key = f"cve:{row['cve_id']}"
            else:
                key = "story:" + " ".join(''.join(ch.lower() if ch.isalnum() else ' ' for ch in row['title']).split())
        if key in seen:
            continue
        seen.add(key)
        result.append(row)
    return result


def trend_svg(rows: list[sqlite3.Row], window_hours: int) -> str:
    now = dt.datetime.now(UTC)
    buckets = []
    for offset in range(5, -1, -1):
        start = now - dt.timedelta(hours=(offset + 1) * window_hours / 6)
        end = now - dt.timedelta(hours=offset * window_hours / 6)
        count = 0
        for row in rows:
            value = row['published_at'] or row['updated_at'] or ''
            parsed = dt.datetime.fromisoformat(value.replace('Z', '+00:00')) if value else None
            if parsed and start <= parsed <= end:
                count += 1
        buckets.append((end.strftime('%H:%M'), count))
    max_value = max((v for _, v in buckets), default=1) or 1
    width, height, left, bottom = 520, 160, 30, 25
    points = []
    for i, (_, value) in enumerate(buckets):
        x = left + i * (width - left - 12) / max(len(buckets) - 1, 1)
        y = 12 + (height - bottom - 12) * (1 - value / max_value)
        points.append((x, y))
    polyline = ' '.join(f'{x:.1f},{y:.1f}' for x, y in points)
    labels = ''.join(f'<text x="{x:.1f}" y="{height - 5}" class="axis">{esc(label)}</text>' for (label, _), (x, _) in zip(buckets, points))
    grid = ''.join(f'<line x1="{left}" y1="{12 + i * (height - bottom - 12) / 3:.1f}" x2="{width - 12}" y2="{12 + i * (height - bottom - 12) / 3:.1f}" class="trend-grid" />' for i in range(4))
    return f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="Story volume trend"><title>Story volume trend</title>{grid}<polyline points="{polyline}" class="trend-line" />{labels}</svg>'


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--run-id", default="")
    args = parser.parse_args()
    root = args.root.resolve()
    db_path = root / "data" / "intelligence.db"
    report_path = root / "reports" / "index.html"
    configured_source_count = 0
    try:
        source_config = json.loads((root / "config" / "sources.json").read_text(encoding="utf-8"))
        configured_source_count = len(source_config.get("rss", [])) + sum(1 for key, value in source_config.items() if key != "rss" and isinstance(value, dict) and value.get("enabled"))
    except (OSError, json.JSONDecodeError, TypeError):
        pass
    report_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row

    window_hours = 48
    try:
        window_hours = int(json.loads((root / "config" / "sources.json").read_text()).get("window_hours", 48))
    except (OSError, json.JSONDecodeError, ValueError):
        pass
    cutoff = (dt.datetime.now(UTC) - dt.timedelta(hours=window_hours)).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    incidents = normalized_stories(db_rows(conn, "SELECT * FROM items WHERE kind = 'incident' AND published_at >= ? ORDER BY published_at DESC", (cutoff,)))
    cves = normalized_stories(db_rows(conn, "SELECT * FROM items WHERE kind = 'cve' AND COALESCE(published_at, updated_at) >= ? ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END, cvss DESC, published_at DESC", (cutoff,)))
    kev = db_rows(conn, "SELECT * FROM items WHERE (kind = 'kev' AND COALESCE(updated_at, published_at) >= ?) OR (exploited = 1 AND kind = 'incident') ORDER BY published_at DESC LIMIT 50", (cutoff,))
    latest_run = db_rows(conn, "SELECT * FROM runs ORDER BY completed_at DESC LIMIT 1")
    latest_run = latest_run[0] if latest_run else None

    all_stories = list(incidents) + list(cves)
    severity_counts = Counter(row["severity"] for row in all_stories)
    category_counts = Counter(row["category"] for row in all_stories)
    source_counts = Counter(row["source"] for row in all_stories)
    failed_sources = latest_run["source_failures"] if latest_run else 0
    total_sources = configured_source_count or (len(source_counts) + (1 if failed_sources else 0))
    successful_sources = max(total_sources - failed_sources, 0)

    summary = {
        "total": len(all_stories),
        "critical": severity_counts.get("CRITICAL", 0),
        "high": severity_counts.get("HIGH", 0),
        "medium": severity_counts.get("MEDIUM", 0),
        "info": severity_counts.get("INFORMATIONAL", 0) + severity_counts.get("LOW", 0),
        "exploited": sum(row["exploited"] for row in all_stories),
        "zerodays": sum("zero-day" in json.loads(row["tags"] or "[]") for row in incidents),
        "active_camps": sum("exploited" in json.loads(row["tags"] or "[]") for row in incidents),
    }

    priority = sorted(all_stories, key=lambda r: (0 if r["impact"] == "IMMEDIATE" else 1 if r["severity"] == "CRITICAL" else 2 if r["severity"] == "HIGH" else 3 if r["impact"] == "ELEVATED" else 4, r["published_at"] or ""))[:8]

    actions: list[tuple[str, str]] = []
    if summary["exploited"]:
        actions.append(("Immediate", "Validate CISA KEV and active-exploitation matches against your asset inventory; patch or isolate affected systems first."))
    if summary["critical"]:
        actions.append(("Patch queue", "Prioritize CRITICAL and HIGH CVEs, then confirm compensating controls for internet-facing software."))
    if summary["active_camps"]:
        actions.append(("Detection", "Review endpoint, identity, and backup telemetry for active campaign signals and unusual administrative activity."))
    if summary["zerodays"]:
        actions.append(("Zero-day watch", "Track newly disclosed zero-day exploitation; apply emergency mitigations where vendor guidance exists."))
    actions.append(("Coverage", f"{failed_sources} source(s) failed in the last run. Re-check connectivity before acting on gaps."))

    # Build the interactive feed cards. All data is embedded as JSON so the
    # browser can filter/sort/search client-side without a server.
    feed_items = []
    for row in all_stories:
        feed_items.append({
            "id": row["id"],
            "severity": row["severity"],
            "category": row["category"],
            "title": row["title"],
            "summary": short(row["summary"], 400),
            "source": row["source"],
            "date": row["published_at"] or "",
            "url": row["url"],
            "impact": row["impact"],
            "exploited": bool(row["exploited"]),
            "cvss": row["cvss"],
            "cve": row["cve_id"] or "",
            "relevance": relevance_for(row),
            "explanation": threat_explanation(row),
            "read_key": f"threat-read-{row['id']}",
        })

    categories = sorted(category_counts, key=lambda c: category_counts[c], reverse=True)
    sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]
    sev_labels = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "INFORMATIONAL": "Informational"}
    cat_options = "".join(f'<option value="{esc(c)}">{esc(c)}</option>' for c in categories)
    sev_options = "".join(f'<option value="{esc(s)}">{esc(sev_labels[s])}</option>' for s in sev_order)
    source_items = []
    for name in sorted(source_counts, key=source_counts.get, reverse=True):
        source_url = next((it["url"] for it in feed_items if it["source"] == name and it["url"]), "")
        source_items.append(
            f'<li class="source-item"><div><strong>{esc(name)}</strong><span>{source_counts[name]} items</span></div>'
            + (f'<a href="{esc(source_url)}" target="_blank" rel="noopener">{esc(source_url)}</a>' if source_url else '<span>No link</span>')
            + '</li>'
        )
    source_items_html = "".join(source_items) or '<li class="source-item"><div><strong>No sources in window</strong></div><span>—</span></li>'

    category_pills = "".join(f'<span class="category-pill">{esc(cat)} <strong>{count}</strong></span>' for cat, count in category_counts.most_common())

    priority_cards = "".join(
        f'''<article class="priority-card" data-severity="{esc(row['severity'])}" data-category="{esc(row['category'])}">
            <div class="priority-card-header">
                <span class="severity-badge severity-{esc(row['severity'].lower())}">{esc(sev_labels.get(row['severity'], row['severity']))}</span>
                <span class="category-tag">{esc(row['category'])}</span>
                <span class="relevance-tag">{esc(relevance_for(row))}</span>
            </div>
            <h3>{esc(row['title'])}</h3>
            <p>{esc(short(row['summary'], 160))}</p>
            <div class="priority-card-meta"><span>{esc(row['source'])}</span><time>{esc((row['published_at'] or '').replace('T',' ').replace('Z',' UTC'))}</time></div>
        </article>'''
        for row in priority
    ) or '<div class="empty">No stories in the current window.</div>'

    feed_html = "".join(
        f'''<article class="news-card" data-id="{esc(it['id'])}" data-severity="{esc(it['severity'])}" data-category="{esc(it['category'])}" data-relevance="{esc(it['relevance'])}" data-title="{esc(it['title'])}" data-source="{esc(it['source'])}" data-date="{esc(it['date'])}">
            <div class="news-card-header">
                <span class="severity-badge severity-{esc(it['severity'].lower())}">{esc(sev_labels.get(it['severity'], it['severity']))}</span>
                <span class="category-tag">{esc(it['category'])}</span>
                <span class="relevance-tag">{esc(it['relevance'])}</span>
            </div>
            <h3>{esc(it['title'])}</h3>
            <div class="news-card-meta"><span>{esc(it['source'])}</span><time>{esc(it['date'].replace('T',' ').replace('Z',' UTC'))}</time></div>
            <p class="news-summary">{esc(it['summary'])}</p>
            <div class="news-card-actions">
                <button type="button" class="toggle-details" aria-expanded="false">Explain threat</button>
                <button type="button" class="bookmark-button" aria-pressed="false" title="Bookmark this story">☆ Bookmark</button>
                <button type="button" class="read-button" aria-pressed="false">Mark read</button>
                <a href="{esc(it['url'])}" target="_blank" rel="noopener">Open source</a>
            </div>
            <div class="news-details" hidden><p><strong>Why it matters:</strong> {esc(it['explanation'])}</p><p><strong>Personal relevance:</strong> {esc(it['relevance'])}</p></div>
        </article>'''
        for it in sorted(feed_items, key=lambda x: x["date"], reverse=True)
    )

    priority_rows = [
        f'<tr><td>{esc(row["severity"])}</td><td>{esc(row["title"])}</td><td>{esc(row["source"])}</td><td>{esc(row["category"])}</td><td>{esc((row["published_at"] or "").replace("T"," ").replace("Z"," UTC"))}</td><td><a href="{esc(row["url"])}" target="_blank" rel="noopener">Open</a></td></tr>'
        for row in sorted(all_stories, key=lambda r: ({"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFORMATIONAL":4}.get(r["severity"], 9), r["published_at"] or ""), reverse=False)
        if row["severity"] in ("CRITICAL", "HIGH")
    ][:20]
    table_rows = "".join(priority_rows)
    vulnerability_rows = "".join(
        f'<tr><td><a href="{esc(row["url"])}" target="_blank" rel="noopener">{esc(row["cve_id"] or "—")}</a></td><td>{esc(row["cvss"] if row["cvss"] is not None else "—")}</td><td><span class="severity-badge severity-{esc(row["severity"].lower())}">{esc(row["severity"])}</span></td><td>{esc(row["affected"] or "Product details unavailable")}</td><td>{"Yes" if row["exploited"] else "No"}</td><td>{esc(row["kev_due_date"] or "—")}</td><td>{esc(short(row["summary"], 150))}</td></tr>'
        for row in (cves or kev)[:40]
    ) or '<tr><td colspan="7" class="empty">No CVE or KEV records matched the report window.</td></tr>'
    trend_markup = trend_svg(all_stories, window_hours)
    checklist = [
        ("Patch", "Review CRITICAL/HIGH records against devices, browsers, and software you actually use."),
        ("Accounts", "Use unique passwords, passkeys or MFA for email, identity, financial, and administrator accounts."),
        ("Updates", "Install operating system, browser, router, and application updates; remove unsupported software."),
        ("Recovery", "Confirm backups exist, restore testing is possible, and recovery codes are stored safely."),
        ("Awareness", "Treat unexpected links, invoices, login prompts, and urgency as phishing until verified."),
    ]
    checklist_html = "".join(f'<li><label><input type="checkbox" data-check="check-{i}"><span><strong>{esc(title)}</strong>{esc(text)}</span></label></li>' for i, (title, text) in enumerate(checklist))

    feed_items_json = json.dumps(feed_items, ensure_ascii=False)
    generated = dt.datetime.now(UTC).replace(microsecond=0)
    source_status = "Source status: " + (f"{failed_sources} unavailable" if failed_sources else "all configured sources returned")

    html_doc = f'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Cybersecurity Intelligence Brief</title>
<meta name="description" content="Personal cybersecurity intelligence dashboard with deduplicated stories, vulnerability intelligence, relevance labels, bookmarks, checklist, filters, and exports.">
<style>
:root {{
  /* Professional ops dashboard with refined spacing, modern cards, and strong hierarchy */
  --bg:#f8fafc; --bg-alt:#f1f5f9; --surface:#ffffff; --surface-strong:#f8fafc; --surface-soft:#f1f5f9; --line:#e2e8f0; --line-strong:#cbd5e1;
  --text:#0f172a; --muted:#64748b; --blue:#0066cc; --blue-strong:#0052a3; --navy:#001a4d;
  --critical:#dc2626; --high:#ea580c; --medium:#d97706; --low:#059669; --info:#0066cc; --good:#16a34a;
  --shadow:0 1px 3px rgba(0,0,0,.12), 0 4px 6px rgba(0,0,0,.05); --shadow-md:0 4px 12px rgba(0,0,0,.08), 0 8px 16px rgba(0,0,0,.04); --radius:12px;
  --display:'Space Grotesk',ui-sans-serif,system-ui,sans-serif; --body:'Inter',ui-sans-serif,system-ui,sans-serif; --mono:'IBM Plex Mono',ui-monospace,SFMono-Regular,monospace;
}}
@media (prefers-color-scheme:dark) {{ :root:not([data-theme="light"]) {{
  --bg:#0f172a; --bg-alt:#111827; --surface:#1e293b; --surface-strong:#0f172a; --surface-soft:#1e293b; --line:#334155; --line-strong:#475569;
  --text:#f1f5f9; --muted:#94a3b8; --blue:#3b82f6; --blue-strong:#60a5fa; --navy:#0f172a;
  --critical:#ef4444; --high:#f97316; --medium:#eab308; --low:#10b981; --info:#3b82f6; --good:#22c55e;
  --shadow:0 1px 3px rgba(0,0,0,.3), 0 4px 6px rgba(0,0,0,.2); color-scheme:dark; }} }}
:root[data-theme="dark"] {{
  --bg:#0f172a; --bg-alt:#111827; --surface:#1e293b; --surface-strong:#0f172a; --surface-soft:#1e293b; --line:#334155; --line-strong:#475569;
  --text:#f1f5f9; --muted:#94a3b8; --blue:#3b82f6; --blue-strong:#60a5fa; --navy:#0f172a;
  --critical:#ef4444; --high:#f97316; --medium:#eab308; --low:#10b981; --info:#3b82f6; --good:#22c55e;
  --shadow:0 1px 3px rgba(0,0,0,.3), 0 4px 6px rgba(0,0,0,.2); }}
* {{ box-sizing:border-box }} html {{ scroll-behavior:smooth }}
body {{ margin:0; background:linear-gradient(180deg,var(--bg-alt) 0%,var(--bg) 200px); color:var(--text); font-family:var(--body); line-height:1.55; min-height:100% }}
a {{ color:var(--blue); text-decoration:none }} a:hover {{ color:var(--blue-strong) }} button,input,select {{ font:inherit }} [hidden] {{ display:none!important }}
.topbar {{ position: sticky; top:0; z-index:10; backdrop-filter:blur(12px); background:rgba(17,29,45,.86); border-bottom:1px solid rgba(255,255,255,.08); box-shadow:0 8px 16px rgba(0,0,0,.08); padding:0 22px; min-height:64px; display:flex; align-items:center; justify-content:space-between; gap:16px; flex-wrap:wrap }}
.topbar-inner {{ max-width:1320px; margin:0 auto; padding:0 22px; min-height:64px; display:flex; align-items:center; justify-content:space-between; gap:16px; flex-wrap:wrap }}
.brand {{ display:flex; align-items:center; gap:10px }}
.brand-mark {{ width:32px; height:32px; border-radius:9px; background:linear-gradient(135deg,#2a6de6,#73b8ff); position:relative; box-shadow:inset 0 0 0 1px rgba(255,255,255,.18) }}
.brand-mark::before {{ content:""; position:absolute; inset:8px; border-radius:6px; border:2px solid rgba(255,255,255,.8); border-left-width:3px; transform:rotate(45deg) }}
.brand-copy {{ display:flex; flex-direction:column }}
.brand-copy strong {{ color:#eef6ff; font: .78rem var(--display); letter-spacing:.12em; text-transform:uppercase }}
.brand-copy span {{ color:rgba(225,236,248,.72); font-size:.66rem }}
.nav {{ display:flex; gap:16px; flex-wrap:wrap }} .nav a {{ color:rgba(236,244,252,.8); font-size:.72rem; letter-spacing:.04em; text-transform:uppercase }}
.nav a:hover {{ color:#fff }}
.theme-toggle {{ border:1px solid rgba(255,255,255,.14); background:rgba(255,255,255,.06); color:#eef6ff; border-radius:999px; padding:6px 12px; cursor:pointer; font: .7rem var(--body) }}
.page {{ max-width:1320px; margin:0 auto; padding:28px 22px 42px }}
.hero {{ background:linear-gradient(180deg,var(--surface) 0%,rgba(255,255,255,.92) 100%); border:1px solid var(--line); border-radius:var(--radius); box-shadow:var(--shadow); padding:26px clamp(20px,2vw,30px) }}
@media (prefers-color-scheme:dark) {{ :root:not([data-theme="light"]) .hero {{ background:linear-gradient(180deg,rgba(13,29,45,.96),rgba(16,35,53,.96)) }} }}
:root[data-theme="dark"] .hero {{ background:linear-gradient(180deg,rgba(13,29,45,.96),rgba(16,35,53,.96)) }}
.hero-top {{ display:flex; align-items:center; justify-content:space-between; gap:16px; flex-wrap:wrap; margin-bottom:16px }}
.overline {{ margin:0; color:var(--blue); text-transform:uppercase; letter-spacing:.12em; font-size:.7rem; font-weight:800 }}
.hero-grid {{ display:grid; grid-template-columns:minmax(0,1.4fr) minmax(260px,.8fr); gap:24px; align-items:center }}
.hero-copy h1 {{ margin:4px 0 10px; font:800 clamp(1.9rem,3vw,2.8rem)/1.06 var(--display); letter-spacing:-.05em }}
.hero-copy p {{ margin:0; color:var(--muted); max-width:640px; font-size:.98rem }}
.hero-metrics {{ display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:10px }}
.metric-pill {{ background:var(--surface-soft); border:1px solid var(--line); border-radius:12px; padding:12px 14px }}
.metric-pill span {{ display:block; font: .68rem var(--body); color:var(--muted); text-transform:uppercase; letter-spacing:.08em }}
.metric-pill strong {{ display:block; margin-top:4px; font: .95rem var(--display); letter-spacing:-.03em }}
.summary-grid {{ display:grid; grid-template-columns:repeat(5,minmax(0,1fr)); gap:12px; margin-top:24px }}
.stat-card {{ background:var(--surface); border:1px solid var(--line); border-top:4px solid var(--blue); border-radius:14px; box-shadow:var(--shadow); padding:16px; min-height:104px; text-align:left; cursor:pointer; width:100%; font:inherit; color:inherit; transition:transform .12s ease, border-color .12s ease }}
.stat-card:hover {{ transform:translateY(-2px); border-color:var(--blue) }}
.stat-card:focus-visible {{ outline:2px solid var(--blue); outline-offset:2px }}
.stat-card[aria-pressed="true"] {{ border-color:var(--blue); box-shadow:0 0 0 3px color-mix(in srgb,var(--blue) 25%,transparent) }}
.stat-card.critical {{ border-top-color:var(--critical) }} .stat-card.high {{ border-top-color:var(--high) }} .stat-card.medium {{ border-top-color:var(--medium) }} .stat-card.info {{ border-top-color:var(--info) }}
.stat-card .label {{ display:block; color:var(--muted); font: .68rem var(--body); text-transform:uppercase; letter-spacing:.08em }}
.stat-card .value {{ display:block; margin-top:8px; font: clamp(1.8rem,2vw,2.2rem)/1 var(--display); letter-spacing:-.06em }}
.filter-note {{ margin:12px 0 0; color:var(--muted); font-size:.78rem }} .filter-note strong {{ color:var(--blue) }}
.panel {{ background:var(--surface); border:1px solid var(--line); border-radius:var(--radius); box-shadow:var(--shadow); margin-top:20px; padding:20px }}
.panel h2 {{ margin:0 0 12px; font:700 clamp(1.1rem,1.8vw,1.5rem) var(--display); letter-spacing:-.03em }}
.intel-layout {{ display:grid; grid-template-columns:minmax(0,1.3fr) minmax(260px,.7fr); gap:22px }}
.priority-list {{ display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:12px }}
.priority-card {{ background:var(--surface-strong); border:1px solid var(--line); border-left:4px solid var(--blue); border-radius:12px; padding:14px; min-width:0 }}
.priority-card[data-severity="CRITICAL"] {{ border-left-color:var(--critical) }} .priority-card[data-severity="HIGH"] {{ border-left-color:var(--high) }} .priority-card[data-severity="MEDIUM"] {{ border-left-color:var(--medium) }}
.priority-card h3 {{ margin:12px 0 6px; font:600 .95rem/1.4 var(--display) }} .priority-card p {{ margin:0; color:var(--muted); font-size:.84rem }}
.priority-card-meta {{ display:flex; justify-content:space-between; gap:8px; margin-top:10px; color:var(--muted); font: .68rem var(--mono) }}
.priority-card-header,.news-card-header {{ display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap }}
.severity-badge,.category-tag {{ display:inline-flex; align-items:center; border-radius:999px; padding:4px 8px; font: .62rem var(--body); font-weight:800; letter-spacing:.06em; text-transform:uppercase }}
.severity-badge {{ color:#fff; background:var(--info) }} .severity-critical {{ background:var(--critical) }} .severity-high {{ background:var(--high) }} .severity-medium {{ background:var(--medium) }} .severity-low {{ background:var(--low) }} .severity-informational {{ background:var(--info) }}
.category-tag {{ background:var(--surface-soft); color:var(--text); border:1px solid var(--line); font-weight:600; letter-spacing:.04em; text-transform:none }}
.relevance-tag {{ display:inline-flex; align-items:center; border-radius:999px; padding:4px 8px; border:1px solid var(--line); background:var(--surface-soft); color:var(--muted); font-size:.62rem; font-weight:700 }}
.bookmark-button,.read-button {{ border:1px solid var(--line-strong); background:transparent; color:var(--text); padding:6px 9px; border-radius:999px; cursor:pointer; font-size:.72rem }}
.bookmark-button.is-active {{ color:var(--high); border-color:var(--high); background:color-mix(in srgb,var(--high) 12%,transparent) }} .read-button.is-read {{ color:var(--good); border-color:var(--good) }} .news-card.is-read {{ opacity:.68 }}
.vulnerability-panel {{ overflow:hidden }} .vulnerability-panel table {{ min-width:940px }} .vulnerability-panel td {{ font-size:.78rem }}
.trend-panel {{ display:grid; grid-template-columns:minmax(0,1.3fr) minmax(240px,.7fr); gap:18px; align-items:center }} .trend-chart svg {{ width:100%; display:block }} .trend-grid {{ stroke:var(--line); stroke-width:1 }} .trend-line {{ fill:none; stroke:var(--blue); stroke-width:3; stroke-linecap:round; stroke-linejoin:round }} .axis {{ fill:var(--muted); font-size:10px; text-anchor:middle }}
.checklist {{ list-style:none; padding:0; margin:0; display:grid; gap:10px }} .checklist li {{ border-top:1px solid var(--line); padding-top:10px }} .checklist label {{ display:flex; gap:10px; align-items:flex-start; cursor:pointer }} .checklist input {{ margin-top:4px; accent-color:var(--good) }} .checklist span {{ display:grid; gap:3px; color:var(--muted); font-size:.84rem }} .checklist strong {{ color:var(--text); font-size:.78rem; text-transform:uppercase; letter-spacing:.05em }} .checklist input:checked + span {{ text-decoration:line-through; opacity:.65 }}
.export-actions {{ display:flex; flex-wrap:wrap; gap:8px; margin-top:12px }} .export-button {{ border:1px solid var(--line-strong); background:var(--surface-soft); color:var(--text); padding:7px 10px; border-radius:999px; cursor:pointer; font-size:.74rem }}
.overview-stack {{ display:grid; gap:14px }} .category-list {{ display:flex; flex-wrap:wrap; gap:8px }}
.category-pill {{ display:inline-flex; align-items:center; gap:6px; padding:6px 10px; border-radius:999px; background:var(--surface-soft); border:1px solid var(--line); color:var(--muted); font: .72rem var(--body); font-weight:600 }}
.category-pill strong {{ color:var(--text) }}
.feed-status {{ display:grid; gap:6px; color:var(--muted); font: .88rem var(--body) }} .feed-status strong {{ color:var(--text) }}
.controls {{ display:flex; flex-wrap:wrap; gap:12px; align-items:end }}
.field {{ display:grid; gap:5px; min-width:160px; flex:1 }} .field:first-child {{ flex:2 1 300px }}
.field label {{ color:var(--muted); font: .7rem var(--body); font-weight:700; text-transform:uppercase; letter-spacing:.08em }}
.field input,.field select {{ width:100%; border:1px solid var(--line-strong); border-radius:10px; padding:9px 11px; background:var(--surface-strong); color:var(--text) }}
.feed-header {{ display:flex; align-items:center; justify-content:space-between; gap:14px; flex-wrap:wrap; margin-bottom:14px }}
.feed-header span {{ color:var(--muted); font: .78rem var(--body); font-weight:600 }}
.news-grid {{ display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:14px }}
.news-card {{ background:var(--surface-strong); border:1px solid var(--line); border-left:4px solid var(--blue); border-radius:14px; padding:16px; min-width:0 }}
.news-card[data-severity="CRITICAL"] {{ border-left-color:var(--critical) }} .news-card[data-severity="HIGH"] {{ border-left-color:var(--high) }} .news-card[data-severity="MEDIUM"] {{ border-left-color:var(--medium) }} .news-card[data-severity="LOW"] {{ border-left-color:var(--low) }}
.news-card h3 {{ margin:12px 0 6px; font:600 1.02rem/1.4 var(--display) }}
.news-card-meta {{ display:flex; flex-wrap:wrap; gap:10px; color:var(--muted); font: .74rem var(--body); justify-content:space-between }}
.news-summary {{ margin:10px 0 0; color:var(--muted); font: .86rem var(--body) }}
.news-card-actions {{ display:flex; align-items:center; justify-content:space-between; gap:10px; margin-top:12px; padding-top:10px; border-top:1px solid var(--line) }}
.toggle-details {{ border:1px solid var(--line-strong); background:transparent; color:var(--text); padding:6px 10px; border-radius:999px; cursor:pointer; font: .74rem var(--body) }}
.news-details {{ margin-top:10px; padding-top:10px; border-top:1px solid var(--line); color:var(--muted); font: .82rem var(--body) }}
.table-wrap {{ overflow-x:auto; border:1px solid var(--line); border-radius:10px }}
table {{ width:100%; border-collapse:collapse; min-width:720px }} th,td {{ padding:12px 14px; border-bottom:1px solid var(--line); text-align:left; vertical-align:top; font: .82rem var(--body) }}
th {{ background:var(--surface-soft); color:var(--muted); font: .7rem var(--body); letter-spacing:.08em; text-transform:uppercase }}
tr:last-child td {{ border-bottom:none }}
.source-list {{ list-style:none; padding:0; margin:0; display:grid; gap:8px }}
.source-item {{ display:flex; justify-content:space-between; gap:14px; align-items:center; background:var(--surface-strong); border:1px solid var(--line); border-radius:10px; padding:12px 14px }}
.source-item div {{ display:grid; gap:3px }} .source-item span {{ color:var(--muted); font: .72rem var(--body); text-transform:uppercase; letter-spacing:.06em }}
.source-item a {{ overflow-wrap:anywhere; font: .8rem var(--body) }}
.actions {{ list-style:none; padding:0; margin:0; display:grid; gap:12px }} .actions li {{ display:grid; grid-template-columns:90px minmax(0,1fr); gap:10px; border-top:1px solid var(--line); padding-top:12px }}
.action-priority {{ color:var(--high); font: .66rem var(--mono); text-transform:uppercase; letter-spacing:.08em }} .actions p {{ margin:0; font: .86rem var(--body); color:var(--muted) }}
.empty {{ color:var(--muted); padding:16px 0; font: .86rem var(--body) }}
.report-footer {{ max-width:1320px; margin:0 auto; padding:18px 22px 24px; border-top:1px solid var(--line); display:grid; grid-template-columns:1fr auto 1fr; align-items:center; gap:18px; color:var(--muted); font: .72rem var(--body) }} .footer-note {{ line-height:1.55 }} .footer-copy {{ text-align:center; color:var(--text); white-space:nowrap }} .copyright {{ color:var(--blue); font-weight:800; letter-spacing:.03em }} .footer-socials {{ justify-self:end; display:flex; align-items:center; gap:8px }} .social-link {{ width:34px; height:34px; display:grid; place-items:center; border:1px solid var(--line-strong); border-radius:10px; background:var(--surface-soft); color:var(--muted); transition:color .2s ease, border-color .2s ease, background .2s ease, transform .2s ease }} .social-link:hover {{ color:var(--blue); border-color:var(--blue); background:var(--surface); transform:translateY(-2px); text-decoration:none }} .social-link svg {{ width:17px; height:17px; fill:currentColor }}
@media (max-width:980px) {{ .hero-grid,.intel-layout,.trend-panel {{ grid-template-columns:1fr }} .summary-grid {{ grid-template-columns:repeat(2,minmax(0,1fr)) }} .news-grid,.priority-list {{ grid-template-columns:1fr }} }}
@media (max-width:640px) {{ .topbar-inner {{ flex-wrap:wrap; padding-top:10px; padding-bottom:10px }} .summary-grid {{ grid-template-columns:1fr }} .controls {{ display:grid }} .source-item {{ flex-direction:column; align-items:flex-start }} .report-footer {{ grid-template-columns:1fr; text-align:center }} .footer-socials {{ justify-self:center }} }}
@media (prefers-reduced-motion:reduce) {{ * {{ scroll-behavior:auto!important }} }}
</style>
</head>
<body>
<header class="topbar"><div class="topbar-inner">
  <div class="brand"><div class="brand-mark" aria-hidden="true"></div><div class="brand-copy"><strong>Cybersecurity Intelligence</strong><span>Operations dashboard</span></div></div>
  <nav class="nav" aria-label="Primary navigation"><a href="#summary">Summary</a><a href="#intelligence">Threat overview</a><a href="#feed">News feed</a><a href="#vulnerabilities">Vulnerabilities</a><a href="#trends">Checklist</a><a href="#sources">Sources</a></nav>
  <button type="button" class="theme-toggle" data-theme-toggle aria-label="Toggle color theme">Dark mode</button>
</div></header>
<main class="page">
  <section class="hero" id="summary">
    <div class="hero-top"><p class="overline">Security operations brief</p><span class="category-tag">Reporting period: Last {window_hours} hours</span></div>
    <div class="hero-grid">
      <div class="hero-copy"><h1>Cybersecurity Intelligence Brief</h1><p>Action-oriented monitoring of critical security developments, operational incidents, advisories, and trusted industry reporting across configured feeds.</p></div>
      <div class="hero-metrics">
        <div class="metric-pill"><span>Generated (UTC)</span><strong>{esc(generated.strftime('%Y-%m-%d %H:%M UTC'))}</strong><small id="generatedLocal" data-utc="{esc(generated.isoformat().replace('+00:00', 'Z'))}">Local time loading…</small></div>
        <div class="metric-pill"><span>Sources</span><strong>{total_sources}</strong></div>
        <div class="metric-pill"><span>Active in report</span><strong>{summary['total']}</strong></div>
        <div class="metric-pill"><span>Source status</span><strong>{esc('OK' if not failed_sources else f'{failed_sources} failed')}</strong></div>
      </div>
    </div>
    <div class="summary-grid" aria-label="Executive summary metrics — click a card to filter the feed">
      <button type="button" class="stat-card" data-filter="all" aria-pressed="true"><span class="label">Total stories</span><strong class="value">{summary['total']}</strong></button>
      <button type="button" class="stat-card critical" data-filter="CRITICAL" aria-pressed="false"><span class="label">Critical</span><strong class="value">{summary['critical']}</strong></button>
      <button type="button" class="stat-card high" data-filter="HIGH" aria-pressed="false"><span class="label">High</span><strong class="value">{summary['high']}</strong></button>
      <button type="button" class="stat-card medium" data-filter="MEDIUM" aria-pressed="false"><span class="label">Medium</span><strong class="value">{summary['medium']}</strong></button>
      <button type="button" class="stat-card info" data-filter="INFORMATIONAL" aria-pressed="false"><span class="label">Informational</span><strong class="value">{summary['info']}</strong></button>
    </div>
    <p class="filter-note" id="filterNote" hidden>Showing <strong></strong> matching stories — click the card again to clear.</p>
  </section>
  <section class="panel" id="intelligence"><div class="intel-layout">
    <div><p class="overline">Threat overview</p><h2>Priority developments</h2><div class="priority-list">{priority_cards}</div></div>
    <div class="overview-stack">
      <div><p class="overline">Coverage</p><h2 style="font-size:1rem">By category</h2><div class="category-list">{category_pills}</div></div>
      <div><p class="overline">Source health</p><div class="feed-status"><strong>{successful_sources} of {total_sources} feeds responded</strong><span>{esc('No feed errors reported.' if not failed_sources else f'{failed_sources} feed(s) failed.')}</span></div></div>
    </div>
  </div></section>
  <section class="panel"><div class="controls" aria-label="Filters and sorting controls">
    <div class="field"><label for="searchInput">Search</label><input id="searchInput" type="search" placeholder="Search headlines, sources, categories…"></div>
    <div class="field"><label for="severityFilter">Severity</label><select id="severityFilter"><option value="">All severities</option>{sev_options}</select></div>
    <div class="field"><label for="categoryFilter">Category</label><select id="categoryFilter"><option value="">All categories</option>{cat_options}</select></div>
    <div class="field"><label for="sortSelect">Sort</label><select id="sortSelect"><option value="date-desc">Newest first</option><option value="severity">Severity order</option></select></div>
  </div></section>
  <section class="panel" id="feed"><div class="feed-header"><div><p class="overline">Security feed</p><h2>Collective news and advisories</h2></div><span id="resultCount">{summary['total']} items shown</span></div>
  <div class="news-grid" id="newsGrid">{feed_html}</div>
  <div class="export-actions"><button class="export-button" type="button" id="exportCsv">Export visible CSV</button><button class="export-button" type="button" id="exportJson">Export visible JSON</button></div></section>
  <section class="panel vulnerability-panel" id="vulnerabilities"><p class="overline">Vulnerability intelligence</p><h2>CVEs, CVSS, KEV, products &amp; patch context</h2><div class="table-wrap"><table><thead><tr><th>CVE ID</th><th>CVSS</th><th>Severity</th><th>Affected product</th><th>Exploited</th><th>Patch due</th><th>Summary</th></tr></thead><tbody>{vulnerability_rows}</tbody></table></div></section>
  <section class="panel" id="trends"><p class="overline">Threat activity</p><h2>Story trend and personal security checklist</h2><div class="trend-panel"><div class="trend-chart">{trend_markup}</div><div><h3>Personal checklist</h3><ul class="checklist">{checklist_html}</ul></div></div></section>
  <section class="panel" id="table"><p class="overline">Vulnerability and advisory intelligence</p><h2>Priority intelligence table</h2>
    <div class="table-wrap"><table aria-label="Priority intelligence table"><thead><tr><th>Severity</th><th>Title</th><th>Source</th><th>Category</th><th>Published</th><th>Reference</th></tr></thead><tbody>{table_rows or '<tr><td colspan="6" class="empty">No CRITICAL or HIGH items in the window.</td></tr>'}</tbody></table></div></section>
  <section class="panel" id="sources"><p class="overline">Source references</p><h2>Original source directory</h2><ul class="source-list">{source_items_html}</ul></section>
  <section class="panel"><p class="overline">Analyst queue</p><h2>Recommended actions</h2><ol class="actions">{"".join(f'<li><span class="action-priority">{esc(label)}</span><p>{esc(text)}</p></li>' for label, text in actions)}</ol></section>
</main>
<footer class="report-footer">
  <div class="footer-note">Personal intelligence brief<br><span>Verify critical findings against the original source.</span></div>
  <div class="footer-copy"><span class="copyright">© {generated.year} Artan V.</span><br><span>Cybersecurity Intelligence</span></div>
  <nav class="footer-socials" aria-label="Social links">
    <a class="social-link" href="https://www.linkedin.com/" target="_blank" rel="noopener noreferrer" aria-label="LinkedIn" title="LinkedIn"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6.5 8.2H3.2V20h3.3V8.2ZM4.85 3A1.92 1.92 0 1 0 4.85 6.84 1.92 1.92 0 0 0 4.85 3ZM20.8 13.25c0-3.55-1.9-5.2-4.43-5.2-2.04 0-2.95 1.12-3.46 1.9V8.2H9.6V20h3.31v-6.02c0-1.59.3-3.13 2.27-3.13 1.94 0 1.96 1.82 1.96 3.24V20h3.31l.01-6.75Z"/></svg></a>
    <a class="social-link" href="https://github.com/" target="_blank" rel="noopener noreferrer" aria-label="GitHub" title="GitHub"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 .7a11.3 11.3 0 0 0-3.57 22.02c.56.1.77-.24.77-.54v-2.1c-3.14.68-3.8-1.33-3.8-1.33-.51-1.3-1.25-1.65-1.25-1.65-1.02-.7.08-.69.08-.69 1.13.08 1.72 1.16 1.72 1.16 1 1.71 2.63 1.22 3.27.93.1-.73.39-1.22.71-1.5-2.5-.29-5.13-1.25-5.13-5.57 0-1.23.44-2.24 1.16-3.03-.12-.29-.5-1.43.11-2.98 0 0 .95-.3 3.11 1.16a10.8 10.8 0 0 1 5.66 0c2.16-1.46 3.11-1.16 3.11-1.16.61 1.55.23 2.69.11 2.98.72.79 1.16 1.8 1.16 3.03 0 4.33-2.63 5.28-5.14 5.56.4.35.76 1.04.76 2.1v3.11c0 .3.2.65.78.54A11.3 11.3 0 0 0 12 .7Z"/></svg></a>
    <a class="social-link" href="https://www.facebook.com/" target="_blank" rel="noopener noreferrer" aria-label="Facebook" title="Facebook"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M13.7 21v-8h2.7l.4-3.1h-3.1v-2c0-.9.25-1.5 1.55-1.5H17V3.62c-.3-.04-1.34-.12-2.56-.12-2.53 0-4.26 1.54-4.26 4.38v2.02H7.3V13h2.88v8h3.52Z"/></svg></a>
  </nav>
</footer>
<script>
const FEED = {feed_items_json};
const root = document.documentElement;
const localStamp = document.getElementById('generatedLocal');
if (localStamp) {{ try {{ localStamp.textContent = `Local: ${{new Intl.DateTimeFormat(undefined, {{dateStyle:'medium', timeStyle:'short'}}).format(new Date(localStamp.dataset.utc))}}`; }} catch {{ localStamp.textContent = 'Local time unavailable'; }} }}
const toggle = document.querySelector('[data-theme-toggle]');
const applyTheme = t => {{ root.setAttribute('data-theme', t); toggle.textContent = t === 'dark' ? 'Light mode' : 'Dark mode'; }};
applyTheme(localStorage.getItem('theme') || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'));
toggle.addEventListener('click', () => {{ const n = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark'; localStorage.setItem('theme', n); applyTheme(n); }});
const cards = Array.from(document.querySelectorAll('.news-card'));
const si = document.getElementById('searchInput'), sf = document.getElementById('severityFilter'), cf = document.getElementById('categoryFilter'), ss = document.getElementById('sortSelect'), rc = document.getElementById('resultCount'), grid = document.getElementById('newsGrid');
const applyFilters = () => {{
  const term = si.value.trim().toLowerCase(), sev = sf.value, cat = cf.value, mode = ss.value;
  const vis = cards.filter(c => {{
    const text = [c.dataset.title||'', c.dataset.source||'', c.dataset.category||'', c.dataset.relevance||'', c.textContent||''].join(' ').toLowerCase();
    return (!term || text.includes(term)) && (!sev || c.dataset.severity === sev) && (!cat || c.dataset.category === cat);
  }});
  let ordered = [...vis];
  if (mode === 'severity') {{ const o = {{CRITICAL:0,HIGH:1,MEDIUM:2,LOW:3,INFORMATIONAL:4}}; ordered.sort((a,b) => (o[a.dataset.severity] ?? 99) - (o[b.dataset.severity] ?? 99) || Date.parse(b.dataset.date) - Date.parse(a.dataset.date)); }}
  else ordered.sort((a,b) => Date.parse(b.dataset.date) - Date.parse(a.dataset.date));
  cards.forEach(c => {{ c.hidden = !vis.includes(c); }});
  ordered.forEach(c => grid.appendChild(c));
  rc.textContent = `${{vis.length}} item${{vis.length === 1 ? '' : 's'}} shown`;
}};
si.addEventListener('input', applyFilters); sf.addEventListener('change', () => {{ refreshStatCards(); applyFilters(); }}); cf.addEventListener('change', applyFilters); ss.addEventListener('change', applyFilters);
const statCards = Array.from(document.querySelectorAll('.stat-card'));
const filterNote = document.getElementById('filterNote');
function refreshStatCards() {{ statCards.forEach(card => {{ const on = (card.dataset.filter === 'all' && !sf.value) || card.dataset.filter === sf.value; card.setAttribute('aria-pressed', String(on)); }}); }}
statCards.forEach(card => card.addEventListener('click', () => {{ const val = card.dataset.filter === 'all' ? '' : card.dataset.filter; sf.value = val; refreshStatCards(); applyFilters(); const n = document.querySelectorAll('.news-card:not([hidden])').length; if (val) {{ filterNote.hidden = false; filterNote.querySelector('strong').textContent = n + ' ' + val.toLowerCase(); }} else {{ filterNote.hidden = true; }} }}));
refreshStatCards();
const storage = {{
  get(key, fallback) {{ try {{ return JSON.parse(localStorage.getItem(key)) ?? fallback; }} catch {{ return fallback; }} }},
  set(key, value) {{ try {{ localStorage.setItem(key, JSON.stringify(value)); }} catch {{}} }}
}};
const bookmarks = new Set(storage.get('cti-bookmarks', []));
const readItems = new Set(storage.get('cti-read', []));
const checkState = storage.get('cti-checklist', {{}});
const updateCardState = card => {{
  const id = card.dataset.id, bookmark = card.querySelector('.bookmark-button'), read = card.querySelector('.read-button');
  if (bookmarks.has(id)) {{ bookmark.classList.add('is-active'); bookmark.textContent = '★ Bookmarked'; bookmark.setAttribute('aria-pressed','true'); }}
  if (readItems.has(id)) {{ card.classList.add('is-read'); read.classList.add('is-read'); read.textContent = 'Read'; read.setAttribute('aria-pressed','true'); }}
}};
cards.forEach(card => {{
  updateCardState(card);
  card.querySelector('.bookmark-button').addEventListener('click', () => {{ const id = card.dataset.id; bookmarks.has(id) ? bookmarks.delete(id) : bookmarks.add(id); storage.set('cti-bookmarks', [...bookmarks]); updateCardState(card); }});
  card.querySelector('.read-button').addEventListener('click', () => {{ const id = card.dataset.id; readItems.has(id) ? readItems.delete(id) : readItems.add(id); storage.set('cti-read', [...readItems]); updateCardState(card); }});
}});
document.querySelectorAll('.toggle-details').forEach(b => b.addEventListener('click', () => {{
  const card = b.closest('.news-card'), d = card.querySelector('.news-details'), was = b.getAttribute('aria-expanded') === 'true';
  b.setAttribute('aria-expanded', String(!was)); d.hidden = was; b.textContent = was ? 'Explain threat' : 'Hide explanation';
}}));
document.querySelectorAll('.checklist input').forEach(input => {{ input.checked = !!checkState[input.dataset.check]; input.addEventListener('change', () => {{ checkState[input.dataset.check] = input.checked; storage.set('cti-checklist', checkState); }}); }});
const download = (name, content, type) => {{ const blob = new Blob([content], {{type}}), url = URL.createObjectURL(blob), a = document.createElement('a'); a.href = url; a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000); }};
document.getElementById('exportJson').addEventListener('click', () => download('cyber-intelligence.json', JSON.stringify(FEED.filter(item => cards.find(card => card.dataset.id === item.id && !card.hidden)), null, 2), 'application/json'));
document.getElementById('exportCsv').addEventListener('click', () => {{ const rows = FEED.filter(item => cards.find(card => card.dataset.id === item.id && !card.hidden)), keys = ['title','severity','category','relevance','source','date','url']; const csv = [keys.join(','), ...rows.map(row => keys.map(k => `"${{String(row[k] ?? '').replaceAll('"','""')}}"`).join(','))].join('\\n'); download('cyber-intelligence.csv', csv, 'text/csv'); }});
applyFilters();
</script>
</body>
</html>'''
    report_path.write_text(html_doc, encoding="utf-8")
    if args.run_id:
        conn.execute("UPDATE runs SET report_path = ? WHERE run_id = ?", (str(report_path), args.run_id))
        conn.commit()
    print(report_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
