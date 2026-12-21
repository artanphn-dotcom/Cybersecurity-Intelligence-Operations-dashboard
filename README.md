# 🛡️ Cyber Threat Intelligence Dashboard

<p align="center">
  <strong>A Local-First Cyber Threat Intelligence &amp; Monitoring Platform</strong>
  <br>
  <sub>Collect · Correlate · Analyze · Monitor · Report</sub>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-blue?logo=linux&logoColor=white" alt="Linux">
  <img src="https://img.shields.io/badge/Language-Bash%20%7C%20Python-yellow?logo=python&logoColor=white" alt="Bash and Python">
  <img src="https://img.shields.io/badge/Database-SQLite-003B57?logo=sqlite&logoColor=white" alt="SQLite">
  <img src="https://img.shields.io/badge/Threat%20Intelligence-NVD%20%7C%20CISA-red" alt="Threat Intelligence">
  <img src="https://img.shields.io/badge/Mode-Defensive%20Monitoring-success" alt="Defensive Monitoring">
  <img src="https://img.shields.io/badge/License-See%20Repository-lightgrey" alt="License">
</p>

---

## 📌 Overview

**Cyber Threat Intelligence Dashboard** is a defensive, local-first threat intelligence collection and reporting platform designed to help security enthusiasts, analysts, and IT professionals monitor emerging cybersecurity threats.

The platform automatically collects vulnerability intelligence from the **NIST National Vulnerability Database (NVD)**, correlates it with the **CISA Known Exploited Vulnerabilities (KEV) Catalog**, and ingests cybersecurity intelligence from trusted RSS and Atom publishers.

Collected intelligence is normalized and stored in a local **SQLite database**, preserving historical records while generating a self-contained, interactive HTML security brief.

The collector runs automatically every hour, providing an up-to-date overview of relevant vulnerabilities, security incidents, and emerging threats.

## ✨ Key Features

| Feature | Description |
|---|---|
| 🔎 Threat Intelligence Collection | Collects NVD CVEs, CISA KEV entries and configured cybersecurity RSS/Atom feeds. |
| 🔗 Vulnerability Correlation | Correlates NIST CVE records with the CISA Known Exploited Vulnerabilities catalog. |
| 🗄️ Historical Storage | Normalizes and stores intelligence in a local SQLite database. |
| ⏱️ Automated Collection | Runs hourly through a scheduled cron job. |
| 📊 Interactive HTML Reports | Generates a self-contained dashboard with search, filters and expandable stories. |
| 🕒 Time-Based Reporting | Displays intelligence from the last 24 hours while retaining historical records. |
| 🛡️ Secure HTML Generation | Escapes external content before rendering it in reports to reduce XSS risk. |
| 🔄 Fault-Tolerant Collection | Handles individual source failures without stopping the entire collection process. |
| 📝 Execution Logging | Records collection activity, source failures and execution details. |
| 🔐 Defensive by Design | Does not execute, download or store exploit code. |

## 🖥️ Dashboard

The generated HTML report provides a centralized view of collected cybersecurity intelligence.

**Report location:**

```text
reports/index.html
```

Dashboard capabilities include:

- Security intelligence overview.
- CVE and vulnerability information.
- Known Exploited Vulnerabilities correlation.
- Cybersecurity news and incident monitoring.
- Searchable and filterable intelligence entries.
- Expandable article details.
- Configured intelligence source directory.
- Source collection status and failure visibility.

> 💡 The report is generated locally and can be opened in a standard web browser.

## 🏗️ Architecture

The project uses a straightforward collection and processing pipeline:

```text
                 ┌──────────────────────────┐
                 │      PUBLIC SOURCES      │
                 ├──────────────────────────┤
                 │  NIST NVD                │
                 │  CISA KEV                │
                 │  RSS / Atom Feeds        │
                 └────────────┬─────────────┘
                              │
                              ▼
                 ┌──────────────────────────┐
                 │    SOURCE COLLECTION    │
                 ├──────────────────────────┤
                 │  Bash + curl             │
                 │  Timeouts & Retries      │
                 │  Source Isolation        │
                 └────────────┬─────────────┘
                              │
                              ▼
                 ┌──────────────────────────┐
                 │     DATA PROCESSING      │
                 ├──────────────────────────┤
                 │  Python                  │
                 │  XML Parsing             │
                 │  Normalization           │
                 │  CVE / KEV Correlation   │
                 └────────────┬─────────────┘
                              │
                              ▼
                 ┌──────────────────────────┐
                 │      SQLITE DATABASE     │
                 ├──────────────────────────┤
                 │  Historical Intelligence │
                 │  Normalized Records      │
                 └────────────┬─────────────┘
                              │
                              ▼
                 ┌──────────────────────────┐
                 │   HTML REPORT GENERATOR  │
                 ├──────────────────────────┤
                 │  Search & Filters        │
                 │  Threat Overview         │
                 │  Security Intelligence   │
                 └────────────┬─────────────┘
                              │
                              ▼
                 ┌──────────────────────────┐
                 │    reports/index.html  │
                 ├──────────────────────────┤
                 │  Interactive Dashboard   │
                 └──────────────────────────┘
```
[![Architecture diagram](https://gitdiagram.com/diagram-badge.svg)](https://gitdiagram.com/artanphn-dotcom/cybersecurity-intelligence-operations-dashboard?utm_source=readme&utm_medium=badge)
### Technology Stack

| Component | Technology |
|---|---|
| Operating System | Linux |
| Automation | Bash |
| Data Processing | Python |
| HTTP Requests | curl |
| Database | SQLite |
| Feed Parsing | defusedxml |
| Scheduling | cron |
| Reporting | HTML, CSS and JavaScript |

## ⚙️ Requirements

### System Requirements

- Linux operating system.
- Bash.
- Python 3.10 or newer.
- `curl`.
- `flock`.
- `cron` for automated hourly execution.

### Python Dependencies

The Python dependency is pinned in `requirements.txt`:

- `defusedxml` — secure XML parsing for RSS and Atom feeds.

**Optional dependency:**

- `jq` — used for JSON configuration processing when available. The collector falls back to Python when it is not installed.

## 🌐 GitHub Pages Publication

The dashboard is published from the repository root to the existing `main` branch. The generated report at `reports/index.html` is copied to the root `index.html` after each successful hourly collection.

The publishing script verifies that the generated report exists and is non-empty, copies it to the repository root, commits only `index.html` when its contents changed, and pushes it to `origin/main`. It uses a `flock` lock to prevent overlapping publisher processes.

No SQLite database, raw feed data, status records, logs, credentials, or private configuration is staged or published. The generated dashboard uses only inline CSS, inline JavaScript, and inline SVG, so no additional static assets are required.

The existing hourly cron entry is:

```cron
0 * * * * cd /path/to/cyber-threat-intelligence && /path/to/cyber-threat-intelligence/scripts/main.sh >> /path/to/cyber-threat-intelligence/logs/cron.log 2>&1
```

`main.sh` performs the sequence:

1. Acquire the collection lock.
2. Collect sources.
3. Process and store intelligence.
4. Generate `reports/index.html`.
5. Run `scripts/publish.sh` only if the report is present and non-empty.

The publisher uses the current Git authentication configuration. Do not add SSH keys, personal access tokens, or account credentials to project files, environment files, scripts, or shell history.

## 🚀 Installation

Clone or navigate to the project directory:

```bash
cd /path/to/cyber-threat-intelligence
```

Run the installer:

```bash
./install.sh
```

The installer automatically:

1. Creates the required directory structure.
2. Checks the configuration.
3. Performs a non-fatal connectivity test.
4. Installs an hourly cron entry at minute 0.
5. Executes the initial intelligence collection.
6. Generates the initial HTML report.

Once installation is complete, open the dashboard:

```bash
xdg-open reports/index.html
```

### Manual Cron Configuration

If you prefer not to let the installer modify your user crontab, add the following entry manually:

```cron
0 * * * * cd /path/to/cyber-threat-intelligence && /path/to/cyber-threat-intelligence/scripts/main.sh >> /path/to/cyber-threat-intelligence/logs/cron.log 2>&1
```

Replace the example paths with your actual project directory.

## ▶️ Running the Collector

### Full Collection and Report Generation

```bash
./scripts/main.sh
```

This runs the complete pipeline, including:

1. Source collection.
2. Data processing.
3. Database updates.
4. HTML report generation.
5. Root dashboard publication through the configured Git remote.

The manual run publishes only after all previous stages succeed. A source failure is recorded in the report, but a collection failure or report-generation failure stops publication.

### Test Publication Manually

From the project root:

```bash
./scripts/main.sh
```

To test only the publisher using the current generated report:

```bash
./scripts/publish.sh
```

To verify that only the public dashboard is staged before a push:

```bash
git status --short
git diff --cached --name-only
```

The intended staged publication file is only:

```text
index.html
```

To inspect the configured cron entry:

```bash
crontab -l
```

### Collect Sources Only

```bash
./scripts/collect_sources.sh
```

Retrieves source data without generating a new report.

### Open the Latest Report

```bash
xdg-open reports/index.html
```

## 🔧 Configuration

All intelligence sources and collection settings are managed through:

```text
config/sources.json
```

You can use this file to:

- Enable or disable individual feeds.
- Configure RSS and Atom endpoints.
- Add additional public intelligence sources.
- Adjust source-specific timeout settings.

### Source Reliability

Each source is processed independently.

If an endpoint fails, its failure is recorded in:

```text
data/status/status-<run-id>.jsonl
```

A failed source does not prevent other sources from being processed or the report from being generated.

### API Credentials

No API credentials are stored in the repository.

If NVD API authentication is required in a future deployment, use a deployment-specific secret mechanism.

**Never commit API keys or expose them in shell history.**

## 📁 Project Structure

```text
cyber-threat-intelligence/
│
├── config/
│   └── sources.json
│
├── data/
│   ├── intelligence.db
│   ├── raw/
│   │   └── <run-id>/
│   └── status/
│       └── status-<run-id>.jsonl
│
├── reports/
│   └── index.html
│
├── logs/
│   ├── execution.log
│   └── cron.log
│
├── scripts/
│   ├── main.sh
│   ├── collect_sources.sh
│   ├── process_data.py
│   ├── generate_report.py
│   └── publish.sh
│
├── requirements.txt
├── install.sh
└── README.md
```

### Data Retention

| Location | Purpose |
|---|---|
| `data/intelligence.db` | Normalized historical intelligence records. |
| `data/raw/<run-id>/` | Raw source responses for auditing and debugging. |
| `data/status/` | Individual source collection results and failures. |
| `reports/index.html` | Local generated intelligence report before publication. |
| `index.html` | Public GitHub Pages dashboard entrypoint. |
| `scripts/publish.sh` | Safe root-dashboard copy, commit, and push workflow. |
| `logs/execution.log` | Collector execution history; never published. |
| `logs/cron.log` | Scheduled execution output. |

**Reporting window:** The report displays the last 24 hours of intelligence, but historical SQLite records are retained independently of the reporting window.

Raw source data can grow over time. Apply an appropriate retention policy outside the collector after reviewing your operational and audit requirements. Treat raw responses as untrusted input.

## 🔐 Security & Reliability

Security and reliability are core design considerations.

| Security Measure | Implementation |
|---|---|
| Input Handling | External content is treated as untrusted data. |
| XSS Mitigation | External content is HTML-escaped before report generation. |
| XML Security | RSS and Atom feeds are parsed using `defusedxml`. |
| Network Protection | HTTP requests use configurable timeouts. |
| Retry Mechanism | Exponential backoff helps handle temporary endpoint failures. |
| Concurrency Protection | `flock` and a lock file prevent overlapping collection runs. |
| Source Isolation | Individual feed failures do not interrupt the entire collection pipeline. |
| Data Handling | The collector does not execute, download or store exploit code. |
| External Links | Report links use `noopener` protection. |
| Time Consistency | Collection timestamps are maintained in UTC. |

## 🧰 Troubleshooting

<details>
<summary><strong>⚠️ A source is unavailable</strong></summary>

Check the execution log:

```bash
cat logs/execution.log
```

Inspect the matching source status file:

```bash
ls -lh data/status/
```

Test the public endpoint using a browser or `curl`. If the feed has permanently moved, disable or replace it in `config/sources.json`.

</details>

<details>
<summary><strong>🚦 NVD rate limiting</strong></summary>

The collector already implements timeouts and exponential retries.

If NVD returns rate-limit errors:

- Increase the interval between collection runs.
- Reduce concurrent NVD requests from other applications.
- Consider an authorized NVD API key through a deployment-specific secret mechanism.

Never store API keys in `sources.json` or shell history.

</details>

<details>
<summary><strong>⏰ Cron does not run</strong></summary>

Check the configured cron entries:

```bash
crontab -l
```

Inspect the cron log:

```bash
cat logs/cron.log
```

Verify that all paths in the cron entry are absolute.

Run the collector manually first:

```bash
./scripts/main.sh
```

</details>

<details>
<summary><strong>🐍 Python XML parsing error</strong></summary>

The collector intentionally requires `defusedxml` for secure XML parsing.

Install it using:

```bash
python3 -m pip install --user -r requirements.txt
```

Alternatively, use your Linux distribution's package manager.

</details>

## 🧪 Testing & Validation

Run the basic syntax and compilation checks before deployment.

### Bash Validation

```bash
bash -n scripts/*.sh install.sh
```

### Python Compilation

```bash
python3 -m py_compile scripts/*.py
```

### Command-Line Validation

```bash
python3 scripts/process_data.py --help
python3 scripts/generate_report.py --help
```

### End-to-End Test

Run the complete collection pipeline:

```bash
./scripts/main.sh
```

The initial installation run also serves as an integration test covering:

- Network collection.
- Source processing.
- Intelligence normalization.
- SQLite persistence.
- HTML report generation.

## 🎯 Project Goals

This project aims to provide a lightweight and maintainable approach to defensive cyber threat intelligence monitoring.

Its primary goals are:

- Centralize trusted public cybersecurity intelligence.
- Improve visibility into known vulnerabilities and actively exploited weaknesses.
- Preserve historical intelligence for reference and analysis.
- Provide an accessible and searchable HTML reporting interface.
- Automate recurring collection with minimal operational overhead.
- Maintain security-conscious data processing practices.

## 🗺️ Roadmap

Potential areas for future development:

- Additional public threat intelligence sources.
- More advanced vulnerability filtering.
- Historical trend visualization.
- Enhanced report export capabilities.
- Configurable notification mechanisms.
- Additional data quality and source health indicators.

## 🤝 Contributing

Contributions, suggestions and bug reports are welcome.

If you find an issue or have an idea for improvement:

1. Open a GitHub issue describing the problem or suggestion.
2. Include relevant logs or reproducible steps where possible.
3. Submit a pull request with a clear description of the changes.

Please avoid including API keys, credentials or sensitive operational data in issues and pull requests.

## ⚖️ Disclaimer

This project is intended exclusively for **defensive cybersecurity monitoring, research and awareness**.

It collects publicly available intelligence and does not perform vulnerability exploitation, penetration testing or unauthorized access.

Information collected from external sources should be independently verified before making security or operational decisions.

The project is provided for informational purposes and does not replace professional vulnerability management, incident response or security monitoring processes.

## 👤 Author

**Artan V.**

Cybersecurity Intelligence · Defensive Security · Automation

---

<p align="center">
  <strong>🛡️ Stay Informed. Stay Secure.</strong>
  <br>
  <sub>Cyber Threat Intelligence Dashboard</sub>
</p>
