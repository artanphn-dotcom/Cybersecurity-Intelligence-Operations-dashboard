# 🛡️ Cyber Threat Intelligence Dashboard

\<p align="center">
&#x20; \<strong>A Local-First Cyber Threat Intelligence & Monitoring Platform\</strong>
&#x20; \<br />
&#x20; Collect · Correlate · Analyze · Monitor · Report
\</p>

\<p align="center">
&#x20; \<img src="[https://img.shields.io/badge/Platform-Linux-blue?logo=linux&logoColor=white](https://img.shields.io/badge/Platform-Linux-blue?logo=linux\&logoColor=white)" alt="Linux" />
&#x20; \<img src="[https://img.shields.io/badge/Language-Bash%20%7C%20Python-yellow?logo=python&logoColor=white](https://img.shields.io/badge/Language-Bash%20%7C%20Python-yellow?logo=python\&logoColor=white)" alt="Bash and Python" />
&#x20; \<img src="[https://img.shields.io/badge/Database-SQLite-003B57?logo=sqlite&logoColor=white](https://img.shields.io/badge/Database-SQLite-003B57?logo=sqlite\&logoColor=white)" alt="SQLite" />
&#x20; \<img src="[https://img.shields.io/badge/Threat%20Intelligence-NVD%20%7C%20CISA-red](https://img.shields.io/badge/Threat%20Intelligence-NVD%20%7C%20CISA-red)" alt="Threat Intelligence" />
&#x20; \<img src="[https://img.shields.io/badge/Mode-Defensive%20Monitoring-success](https://img.shields.io/badge/Mode-Defensive%20Monitoring-success)" alt="Defensive Monitoring" />
&#x20; \<img src="[https://img.shields.io/badge/License-See%20Repository-lightgrey](https://img.shields.io/badge/License-See%20Repository-lightgrey)" alt="License" />
\</p>

---

## 📌 Overview

**Cyber Threat Intelligence Dashboard** is a defensive, local-first threat intelligence collection and reporting platform designed to help security enthusiasts, analysts, and IT professionals monitor emerging cybersecurity threats.

The platform automatically collects vulnerability intelligence from the **NIST National Vulnerability Database (NVD)**, correlates it with the **CISA Known Exploited Vulnerabilities (KEV) Catalog**, and ingests cybersecurity intelligence from trusted RSS and Atom publishers.

Collected intelligence is normalized and stored in a local **SQLite database**, preserving historical records while generating a self-contained, interactive HTML security brief.

The collector runs automatically every hour, providing an up-to-date overview of relevant vulnerabilities, security incidents, and emerging threats.

## ✨ Key Features

| Feature                           | Description                                                                                 |
| --------------------------------- | ------------------------------------------------------------------------------------------- |
| 🔎 Threat Intelligence Collection | Collects NVD CVEs, CISA KEV entries and configured cybersecurity RSS/Atom feeds.            |
| 🔗 Vulnerability Correlation      | Correlates NIST CVE records with the CISA Known Exploited Vulnerabilities catalog.          |
| 🗄️ Historical Storage            | Normalizes and stores intelligence in a local SQLite database.                              |
| ⏱️ Automated Collection           | Runs hourly through a scheduled cron job.                                                   |
| 📊 Interactive HTML Reports       | Generates a self-contained SOC-style dashboard with search, filters and expandable stories. |
| 🕒 Time-Based Reporting           | Displays intelligence from the last 24 hours while retaining historical records.            |
| 🛡️ Secure HTML Generation        | Escapes external content before rendering it in reports to reduce XSS risk.                 |
| 🔄 Fault-Tolerant Collection      | Handles individual source failures without stopping the entire collection process.          |
| 📝 Execution Logging              | Records collection activity, source failures and execution details.                         |
| 🔐 Defensive by Design            | Does not execute, download or store exploit code.                                           |

## 🖥️ Dashboard

The generated HTML report provides a centralized view of collected cybersecurity intelligence.

**Report location:**

```text
reports/latest.html
```

Features include:

- Security intelligence overview.
- CVE and vulnerability information.
- Known Exploited Vulnerabilities correlation.
- Cybersecurity news and incident monitoring.
- Searchable and filterable intelligence entries.
- Expandable article details.
- Configured intelligence source directory.
- Source collection status and failure visibility.

## 🏗️ Architecture

```text
                ┌──────────────────────────┐
                │     Public Sources       │
                ├──────────────────────────┤
                │  NIST NVD                │
                │  CISA KEV                │
                │  RSS / Atom Feeds        │
                └────────────┬─────────────┘
                             │
                             ▼
                ┌──────────────────────────┐
                │   Source Collection      │
                │                          │
                │  Bash + curl             │
                │  Timeouts & Retries      │
                │  Source Isolation        │
                └────────────┬─────────────┘
                             │
                             ▼
                ┌──────────────────────────┐
                │  Data Processing         │
                │                          │
                │  Python                  │
                │  XML Parsing             │
                │  Normalization           │
                │  CVE / KEV Correlation   │
                └────────────┬─────────────┘
                             │
                             ▼
                ┌──────────────────────────┐
                │    SQLite Database       │
                │                          │
                │  Historical Intelligence │
                │  Normalized Records      │
                └────────────┬─────────────┘
                             │
                             ▼
                ┌──────────────────────────┐
                │   HTML Report Generator  │
                │                          │
                │  Search & Filters        │
                │  Threat Overview         │
                │  Security Intelligence   │
                └────────────┬─────────────┘
                             │
                             ▼
                ┌──────────────────────────┐
                │  reports/latest.html     │
                │                          │
                │  Interactive Dashboard   │
                └──────────────────────────┘
```

## ⚙️ Requirements

### System requirements

- Linux operating system.
- Bash.
- Python 3.10 or newer.
- `curl`.
- `flock`.
- `cron` for automated hourly execution.

### Python dependencies

The Python dependency is pinned in `requirements.txt`:

- `defusedxml` – secure XML parsing for RSS and Atom feeds.

**Optional dependency:**

- `jq` – used for JSON configuration processing when available. The collector falls back to Python when it is not installed.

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

Once installation is complete, open:

```bash
xdg-open reports/latest.html
```

### Manual cron configuration

If you prefer not to let the installer modify your user crontab, add the following entry manually:

```cron
0 * * * * cd /path/to/cyber-threat-intelligence && /path/to/cyber-threat-intelligence/scripts/main.sh >> /path/to/cyber-threat-intelligence/logs/cron.log 2>&1
```

Replace the example paths with your actual project directory.

## ▶️ Running the Collector

### Full collection and report generation

```bash
./scripts/main.sh
```

This runs the complete pipeline, including source collection, processing, database updates and HTML report generation.

### Collect sources only

```bash
./scripts/collect_sources.sh
```

This retrieves source data without generating a new report.

### Open the latest report

```bash
xdg-open reports/latest.html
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

### Source reliability

Each source is processed independently.

If an endpoint fails, its failure is recorded in:

```text
data/status/status-<run-id>.jsonl
```

A failed source does not prevent other sources from being processed or the report from being generated.

**API credentials:** No API credentials are stored in the repository. If NVD API authentication is required in a future deployment, use a deployment-specific secret mechanism. Never commit API keys or expose them in shell history.

## 📁 Project Data Structure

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
│   └── latest.html
│
├── logs/
│   ├── execution.log
│   └── cron.log
│
├── scripts/
│   ├── main.sh
│   ├── collect_sources.sh
│   ├── process_data.py
│   └── generate_report.py
│
├── requirements.txt
├── install.sh
└── README.md
```

### Data retention

| Location               | Purpose                                            |
| ---------------------- | -------------------------------------------------- |
| `data/intelligence.db` | Normalized historical intelligence records.        |
| `data/raw/<run-id>/`   | Raw source responses for auditing and debugging.   |
| `data/status/`         | Individual source collection results and failures. |
| `reports/latest.html`  | Latest generated intelligence report.              |
| `logs/execution.log`   | Collector execution history.                       |
| `logs/cron.log`        | Scheduled execution output.                        |

**Note:** The report displays the last 24 hours of intelligence, but historical SQLite records are retained independently of the reporting window.

Raw source data can grow over time. Apply an appropriate retention policy outside the collector after reviewing your operational and audit requirements. Treat raw responses as untrusted input.

## 🔐 Security & Reliability

Security and reliability are core design considerations.

- **Input handling:** External content is treated as untrusted data.
- **XSS mitigation:** External content is HTML-escaped before report generation.
- **XML security:** RSS and Atom feeds are parsed using `defusedxml`.
- **Network protection:** HTTP requests use configurable timeouts.
- **Retry mechanism:** Exponential backoff helps handle temporary endpoint failures.
- **Concurrency protection:** `flock` and a lock file prevent overlapping collection runs.
- **Source isolation:** Individual feed failures do not interrupt the entire collection pipeline.
- **Data handling:** The collector does not execute, download or store exploit code.
- **External links:** Report links use `noopener` protection.
- **Time consistency:** Collection timestamps are maintained in UTC.

## 🧰 Troubleshooting

\<details> \<summary>\<strong>⚠️ A source is unavailable\</strong>\</summary>

Check the execution log:

```bash
cat logs/execution.log
```

Inspect the matching source status file:

```bash
ls -lh data/status/
```

Test the public endpoint using a browser or `curl`. If the feed has permanently moved, disable or replace it in `config/sources.json`.

\</details>

\<details>
\<summary>\<strong>🚦 NVD rate limiting\</strong>\</summary>

The collector already implements timeouts and exponential retries.

If NVD returns rate-limit errors:

- Increase the interval between collection runs.
- Reduce concurrent NVD requests from other applications.
- Consider an authorized NVD API key through a deployment-specific secret mechanism.

Never store API keys in `sources.json` or shell history.

\</details>

\<details>
\<summary>\<strong>⏰ Cron does not run\</strong>\</summary>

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

\</details>

\<details> \<summary>\<strong>🐍 Python XML parsing error\</strong>\</summary>

The collector intentionally requires `defusedxml` for secure XML parsing.

Install it using:

```bash
python3 -m pip install --user -r requirements.txt
```

Alternatively, use your Linux distribution's package manager.

\</details>

## 🧪 Testing & Validation

Run the basic syntax and compilation checks:

### Bash validation

```bash
bash -n scripts/*.sh install.sh
```

### Python compilation

```bash
python3 -m py_compile scripts/*.py
```

### Command-line validation

```bash
python3 scripts/process_data.py --help
python3 scripts/generate_report.py --help
```

### End-to-end test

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

## ⚖️ Disclaimer

This project is intended exclusively for **defensive cybersecurity monitoring, research and awareness**.

It collects publicly available intelligence and does not perform vulnerability exploitation, penetration testing or unauthorized access.

Information collected from external sources should be independently verified before making security or operational decisions.

The project is provided for informational purposes and does not replace professional vulnerability management, incident response or security monitoring processes.

## 👤 Author

**Artan V.**

Cybersecurity Intelligence · Defensive Security · Automation

---

\<p align="center">
&#x20; \<strong>🛡️ Stay Informed. Stay Secure.\</strong>
&#x20; \<br />
&#x20; \<sub>Cyber Threat Intelligence Dashboard\</sub>
\</p>
