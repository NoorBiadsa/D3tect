# D3tect — Phishing Email & Live Inbox Threat Intelligence Analyzer

**D3tect** (`v2.0.0`) is a Python-based phishing investigation tool, local web security console, and live read-only IMAP inbox monitor. It inspects `.eml` files, pasted RFC822 email sources, standalone URLs/IPs, and incoming mailbox messages by combining local phishing heuristics with threat intelligence from **VirusTotal**, **urlscan.io**, **AbuseIPDB**, and **RDAP**.

---

## Key Features

### 1. Local Web Dashboard & Real-Time Console
- **Drag-and-Drop `.eml` & Raw Source Analysis**: Upload one or multiple `.eml` files, paste raw email source (e.g., Gmail's *"Show original"*), or trigger a built-in synthetic phishing demo (`Try Demo Phish`).
- **Quick IOC Lookup**: Inspect individual URLs or public IPv4/IPv6 addresses directly from the dashboard.
- **Live Server-Sent Events (SSE)**: Real-time scan progress bars, status updates, and verdict toast notifications without page reloads.
- **Persistent SQLite History & Caching**: Stores scan reports in `d3tect.db` and caches completed indicator lookups to conserve free-tier API quotas (with manual **Re-scan** to bypass cache and **JSON Export** for reports).

### 2. Live Read-Only IMAP Inbox Monitoring
- **Safe Read-Only Access**: Connects over SSL/TLS (or STARTTLS) using `SELECT READ-ONLY` and `BODY.PEEK[]`—never marking unread messages as read, modifying, or deleting emails.
- **Baseline & Deduplication**: Tracks seen IMAP `UID`/`UIDVALIDITY` pairs in SQLite so existing mailbox history does not flood API rate limits when monitoring starts.
- **Provider Presets & On-Demand Fetch**: Includes presets for Gmail (`imap.gmail.com`), Outlook/M365 (`outlook.office365.com`), Yahoo, and iCloud, plus **Check Now** and **Fetch & Scan Latest** controls.

### 3. Threat Intelligence Integrations
- **VirusTotal v3**: Checks existing cached URL reports first to save quota before submitting fresh scans; enforces a 15-second throttle (4 requests/minute free tier) with automatic HTTP `429` retry; performs privacy-safe SHA-256 hash lookups for attachments and inner archive files (never uploads raw attachment bytes).
- **urlscan.io v1**: Submits URLs for live browser/DOM analysis (`unlisted` with automatic fallback to `public` when required by account tier) and returns risk scores, categories, targeted brands, server IP/country, report links, and screenshot links.
- **AbuseIPDB v2**: Queries 90-day abuse confidence scores, report counts, ISP/domain metadata, usage types, and Tor exit-node flags for IPs harvested from routing headers, email bodies, and resolved URL hostnames.
- **Free RDAP Domain Age Lookup**: Queries `rdap.org` (no API key required) to detect Newly Registered Domains (NRDs created within 14–30 days).
- **URL Shortener & Redirect Chain Unrolling**: Follows HTTP `301`–`308` redirects, HTML `<meta http-equiv="refresh">` redirects, and open-redirect query parameters (`?redirect=`, `?url=`, `?next=`, etc.) to expose the final landing URL.

### 4. Local Phishing Heuristics & Deep Payload Inspection
- **Authentication & Spoofing Checks**: Parses `SPF`, `DKIM`, and `DMARC` results (`Authentication-Results`, `ARC-Authentication-Results`, `Received-SPF`) and flags `Reply-To` domain mismatches and display-name spoofing.
- **Lookalike & Homograph Domain Detection**: Detects IDN Punycode (`xn--`) homographs, leetspeak/character-substitution typosquatting, Damerau-Levenshtein near-matches, combo-squatting, and deceptive brand subdomains.
- **QR Code ("Quishing") Detection**: Decodes embedded PNG QR codes offline in pure Python (plus extracts payloads from QR-generator `<img src>` URLs) and feeds discovered links into the URL scanner.
- **Social-Engineering & Urgency NLP Heuristics**: Scores urgency/coercion, credential/MFA harvesting lures, Business Email Compromise (BEC) phrases, zero-width Unicode evasion, and hidden CSS blocks, and generates a plain-English executive briefing.
- **In-Memory Attachment Inspection**: Unpacks `.zip` and `.tar`/`.tgz` archives in memory to detect encrypted archives, double extensions (e.g., `.pdf.exe`), and executable payloads; inspects Office documents (OOXML & legacy OLE2) for VBA/XLM macros and external Remote Template/OLE Injection; and scans `.html`/`.svg` attachments for credential-harvesting `<input type="password">` forms and JavaScript Blob/Base64 smuggling patterns.

---

## Project Structure

```text
D3tect/
├── D3tect.py               # Entry point (launches Web Dashboard by default, or CLI mode with an .eml path)
├── d3tect/
│   ├── __init__.py         # Package metadata and version
│   ├── config.py           # .env loading, API key alias resolution, and IMAP defaults
│   ├── parser.py           # RFC822/.eml parsing, URL/IP harvesting, QR/header/attachment extraction
│   ├── heuristics.py       # Lookalike domain detection, NLP scoring, deep attachment inspection, briefings
│   ├── qr.py               # Pure-Python PNG QR decoder/generator and HTML QR image extractor
│   ├── intel.py            # VirusTotal v3, urlscan.io v1, AbuseIPDB v2, RDAP, and redirect unrolling
│   ├── scanner.py          # Async ScanManager worker, SSE EventBus, and 0–100 composite risk scoring
│   ├── imap_monitor.py     # Read-only IMAP polling engine and UID tracking
│   ├── storage.py          # SQLite persistence for scans, indicator TTL cache, and IMAP seen UIDs
│   └── server.py           # Local HTTP REST API, static web server, SSE stream, and demo .eml builder
└── web/
    ├── index.html          # Single-page web console UI
    ├── styles.css          # Dark SOC dashboard stylesheet
    └── app.js              # Frontend state management, SSE client, and report rendering
```

---

## Prerequisites & Installation

- **Python**: Python 3.10+ (tested on Python 3.14)
- **External Dependencies**: `requests` and `python-dotenv` (all UI, HTTP serving, SQLite storage, IMAP monitoring, archive inspection, and PNG QR decoding use Python's standard library).

```powershell
# Create and activate a virtual environment (if not already using .venv)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install required packages
pip install requests python-dotenv
```

---

## Configuration (`.env`)

Create a `.env` file in the project root (or configure keys directly from the **Settings** modal inside the web dashboard). At least one threat-intelligence API key is required for external lookups; any missing service is skipped gracefully.

```ini
# Threat Intelligence API Keys
VIRUSTOTAL_API_KEY=your_virustotal_api_key
URLSCAN_API_KEY=your_urlscan_api_key
ABUSEIPDB_API_KEY=your_abuseipdb_api_key

# Optional: Default Live IMAP Monitor Settings
IMAP_HOST=imap.gmail.com
IMAP_PORT=993
IMAP_USER=your_email@gmail.com
IMAP_PASSWORD=your_16_char_app_password
IMAP_FOLDER=INBOX
IMAP_POLL_INTERVAL=30
IMAP_SSL=true
IMAP_INITIAL_MODE=new_only
```

> **Supported Key Aliases:** `d3tect/config.py` also resolves `SCAN_IO_API_KEY` for urlscan.io and `abuseIPDB_API_KEY` for AbuseIPDB.

### Gmail Live Monitoring Note
Google blocks standard account passwords for IMAP connections. To monitor a Gmail inbox:
1. Enable **2-Step Verification** on your Google Account.
2. Create a **16-character Google App Password** in your Google Account security settings.
3. Paste that App Password into the **Live Email Monitor** tab (or `IMAP_PASSWORD` in `.env`).

---

## Usage

### Web Dashboard GUI (Default)
Start the local web server and open the dashboard at `http://127.0.0.1:8080`:

```powershell
.\.venv\Scripts\python.exe D3tect.py
```

Optional server flags:
- `--host <ip>`: Bind address (default: `127.0.0.1`)
- `--port <port>`: Preferred port (default: `8080`; auto-increments if busy)
- `--no-browser`: Start the server without auto-opening a browser tab
- `--gui`: Force launching the Web Dashboard

### CLI Mode
Scan a single `.eml` file directly in the terminal:

```powershell
.\.venv\Scripts\python.exe D3tect.py path\to\suspicious.eml
```

---

## Risk Scoring & Verdicts

Each scan aggregates header/authentication failures, lookalike domains, RDAP domain age, redirect chains, QR code payloads, NLP social-engineering heuristics, deep attachment findings, and API verdicts into a `0–100` risk score:

| Risk Score | Verdict | Meaning |
| :--- | :--- | :--- |
| `0 – 24` | **Clean** | No malicious detections, spoofing anomalies, or high-risk payloads flagged. |
| `25 – 69` | **Suspicious** | Multiple caution signals (e.g., auth softfail, young domain, prior abuse reports, or social-engineering cues). |
| `70 – 100` | **Malicious** | High-confidence phishing/malware indicators (e.g., AV/urlscan detections, lookalike domain spoofing, VBA macros, HTML smuggling, or high AbuseIPDB/Tor hits). |
