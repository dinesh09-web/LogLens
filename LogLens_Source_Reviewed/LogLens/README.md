# LogLens – Simplified Security Log Analysis

> **A SIEM-lite Security Log Analysis Tool for System Administrators**

LogLens is an autonomous web application designed for System Administrators (SysAdmins) to upload web server access logs (`.log`, `.txt`) and instantly analyze them for suspicious activities, security anomalies, and common web application attacks.

Featuring an **$O(1)$ constant-memory streaming parser**, a **customizable regex-based threat detection engine**, **SQLite persistence with WAL mode**, and an **interactive React dashboard powered by Recharts and Leaflet**, LogLens answers the five fundamental cybersecurity questions:

1. **Who attacked the server?** (Source IP addresses, frequency, and threat actor ranking)
2. **How did they attack it?** (Methods, injected payloads, signatures, and targeted paths)
3. **When did the suspicious activity occur?** (Hourly timeline and attack frequency trends)
4. **Which attack categories were detected?** (SQL Injection, XSS, Directory Traversal, Brute Force)
5. **Was the attack potentially executed?** (Contextual status code analysis distinguishing between blocked probes and HTTP 200 responses)

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Project Objectives](#2-project-objectives)
3. [Key Features](#3-key-features)
4. [Technology Stack](#4-technology-stack)
5. [Project Folder Structure](#5-project-folder-structure)
6. [Prerequisites](#6-prerequisites)
7. [Installation Instructions](#7-installation-instructions)
8. [Backend Setup](#8-backend-setup)
9. [Frontend Setup](#9-frontend-setup)
10. [How to Run the Application](#10-how-to-run-the-application)
11. [How to Upload a Log File](#11-how-to-upload-a-log-file)
12. [How to Use Demo Logs](#12-how-to-use-demo-logs)
13. [How the Parser Works](#13-how-the-parser-works)
14. [How the Threat Detection Engine Works](#14-how-the-threat-detection-engine-works)
15. [Attack Signature Explanations](#15-attack-signature-explanations)
16. [Database Design](#16-database-design)
17. [API Documentation](#17-api-documentation)
18. [GeoIP Setup & Fallback](#18-geoip-setup--fallback)
19. [Testing & Quality Assurance](#19-testing--quality-assurance)
20. [Limitations](#20-limitations)
21. [Deployment Instructions](#21-deployment-instructions)
22. [Internship Review Demonstration Script](#22-internship-review-demonstration-script)

---

## 1. Project Overview

Modern web servers generate millions of access log lines each day. Full-scale Enterprise SIEM (Security Information and Event Management) platforms such as Splunk or Elastic Security are often heavy, expensive, and require dedicated infrastructure.

**LogLens** bridges this gap by providing a lightweight, SIEM-lite tool tailored for SysAdmins and security analysts. It allows users to drop raw access log files directly into a browser, runs background thread analysis without freezing the browser or exhausting server RAM, and displays actionable threat intelligence within seconds.

---

## 2. Project Objectives

- **Demystify Security Logs**: Convert complex, raw CLF/Combined log lines into intuitive visual metrics.
- **Large-File Resilience**: Reliably process log files up to 500 MB without high memory spikes or browser crashes using line-by-line streaming.
- **Contextual Threat Severity**: Distinguish between harmless scanning probes (HTTP 403/404) and potential exploit executions (HTTP 200 with data payloads).
- **Extensible Threat Signatures**: Maintain signatures in a standalone `signatures.json` catalog so new attack rules can be added without modifying backend code.
- **Realistic Demonstration**: Provide a built-in "Load Demo Log" pipeline that routes authentic attacks through the exact same parsing and threat detection engine as user-uploaded files.

---

## 3. Key Features

- **Multi-Format Parsing**: Supports Apache Common Log Format (CLF), Combined Log Format, and standard Nginx access logs.
- **Resilient Line Handling**: Never assumes logs are clean; tracks valid lines, flags malformed lines, and logs parse errors without stopping.
- **Four Core Attack Categories**:
  - **SQL Injection (SQLi)**: Tautologies (`' OR 1=1`), UNION SELECT, blind sleep injections, schema enumerations, comment tricks.
  - **Cross-Site Scripting (XSS)**: `<script>` tags, inline DOM event handlers (`onerror=`, `onload=`), and `javascript:` pseudo-protocols.
  - **Directory Traversal**: Unix/Windows sensitive file paths (`/etc/passwd`, `win.ini`, `boot.ini`) and encoded sequences (`%2e%2e%2f`).
  - **Brute Force Attacks**: Correlates repeated HTTP 401 authentication failures per IP within a sliding time window.
- **Recursive URL Normalization**: Decodes single-, double-, and multi-stage URL-encoded payloads before signature inspection.
- **Background Job Execution**: Uploaded files spawn background threads with live progress tracking (0–100%) and line counters.
- **Interactive Visualizations**:
  - Hourly attack timeline chart (Recharts AreaChart)
  - Threat category distribution (Recharts Donut Chart)
  - Top attacking IP addresses table with search and filtering
  - Paginated recent suspicious events table with category, severity, and text filters
  - Geographic IP mapping (Leaflet map with Dark Matter tiles)
- **Data Exporting**: One-click export of analyzed threats to RFC 4180 **CSV** and structured **JSON**.

---

## 4. Technology Stack

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| **Backend** | Python 3.14+ / Flask 3.1+ | REST API, background worker threads, file validation |
| **Database** | SQLite 3 | Embedded database with WAL mode and composite indexes |
| **Parsing Engine** | Python `re` + Streaming Generators | O(1) memory line-by-line regex parsing |
| **Threat Detection**| JSON Signatures + Normalizer | Evasion-resistant pattern matching & correlation |
| **Frontend** | React 18 / Vite 5 | Reactive Single Page Application (SPA) |
| **Charts** | Recharts 2.12+ | Responsive SVG timeline and category charts |
| **Map** | Leaflet / React-Leaflet | Approximate IP geolocation visualization |
| **Icons & Styles** | Lucide React / Vanilla CSS | SOC-themed cybersecurity dark mode UI |

---

## 5. Project Folder Structure

```
LogLens/
├── backend/
│   ├── __init__.py
│   ├── app.py                      # Flask factory, blueprints, CORS & error handlers
│   ├── config.py                   # Central configuration (DB, uploads, thresholds)
│   ├── api/
│   │   ├── __init__.py
│   │   └── routes.py               # REST API endpoints (/api/*)
│   ├── database/
│   │   ├── __init__.py
│   │   ├── db.py                   # SQLite connection with WAL mode & table init
│   │   └── models.py               # JobModel & SuspiciousEventModel data access
│   ├── detector/
│   │   ├── __init__.py
│   │   ├── normalizer.py           # Multi-pass URL decoding & evasion sanitizer
│   │   ├── signatures.json         # Extensible attack signature library
│   │   └── threat_detector.py      # Core threat evaluation & brute-force tracker
│   ├── geoip/
│   │   ├── __init__.py
│   │   └── geo_service.py          # MaxMind GeoLite2 lookup & RFC 1918 classifier
│   ├── parser/
│   │   ├── __init__.py
│   │   └── log_parser.py           # Regex parser for CLF, Combined, and Nginx logs
│   ├── sample_logs/
│   │   └── sample_access.log       # Realistic multi-vector demo log file
│   ├── services/
│   │   ├── __init__.py
│   │   ├── export_service.py       # CSV and JSON report generators
│   │   └── job_processor.py        # Asynchronous background thread processor
│   └── uploads/                    # Secure local staging for uploaded log files
├── frontend/
│   ├── index.html                  # HTML entry point
│   ├── package.json                # Frontend dependencies
│   ├── vite.config.js              # Vite server & backend API proxy
│   └── src/
│       ├── App.jsx                 # Main dashboard container & polling coordinator
│       ├── index.css               # Cybersecurity dark mode design system
│       ├── main.jsx                # React DOM mount point
│       ├── components/
│       │   ├── AttackDistributionChart.jsx # Donut chart of attack categories
│       │   ├── AttackTimelineChart.jsx     # Hourly attack frequency area chart
│       │   ├── ExportButtons.jsx           # CSV & JSON export actions
│       │   ├── GeoIPMap.jsx                # Leaflet map & IP classification list
│       │   ├── Navbar.jsx                  # Top navigation with live backend status
│       │   ├── RecentEventsTable.jsx       # Paginated, filterable event inspector
│       │   ├── SeverityBadge.jsx           # Color-coded severity indicators
│       │   ├── SummaryCards.jsx            # High-level metric summary cards
│       │   ├── TopAttackersTable.jsx       # Ranked threat actors table
│       │   └── UploadSection.jsx           # Drag-and-drop dropzone & demo launcher
│       └── services/
│           └── api.js                      # REST API client wrapper
├── tests/
│   ├── __init__.py
│   ├── benchmark_large_file.py     # Multi-tier performance and memory benchmark
│   ├── test_api.py                 # API integration and export tests
│   ├── test_detector.py            # Threat detection & normalization unit tests
│   ├── test_geoip_classification.py# RFC 1918 vs RFC 5737 documentation & public IP tests
│   ├── test_parser.py              # CLF/Combined format parsing tests
│   └── test_performance.py         # 10k synthetic lines performance test
├── .gitignore                      # Git exclusion rules
├── package.json                    # Root task runner scripts
├── README.md                       # Comprehensive documentation
└── requirements.txt                # Python backend dependencies
```

---

## 6. Prerequisites

Ensure your system has the following installed:

- **Python**: Version 3.10 or higher (Tested on Python 3.14.4)
- **Node.js**: Version 18.0 or higher (Tested on Node.js v24.14.1)
- **npm**: Version 9.0 or higher (Tested on npm 11.11.0)
- **OS**: Windows (PowerShell), macOS, or Linux

---

## 7. Installation Instructions

Open **Windows PowerShell** in the project root directory (`LogLens`):

```powershell
cd c:\Users\vsrir\OneDrive\Attachments\Desktop\LogLens
```

### 1. Python Virtual Environment Setup

```powershell
# Create the virtual environment
python -m venv venv

# Install backend dependencies
.\venv\Scripts\pip install -r requirements.txt
```

### 2. Frontend Dependencies Setup

```powershell
cd frontend
npm install
cd ..
```

---

## 8. Backend Setup

The SQLite database (`backend/database/loglens.db`) initializes automatically when the application starts.

You can verify the backend independently using:

```powershell
$env:PYTHONPATH="."
.\venv\Scripts\python -c "import backend.app; print('Backend loaded successfully')"
```

---

## 9. Frontend Setup

The frontend connects to the backend through a Vite reverse proxy configured in `frontend/vite.config.js`. Requests made to `/api/*` on port 5173 are automatically proxied to Flask on port 5000, eliminating CORS issues.

To test building the frontend production bundle:

```powershell
cd frontend
npm run build
cd ..
```

---

## 10. How to Run the Application

To run the complete application, open **two PowerShell windows**:

### Terminal 1 – Start the Backend Server

```powershell
cd c:\Users\vsrir\OneDrive\Attachments\Desktop\LogLens
$env:PYTHONPATH="."
.\venv\Scripts\python backend/app.py
```
*Output: `Running on http://127.0.0.1:5000`*

### Terminal 2 – Start the Frontend Server

```powershell
cd c:\Users\vsrir\OneDrive\Attachments\Desktop\LogLens\frontend
npm run dev
```
*Output: `Local: http://localhost:5173/`*

### Accessing the Web Application

Open your browser and navigate to:
👉 **`http://localhost:5173`**

The top right corner of the navbar will display a glowing green **"Backend Connected"** indicator.

---

## 11. How to Upload a Log File

1. Navigate to `http://localhost:5173`.
2. Drag and drop any `.log` or `.txt` access log file into the **Log File Ingestion Engine** dropzone, or click **"Browse Log File"**.
3. The system validates the file format and size (up to 500 MB).
4. A background job is immediately created. The progress bar reflects real-time streaming progress, showing processed line counts, detected threats, and malformed line counts.
5. Once complete, the dashboard populates with metrics, charts, threat actors, and geolocations.

---

## 12. How to Use Demo Logs

If you do not have an active server log ready:

1. Click the purple **"Load Demo Log"** button in the upload panel.
2. The backend copies `backend/sample_logs/sample_access.log` and launches the exact same ingestion and detection pipeline.
3. The demo file contains:
   - Legitimate search crawler visits (`Googlebot`) and browser traffic
   - Multi-stage SQL injection attacks (`1 UNION SELECT`, `' OR 1=1--`, `sleep(5)`)
   - Cross-Site Scripting (`<script>`, `<img onerror=...>`, `javascript:eval(...)`)
   - Directory Traversal (`/etc/passwd`, `win.ini`, `boot.ini`, `%2e%2e%2f`)
   - Repeated HTTP 401 authentication brute-force floods (`Hydra v9.2`)
   - Corrupted lines testing error handling
4. You will see authentic metrics generated directly from SQLite.

---

## 13. How the Parser Works

The parser (`backend/parser/log_parser.py`) is designed for maximum throughput and memory efficiency:

1. **Regular Expression Architecture**:
   - `COMBINED_PATTERN`: Parses IP, remote user, timestamp, HTTP method, path, protocol, status code, response size, referrer, and user-agent.
   - `FALLBACK_PATTERN`: Recovers non-standard or unquoted request lines.
2. **Streaming Execution**:
   - Uses Python file iteration (`for line in f:`), which reads lines in small buffered chunks.
   - Memory stays constant ($O(1)$) regardless of whether the file is 10 KB or 500 MB.
3. **Resilience & Accounting**:
   - Empty lines are skipped.
   - Malformed lines are recorded in the `invalid_lines` counter.
   - The parser never throws unhandled exceptions that halt the ingestion job.

---

## 14. How the Threat Detection Engine Works

The detection engine (`backend/detector/threat_detector.py`) operates through three stages:

### Stage 1: Input Normalization & De-obfuscation
Attackers often disguise payloads using URL encoding or case tricks. The `InputNormalizer` (`backend/detector/normalizer.py`):
- Executes recursive URL decoding (up to 3 passes) to unwrap `%252e%252e%252f` into `../../`.
- Converts `+` query delimiters to spaces.
- Strips null-byte injections (`%00`, `\x00`).
- Generates normalized variants evaluated against the signatures.

### Stage 2: Signature Pattern Matching
Normalized variants are matched against pre-compiled regex signatures loaded from `signatures.json`.

### Stage 3: Brute Force Correlation
For HTTP 401 Unauthorized responses, a sliding time-window queue tracks failed requests per IP address. If an IP exceeds `BRUTE_FORCE_THRESHOLD` (default: 5) within `BRUTE_FORCE_WINDOW_SECONDS` (default: 300s), a Brute Force threat event is triggered.

### Stage 4: Contextual Severity Classification
- **Low**: Information reconnaissance or minor path probes returning 404.
- **Medium**: Known attack syntax returning standard client errors (400, 403, 404).
- **High**: Dangerous signatures (e.g. `UNION SELECT`, `/etc/passwd`) or brute-force floods.
- **Critical**:
  - Exploit probe that returned **HTTP 200 OK with response data** (`is_potential_success = True`), indicating potential execution or file leakage.
  - Severe brute force attacks exceeding 20+ failed attempts.

> **Important Security Clarification**: An HTTP 200 response on an attack URL flags **Potential Execution / Success** and advises SysAdmin review. LogLens clearly documents that log analysis alone does not guarantee compromise without server-side verification.

---

## 15. Attack Signature Explanations

Signatures reside in `backend/detector/signatures.json`:

| Signature ID | Category | Detection Focus | Base Severity |
| :--- | :--- | :--- | :--- |
| `SQLI-001` | SQL Injection | Boolean tautologies (`' OR 1=1`, `' OR 'x'='x'`) | High |
| `SQLI-002` | SQL Injection | `UNION SELECT` record extraction attempts | High |
| `SQLI-003` | SQL Injection | Injected SQL keywords (`DROP TABLE`, `INSERT INTO`) | High |
| `SQLI-004` | SQL Injection | Time-based blind injection probes (`sleep()`, `benchmark()`) | High |
| `SQLI-005` | SQL Injection | Schema enumeration probes (`information_schema`, `sqlite_master`) | High |
| `SQLI-006` | SQL Injection | Stacked query execution or comment characters (`--`, `/* */`) | Medium |
| `XSS-001` | Cross-Site Scripting | Direct HTML `<script>` tag injection | High |
| `XSS-002` | Cross-Site Scripting | `javascript:` pseudo-protocol in URLs or attributes | High |
| `XSS-003` | Cross-Site Scripting | Inline DOM event handlers (`onerror=`, `onload=`) | High |
| `XSS-004` | Cross-Site Scripting | Multimedia tags with executable script attributes (`<img onerror>`) | High |
| `XSS-005` | Cross-Site Scripting | DOM cookie theft APIs (`document.cookie`, `eval()`) | Medium |
| `TRAV-001` | Directory Traversal | Relative path traversal sequences (`../`, `..\`) | High |
| `TRAV-002` | Directory Traversal | Probes targeting Unix system files (`/etc/passwd`, `/etc/shadow`) | High |
| `TRAV-003` | Directory Traversal | Probes targeting Windows files (`win.ini`, `system32`, `boot.ini`) | High |
| `TRAV-004` | Directory Traversal | Probes targeting application secrets (`.env`, `wp-config.php`) | High |
| `BRUTE-401`| Brute Force | Correlated HTTP 401 authentication failures from single IP | High / Critical |

---

## 16. Database Design

LogLens uses SQLite with **Write-Ahead Logging (WAL)** enabled (`PRAGMA journal_mode=WAL;`), allowing concurrent reads from the API while background worker threads write log events.

### Tables

#### `jobs`
Tracks processing jobs and file metrics.
- `id` (TEXT PRIMARY KEY): Unique UUID4 string
- `filename` (TEXT): Sanitized original file name
- `file_size` (INTEGER): File size in bytes
- `status` (TEXT): `'pending'`, `'processing'`, `'completed'`, `'failed'`
- `progress` (INTEGER): Percentage (0 to 100)
- `total_lines` (INTEGER): Total lines parsed
- `valid_lines` (INTEGER): Successfully parsed lines
- `invalid_lines` (INTEGER): Malformed / unparseable lines
- `suspicious_count` (INTEGER): Total threat events detected
- `error_message` (TEXT): Failure description if status is `'failed'`
- `created_at`, `started_at`, `completed_at` (TIMESTAMP)

#### `suspicious_events`
Stores individual security events.
- `id` (INTEGER PRIMARY KEY AUTOINCREMENT)
- `job_id` (TEXT, FOREIGN KEY): Associated job
- `ip_address` (TEXT): Attacking IP
- `timestamp` (TEXT): ISO 8601 timestamp
- `timestamp_hour` (TEXT): Hourly grouping bucket (e.g., `2026-11-25 10:00`)
- `http_method` (TEXT): GET, POST, PUT, etc.
- `request_path` (TEXT): Full request URI and query parameters
- `status_code` (INTEGER): HTTP status code returned by server
- `response_size` (INTEGER): Response size in bytes
- `user_agent` (TEXT): Client user agent string
- `referrer` (TEXT): HTTP referrer
- `attack_category` (TEXT): SQLi, XSS, Directory Traversal, Brute Force
- `severity` (TEXT): Low, Medium, High, Critical
- `matched_signature` (TEXT): Signature ID (e.g., `SQLI-001`)
- `detection_reason` (TEXT): Explanatory reason
- `is_potential_success` (INTEGER): 1 if HTTP 200, else 0

### Indexes for High Performance
- `idx_events_job` on `suspicious_events(job_id)`
- `idx_events_job_ip` on `suspicious_events(job_id, ip_address)`
- `idx_events_job_cat` on `suspicious_events(job_id, attack_category)`
- `idx_events_job_sev` on `suspicious_events(job_id, severity)`
- `idx_events_job_hour` on `suspicious_events(job_id, timestamp_hour)`

---

## 17. API Documentation

All endpoints return JSON responses.

### 1. Health Check
- **Endpoint**: `GET /api/health`
- **Response**: `200 OK`
  ```json
  {
    "service": "LogLens Security Log Analysis",
    "status": "healthy",
    "version": "1.0.0"
  }
  ```

### 2. Upload Log File (Direct & Chunked)
- **Direct Upload Endpoint**: `POST /api/upload`
- **Body**: `multipart/form-data` with `file` field (used for files `<= 5 MB`)
- **Response**: `202 Accepted`
  ```json
  {
    "file_size": 154200,
    "filename": "access.log",
    "job_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
    "message": "File uploaded successfully. Background processing started.",
    "status": "pending"
  }
  ```
- **Chunked Upload Endpoints** (used automatically for files `> 5 MB` up to `500 MB`):
  - `POST /api/upload/init` — JSON `{ "filename": "large.log", "file_size": 524286910 }` -> returns `{ "upload_id", "chunk_size": 5242880 }`
  - `POST /api/upload/chunk` — `multipart/form-data` with `upload_id`, `chunk_index`, and `chunk` -> streams 5 MB chunk in 64 KB blocks to `.part`
  - `POST /api/upload/complete` — JSON `{ "upload_id": "..." }` -> finalizes upload and returns `202 Accepted` with `job_id`
  - `DELETE /api/upload/<upload_id>` — aborts and cleans up partial staging files

### 3. Load Demo Log
- **Endpoint**: `POST /api/demo`
- **Response**: `202 Accepted`
  ```json
  {
    "file_size": 4200,
    "filename": "sample_access.log",
    "job_id": "a5c7f8e1-d2a4-4f9e-8b1c-3e5f7a9b0c2d",
    "message": "Demo log analysis initialized through actual detection engine.",
    "status": "pending"
  }
  ```

### 4. Job Status
- **Endpoint**: `GET /api/jobs/<job_id>`
- **Response**: `200 OK`
  ```json
  {
    "completed_at": "2026-11-25T14:40:02Z",
    "filename": "sample_access.log",
    "id": "a5c7f8e1-d2a4-4f9e-8b1c-3e5f7a9b0c2d",
    "invalid_lines": 2,
    "progress": 100,
    "status": "completed",
    "suspicious_count": 27,
    "total_lines": 54,
    "valid_lines": 52
  }
  ```

### 5. Dashboard Summary
- **Endpoint**: `GET /api/jobs/<job_id>/summary`
- **Response**: `200 OK`
  ```json
  {
    "potential_compromises": 11,
    "severity_breakdown": {
      "Critical": 8,
      "High": 14,
      "Medium": 5,
      "Low": 0
    },
    "total_lines": 54,
    "total_suspicious": 27,
    "unique_categories": 4,
    "unique_ips": 7,
    "valid_lines": 52
  }
  ```

### 6. Attack Timeline
- **Endpoint**: `GET /api/jobs/<job_id>/timeline`
- **Response**: `200 OK`
  ```json
  {
    "categories": ["Brute Force", "Cross-Site Scripting", "Directory Traversal", "SQL Injection"],
    "timeline": [
      {
        "Brute Force": 10,
        "Directory Traversal": 3,
        "SQL Injection": 4,
        "time": "2026-11-25 10:00",
        "total": 17
      }
    ]
  }
  ```

### 7. Attack Distribution
- **Endpoint**: `GET /api/jobs/<job_id>/distribution`
- **Response**: `200 OK`
  ```json
  [
    {"category": "Brute Force", "count": 14},
    {"category": "SQL Injection", "count": 6},
    {"category": "Directory Traversal", "count": 4},
    {"category": "Cross-Site Scripting", "count": 3}
  ]
  ```

### 8. Top Attackers
- **Endpoint**: `GET /api/jobs/<job_id>/top-attackers?limit=10`
- **Response**: `200 OK`
  ```json
  [
    {
      "ip_address": "203.0.113.195",
      "last_seen": "2026-11-25T10:40:20Z",
      "max_severity": "Critical",
      "potential_success_count": 0,
      "request_count": 10,
      "top_category": "Brute Force"
    }
  ]
  ```

### 9. Recent Events
- **Endpoint**: `GET /api/jobs/<job_id>/recent-events?limit=25&offset=0&category=SQL+Injection`
- **Response**: `200 OK`

### 10. GeoIP Intelligence
- **Endpoint**: `GET /api/jobs/<job_id>/geoip`
- **Response**: `200 OK`

### 11. CSV Export
- **Endpoint**: `GET /api/jobs/<job_id>/export/csv`
- **Response**: `text/csv` attachment file

### 12. JSON Export
- **Endpoint**: `GET /api/jobs/<job_id>/export/json`
- **Response**: `application/json` attachment file

---

## 18. GeoIP Setup & Fallback

LogLens integrates with MaxMind's **GeoLite2-City** database and **OpenStreetMap** for zero-API-key map rendering.

### How Geolocation Works
1. When an IP address is analyzed, it is first evaluated using Python's standard `ipaddress` module against rigorous IETF standards:
   - **Documentation Networks**: `192.0.2.0/24` (TEST-NET-1), `198.51.100.0/24` (TEST-NET-2), `203.0.113.0/24` (TEST-NET-3), and `2001:db8::/32` are classified as **Documentation (RFC 5737 / 3849)**. They are explicitly distinguished and never mislabeled as RFC 1918 private addresses.
   - **Private Networks**: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, and `fc00::/7` are classified as **Private (RFC 1918)**.
   - **Loopback**: `127.0.0.0/8`, `::1` are classified as **Loopback (Localhost)**.
   - **Link-Local**: `169.254.0.0/16`, `fe80::/10` are classified as **Link-Local**.
   - **Carrier-Grade NAT**: `100.64.0.0/10` is classified as **Carrier-Grade NAT (RFC 6598)**.
   - **Public**: Routable public IP addresses are classified as **Public**.
2. **Map Tile Provider**:
   - The map component uses **OpenStreetMap** standard tiles (`tile.openstreetmap.org`) with proper attribution and zero API key requirements, completely avoiding watermarks or commercial rate limits.
3. **Graceful Fallback**: If the `GeoLite2-City.mmdb` file is absent, LogLens **continues running seamlessly** without errors. It classifies IPs accurately and clearly indicates:
   > *"GeoLite2 Fallback Mode: Database file not loaded. Public IPs listed as Unresolved."*

### Optional: Adding the Official GeoLite2 Database
To enable full offline coordinate resolution for public IPs:
1. Create a free account at [MaxMind](https://www.maxmind.com/).
2. Download `GeoLite2-City.mmdb`.
3. Place the file at:
   `backend/geoip/GeoLite2-City.mmdb`
4. Restart the backend. The dashboard will automatically switch to **"MaxMind GeoLite2 Active"**.

---

## 19. Testing & Quality Assurance

LogLens includes an automated test suite covering all layers:

### Running the Complete Test Suite

```powershell
$env:PYTHONPATH="."
.\venv\Scripts\python -m pytest -v -s tests
```

*Expected output: `34 passed in ~2.0s`*

### Test Breakdown
- `tests/test_geoip_classification.py`: RFC 5737 documentation test networks (203.0.113.x, 198.51.100.x, 192.0.2.x, 2001:db8::), RFC 1918 private subnets, loopback, link-local, carrier-grade NAT, and public IP classifications.
- `tests/test_parser.py`: Apache CLF, Combined, unencoded spaces in query paths (`' OR 1=1`), Nginx hyphenated size, corrupted lines, empty lines, timestamp parsing.
- `tests/test_detector.py`: SQL injection, UNION SELECT, XSS tags, event handlers, directory traversal, double URL-encoded traversals, brute-force correlation, window expiry, and verifying that HTTP 200 responses are treated as potential exposure indicators rather than proof of compromise.
- `tests/test_api.py`: Upload validation, empty file prevention, invalid file extension blocking, valid `.log` upload + temp cleanup + `sample_errors`, chunked upload pipeline (`init`/`chunk`/`complete`/`DELETE`), GeoIP severity ranking, demo log execution, summary, timeline, distribution, top attackers, recent events, CSV export, JSON export.
- `tests/test_performance.py`: Streaming throughput test on 10,000 synthetic log lines.

### Large-File Benchmark Results (Up to 500 MB)

Run the end-to-end chunked upload & streaming benchmark:

```powershell
$env:PYTHONPATH="."
.\venv\Scripts\python -u tests/benchmark_e2e_upload.py
```

#### Measured E2E Benchmark Data (Live Waitress + Flask + SQLite):

| Tier | File Size | Chunks (5 MB) | Upload Time | Processing Time | Total Lines | Peak Process RSS |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **10 MB** | 10.00 MB | 2 | 0.23 s | 1.72 s | 89,269 | **71.39 MB** |
| **100 MB** | 100.00 MB | 20 | 1.44 s | 18.51 s | 892,708 | **73.89 MB** |
| **500 MB** | 500.00 MB | 100 | 7.02 s | 95.50 s | 4,463,535 | **74.09 MB** |

See [LARGE_FILE_TEST_REPORT.md](LARGE_FILE_TEST_REPORT.md) for full details.

---

## 20. Limitations

1. **Access Logs vs. Full Packet Payloads**: Access logs only record HTTP request lines and headers. Attack payloads delivered within `POST` body contents (such as JSON API payloads) are typically not logged by default Apache/Nginx configurations unless custom logging modules (e.g. `mod_security`) are enabled.
2. **GeoIP Precision**: IP geolocation provides approximate regional/ISP-level data. It does not provide exact physical street addresses or pinpoint an attacker's computer.
3. **Encrypted HTTPS Traffic**: LogLens analyzes server access logs produced *after* SSL/TLS termination by the web server.

---

## 21. Deployment Instructions

### Production Deployment Strategy

1. **WSGI Server**: In production, serve the Flask backend using a production WSGI server such as `Gunicorn` or `Waitress`:
   ```bash
   pip install waitress
   waitress-serve --port=5000 backend.app:app
   ```
2. **Frontend Static Serving**: Run `npm run build` inside `frontend/`. The generated `dist/` directory can be served via Nginx or integrated directly with Flask static file routing.
3. **Environment Variables**: Copy `.env.example` to `.env` and configure:
   - `SECRET_KEY`: Set to a strong cryptographically generated secret.
   - `DATABASE_PATH`: Set to a persistent directory path.
   - `UPLOAD_FOLDER`: Set to a dedicated storage volume with adequate quota.
   - `BRUTE_FORCE_THRESHOLD`: Adjust threshold based on server traffic patterns (default: 5).
   - `BRUTE_FORCE_WINDOW_SECONDS`: Adjust sliding window (default: 300).

---

## 22. Internship Review Demonstration Script

When presenting this project to your internship evaluator or manager:

1. **Introduction**:
   > *"I have built LogLens, a SIEM-lite security log analysis tool designed to help System Administrators quickly detect web server attacks without the complexity of heavy enterprise platforms."*
2. **Architecture**:
   > *"The project is built with Python Flask on the backend, SQLite with Write-Ahead Logging for persistent storage, and React with Recharts on the frontend. The parser uses a streaming generator with constant O(1) memory, allowing it to process large files up to 500 MB without RAM spikes."*
3. **Live Demo**:
   > *"Let me demonstrate by clicking 'Load Demo Log'. This runs real traffic through our detection engine in the background."*
4. **Threat Findings**:
   > - *Point to Summary Cards*: *"Here we see total lines parsed, malformed lines tracked, and flagged threat categories."*
   > - *Point to Timeline Chart*: *"The timeline groups attacks by hour, showing when an attack spike occurred."*
   > - *Point to Distribution Chart*: *"The donut chart illustrates the attack vectors: SQL Injection, XSS, Directory Traversal, and Brute Force."*
   > - *Point to Top Threat Actors*: *"The top attackers table identifies the malicious IPs and notes whether any attack returned an HTTP 200, which we highlight as a potential exposure indicator for further review."*
5. **Data Export**:
   > *"Finally, the findings can be exported immediately to structured CSV or JSON for integration into external incident reports."*
6. **Testing & QA**:
   > *"All 34 automated unit, API, and performance tests pass, and an end-to-end 500 MB chunked upload and streaming benchmark (4.46 million lines) completed with 74.09 MB peak process RSS."*

---

*LogLens – Developed autonomously with high-performance Python, React, and cybersecurity best practices.*
