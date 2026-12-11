# LogLens – Project Final Report

**Project:** LogLens – Simplified Security Log Analysis (SIEM-Lite)  
**Date:** 2026-12-01  
**Workspace:** `c:\Users\vsrir\OneDrive\Attachments\Desktop\LogLens`

---

## 1. Architecture Overview

LogLens follows a decoupled client-server architecture designed for constant-memory streaming log ingestion and interactive security telemetry:

- **Ingestion & Upload Layer (`frontend/src/services/api.js`, `backend/api/routes.py`):**
  - Files `<= 5 MB` upload via `XMLHttpRequest` to `POST /api/upload` with live upload progress.
  - Files `> 5 MB` (up to `500 MB`) automatically stream in `5 MB` sequential chunks via `POST /api/upload/init` -> `POST /api/upload/chunk` -> `POST /api/upload/complete` (with `DELETE /api/upload/<upload_id>` cleanup on abort/error).
- **Asynchronous Background Processing (`backend/services/job_processor.py`):**
  - Spawns a background thread (`start_background_job`) that streams the staged log file line by line (`for line in f`), keeping memory usage constant regardless of file size.
  - Updates job progress and up to 10 sample malformed-line errors (`sample_errors`) in SQLite, batch-inserts suspicious events (`BATCH_SIZE = 1000`), and deletes the job's temporary upload file in a `finally` block.
- **Log Parser (`backend/parser/log_parser.py`):**
  - Regex-based parser (`COMBINED_PATTERN`, `FALLBACK_PATTERN`, `extract_request_parts`) supporting Apache CLF, Combined Log Format, Nginx logs, and unencoded query spaces.
- **Threat Detection Engine (`backend/detector/`):**
  - `InputNormalizer` performs up to 3 passes of recursive URL decoding, `+` to space conversion, and null-byte sanitization.
  - `ThreatDetector` matches normalized variants against compiled regex rules in `signatures.json` (SQLi, XSS, Directory Traversal) and tracks HTTP `401` failures per IP over a sliding time window (`BRUTE_FORCE_THRESHOLD = 5`, `BRUTE_FORCE_WINDOW_SECONDS = 300`) with periodic pruning of expired IP keys.
- **Persistence (`backend/database/db.py`, `backend/database/models.py`):**
  - SQLite with `PRAGMA journal_mode=WAL` and composite indexes on `suspicious_events(job_id, ...)` for fast dashboard aggregation and concurrent reads/writes.
- **GeoIP Intelligence (`backend/geoip/geo_service.py`):**
  - Integrates `geoip2.database.Reader` with `GeoLite2-City.mmdb` when available and classifies IETF special-purpose ranges (`Documentation RFC 5737/3849`, `Private RFC 1918`, `Loopback`, `Link-Local`, `Carrier-Grade NAT RFC 6598`, `Multicast`, `Reserved`) before public lookup.
- **React Dashboard (`frontend/src/App.jsx`, `frontend/src/components/`):**
  - Displays Summary Cards, Recharts Attack Activity Timeline (`AreaChart`) and Attack Distribution (`PieChart`), Top Threat Actors table, OpenStreetMap-based Leaflet GeoIP map, paginated/filterable Suspicious Security Events table, and CSV/JSON export controls.

---

## 2. Technology Stack

| Layer | Technology |
| :--- | :--- |
| **Backend** | Python 3.14.4, Flask 3.1.3, `flask-cors`, Waitress 3.0.2 (production WSGI) |
| **Database** | SQLite 3 (WAL mode, composite indexes) |
| **Threat Detection & Parsing** | Python `re`, `signatures.json`, `InputNormalizer` |
| **Geolocation** | `geoip2` 5.4.0 + MaxMind `GeoLite2-City.mmdb` (with fallback) |
| **Frontend** | React 18.3.1, Vite 5.4.21, Recharts 2.12+, Leaflet / React-Leaflet, Lucide React |
| **Testing** | `pytest` 9.2.0, `requests`, `tracemalloc`, Windows `GetProcessMemoryInfo` |

---

## 3. Implemented Features

1. **Multi-Format Streaming Log Parser:** Parses Apache CLF, Apache Combined, and Nginx access logs line by line, recording valid/invalid line counts and preserving sample parse error details.
2. **Maintainable Signature Library:** External `signatures.json` covering SQL Injection (`SQLI-001`–`SQLI-006`), Cross-Site Scripting (`XSS-001`–`XSS-005`), and Directory Traversal (`TRAV-001`–`TRAV-004`), plus stateful `BRUTE-401` correlation.
3. **Contextual Severity & Compromise Distinction:** Classifies `Critical`, `High`, `Medium`, `Low`, and explicitly distinguishes blocked probes (`400`/`401`/`403`/`404`) from HTTP `200` exposure indicators (*"requires manual verification; does not prove compromise"*).
4. **Chunked Upload & Large-File Support (up to 500 MB):** Live upload progress (`0–100%`), background job polling (`pending`, `processing`, `completed`, `failed`), and automatic temp file cleanup.
5. **Interactive Security Dashboard:** Summary cards, hourly attack timeline, category distribution chart, top attackers table, GeoIP map with OpenStreetMap tiles (zero API key required), and filterable/paginated events table.
6. **Demo Pipeline & Exports:** "Load Demo Log" runs `backend/sample_logs/sample_access.log` through the real parser/detector/SQLite pipeline; CSV (RFC 4180) and JSON exports download job-specific results.

---

## 4. Automated Test Results

- **Backend Test Suite (`$env:PYTHONPATH="."; .\venv\Scripts\python -m pytest -v tests`):**
  - **34 / 34 tests passed in 1.99s**:
    - `tests/test_api.py`: 8 passed (health, invalid extension, empty file, valid `.log` upload + cleanup + `sample_errors`, GeoIP severity ranking, chunked upload pipeline + cleanup, chunked validation/cancel, demo pipeline + exports)
    - `tests/test_detector.py`: 12 passed
    - `tests/test_geoip_classification.py`: 6 passed
    - `tests/test_parser.py`: 7 passed
    - `tests/test_performance.py`: 1 passed (10,000 lines in < 1.5s)
- **Frontend Production Build (`cd frontend; npm run build`):**
  - **Passed** (`vite build` completed in `5.68s` with 0 errors).

---

## 5. Performance & Large-File Results

Measured via `tests/benchmark_e2e_upload.py` against a live Waitress + Flask server (`127.0.0.1:5055`) using 5 MB chunked HTTP uploads and Windows process RSS tracking (full details in [LARGE_FILE_TEST_REPORT.md](LARGE_FILE_TEST_REPORT.md)):

| Tier | Actual File Size | Chunks (5 MB) | Upload Time | Processing Time | Total Lines | Valid Lines | Invalid Lines | Suspicious Events | RSS Before | RSS After | Peak RSS | Leftover Files |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **10 MB** | 10.00 MB | 2 | 0.23 s | 1.72 s | 89,269 | 87,485 | 1,784 | 8,028 | 51.12 MB | 53.64 MB | 71.39 MB | 0 |
| **100 MB** | 100.00 MB | 20 | 1.44 s | 18.51 s | 892,708 | 874,854 | 17,854 | 80,343 | 53.71 MB | 53.73 MB | 73.89 MB | 0 |
| **500 MB** | 500.00 MB | 100 | 7.02 s | 95.50 s | 4,463,535 | 4,374,265 | 89,270 | 401,715 | 53.75 MB | 54.19 MB | 74.09 MB | 0 |

Browser chunked upload workflow was also verified live at `http://localhost:5173` using an `11.0 MB` file (`browser_chunked_test.log`), confirming chunk progress (`2/3`, `3/3`), background processing, full dashboard rendering, and zero leftover files.

---

## 6. Known Limitations

1. **Access Log Scope:** Standard web server access logs record request lines and headers, not `POST` request bodies (e.g., JSON payloads), unless extended server logging is configured.
2. **GeoIP Accuracy:** GeoLite2 provides approximate ISP/regional coordinates and cannot pinpoint an attacker's exact physical address.
3. **Browser UI at 500 MB:** While the 500 MB chunked HTTP upload and SQLite processing pipeline was verified end-to-end via Python `requests` + Waitress, and the React chunked upload UI was verified in-browser with an 11 MB (3-chunk) file, uploading a full 500 MB file directly through the browser UI was not manually clicked through.
4. **Deployment Target:** Production configuration (`.env.example`, `waitress`, `vite build`) is prepared, but the application has not been deployed to an external cloud host (as hosting credentials/accounts are external to this workspace).

---

## 7. Setup & Run Instructions (Windows PowerShell)

1. **Install Backend Dependencies:**
   ```powershell
   cd c:\Users\vsrir\OneDrive\Attachments\Desktop\LogLens
   python -m venv venv
   .\venv\Scripts\pip install -r requirements.txt
   ```
2. **Install Frontend Dependencies:**
   ```powershell
   cd frontend
   npm install
   cd ..
   ```
3. **Start Backend (Terminal 1):**
   ```powershell
   cd c:\Users\vsrir\OneDrive\Attachments\Desktop\LogLens
   $env:PYTHONPATH="."
   .\venv\Scripts\python backend/app.py
   ```
   *(Production WSGI alternative: `.\venv\Scripts\waitress-serve --port=5000 backend.app:app`)*
4. **Start Frontend (Terminal 2):**
   ```powershell
   cd c:\Users\vsrir\OneDrive\Attachments\Desktop\LogLens\frontend
   npm run dev
   ```
5. **Open Application:** Navigate to `http://localhost:5173`.
