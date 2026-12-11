# LogLens Large-File Upload & Processing Test Report

**Date:** 2026-12-01  
**Environment:** Windows, Python 3.14.4, Waitress 3.0.2 + Flask 3.1.3, SQLite (WAL mode), React 18 + Vite 5.4.21

---

## 1. 500 MB End-to-End HTTP Chunked Upload & Processing Benchmark

Executed via `tests/benchmark_e2e_upload.py` against a live Waitress + Flask server (`127.0.0.1:5055`) using 5 MB sequential chunks (`POST /api/upload/init` -> `POST /api/upload/chunk` -> `POST /api/upload/complete`), line-by-line background processing, SQLite persistence, and Windows `GetProcessMemoryInfo` process RSS tracking.

Synthetic log composition: ~90% normal HTTP traffic, ~8% multi-vector attacks (SQLi, XSS, Directory Traversal), and ~2% malformed log lines.

| Tier | Actual File Size | Chunks (5 MB) | HTTP Upload Time | Processing Time | Total Lines | Valid Lines | Invalid Lines | Suspicious Events | RSS Before | RSS After | Peak RSS | Leftover Upload Files |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **10 MB** | 10.00 MB (`10,485,712` B) | 2 | 0.23 s | 1.72 s | 89,269 | 87,485 | 1,784 | 8,028 | 51.12 MB | 53.64 MB | 71.39 MB | 0 |
| **100 MB** | 100.00 MB (`104,857,502` B) | 20 | 1.44 s | 18.51 s | 892,708 | 874,854 | 17,854 | 80,343 | 53.71 MB | 53.73 MB | 73.89 MB | 0 |
| **500 MB** | 500.00 MB (`524,286,910` B) | 100 | 7.02 s | 95.50 s | 4,463,535 | 4,374,265 | 89,270 | 401,715 | 53.75 MB | 54.19 MB | 74.09 MB | 0 |

### Key Observations
- **Constant Memory Footprint:** Across a 50x increase in file size (10 MB to 500 MB), peak process RSS increased by only **2.70 MB** (`71.39 MB` -> `74.09 MB`), and post-processing RSS returned to **54.19 MB**.
- **Processing Throughput (500 MB):** `4,463,535` lines in `95.50 s` (~46,739 lines/sec).
- **Cleanup:** All temporary `.part`, `.meta.json`, and staged `<job_id>_*` upload files were automatically deleted after processing (`0` leftover files in the upload directory).

---

## 2. Live Browser Chunked Upload Verification

Verified end-to-end in a live browser at `http://localhost:5173` against the running Flask backend (`http://127.0.0.1:5000`) and Vite dev server:

- **Test File:** `browser_chunked_test.log` (`11,534,226` bytes / `11.0 MB`, exceeding the `5 MB` chunked upload threshold).
- **Upload & Progress UI:**
  - Navbar displayed **Backend Connected**.
  - React UI rendered live chunked upload progress (`UPLOADING CHUNK 2/3` at `91%`, `UPLOADING CHUNK 3/3` at `100%`), transitioned to background processing (`PROCESSING`), and reached `COMPLETED` (`100%`).
- **Rendered Dashboard Results:**
  - **Total Log Entries:** `98,195` (`96,233 valid / 1,962 malformed`)
  - **Suspicious Attempts:** `8,829` (`0 Crit / 8829 High / 0 Med`)
  - **Unique Threat IPs:** `1`
  - **Attack Categories:** `1`
  - **HTTP 200 Indicators:** `8,829`
  - Recharts **Attack Activity Timeline** & **Attack Distribution** charts, **Top Threat Actors** table, **GeoIP Map** (`MaxMind GeoLite2 Active`, OpenStreetMap tiles), and paginated **Suspicious Security Events** table all rendered with zero console errors and zero failed network requests.
- **Temp File Cleanup:** Verified `backend/uploads` contained `0` leftover `*browser_chunked_test*` files after completion.

---

## 3. Automated Test Suite & Production Build

- **Backend Automated Tests (`pytest -v tests`):** **34 / 34 passed in 2.03s**
  - `tests/test_api.py`: 8 passed
  - `tests/test_detector.py`: 12 passed
  - `tests/test_geoip_classification.py`: 6 passed
  - `tests/test_parser.py`: 7 passed
  - `tests/test_performance.py`: 1 passed
- **Frontend Production Build (`cd frontend; npm run build`):** **Passed** (`vite build` completed in `5.51s` with 0 errors).
