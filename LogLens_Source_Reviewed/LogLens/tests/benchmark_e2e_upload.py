import ctypes
from ctypes import wintypes
import os
import shutil
import tempfile
import threading
import time
from pathlib import Path
import requests
from waitress import serve
from backend.app import create_app
from backend.config import Config


class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def get_process_memory_mb():
    """Returns (current_rss_mb, peak_rss_mb) for the current Python process on Windows."""
    counters = PROCESS_MEMORY_COUNTERS()
    counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
    get_current_process = ctypes.windll.kernel32.GetCurrentProcess
    get_current_process.restype = wintypes.HANDLE
    get_mem_info = ctypes.windll.psapi.GetProcessMemoryInfo
    get_mem_info.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS), wintypes.DWORD]
    get_mem_info.restype = wintypes.BOOL
    handle = get_current_process()
    get_mem_info(handle, ctypes.byref(counters), counters.cb)
    return (
        counters.WorkingSetSize / (1024 * 1024),
        counters.PeakWorkingSetSize / (1024 * 1024),
    )


def generate_realistic_log_to_size(filepath, target_bytes):
    """
    Generates a realistic Apache/Nginx access log up to target_bytes.
    Mix: ~90% normal traffic, ~8% multi-vector attacks, ~2% malformed lines.
    """
    normal_lines = [
        '192.168.1.15 - - [26/Nov/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 4820 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"\n',
        '192.168.1.20 - - [26/Nov/2026:10:00:03 +0000] "GET /static/css/main.css HTTP/1.1" 200 24150 "http://example.com/" "Mozilla/5.0"\n',
        '10.0.0.42 - - [26/Nov/2026:10:00:05 +0000] "GET /api/v1/products?page=2 HTTP/1.1" 200 12400 "http://example.com/" "Mozilla/5.0"\n',
        '66.249.66.1 - - [26/Nov/2026:10:00:08 +0000] "GET /robots.txt HTTP/1.1" 200 154 "-" "Googlebot/2.1"\n',
    ]
    attack_lines = [
        '185.220.101.5 - - [26/Nov/2026:10:20:15 +0000] "GET /search?q=test\'%20OR%201=1-- HTTP/1.1" 200 18450 "-" "sqlmap/1.7"\n',
        '45.33.32.156 - - [26/Nov/2026:11:05:10 +0000] "GET /comments?author=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 200 4820 "-" "Mozilla/5.0"\n',
        '81.2.69.142 - - [26/Nov/2026:11:30:10 +0000] "GET /download?file=../../../../etc/passwd HTTP/1.1" 403 280 "-" "curl/7.88.1"\n',
    ]
    malformed_line = 'CORRUPT_LOG_LINE_MISSING_QUOTES_AND_TIMESTAMP\n'

    # Build a ~100-line block once to write quickly at ~hundreds of MB/s
    block_lines = []
    for i in range(100):
        if i % 50 == 49:
            block_lines.append(malformed_line)
        elif i % 12 == 0:
            block_lines.append(attack_lines[i % len(attack_lines)])
        else:
            block_lines.append(normal_lines[i % len(normal_lines)])
    block_bytes = "".join(block_lines).encode("utf-8")
    block_len = len(block_bytes)

    written = 0
    with open(filepath, "wb") as f:
        while written + block_len <= target_bytes:
            f.write(block_bytes)
            written += block_len
        # Top up remaining bytes with single normal lines without exceeding target_bytes
        single_line = normal_lines[0].encode("utf-8")
        while written + len(single_line) <= target_bytes:
            f.write(single_line)
            written += len(single_line)

    return os.path.getsize(filepath)


def run_chunked_upload_e2e(base_url, filepath):
    file_size = os.path.getsize(filepath)
    filename = os.path.basename(filepath)

    upload_start = time.time()
    init_res = requests.post(
        f"{base_url}/api/upload/init",
        json={"filename": filename, "file_size": file_size},
        timeout=30,
    )
    init_res.raise_for_status()
    init_data = init_res.json()
    upload_id = init_data["upload_id"]
    chunk_size = init_data["chunk_size"]

    chunk_index = 0
    with open(filepath, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            res = requests.post(
                f"{base_url}/api/upload/chunk",
                data={"upload_id": upload_id, "chunk_index": str(chunk_index)},
                files={"chunk": (filename, chunk, "application/octet-stream")},
                timeout=60,
            )
            res.raise_for_status()
            chunk_index += 1

    complete_res = requests.post(
        f"{base_url}/api/upload/complete",
        json={"upload_id": upload_id},
        timeout=30,
    )
    complete_res.raise_for_status()
    upload_elapsed = time.time() - upload_start
    job_id = complete_res.json()["job_id"]

    # Poll background processing
    proc_start = time.time()
    job_data = None
    while True:
        status_res = requests.get(f"{base_url}/api/jobs/{job_id}", timeout=30)
        status_res.raise_for_status()
        job_data = status_res.json()
        if job_data["status"] == "completed":
            break
        if job_data["status"] == "failed":
            raise RuntimeError(f"Job {job_id} failed: {job_data.get('error_message')}")
        time.sleep(0.5)
    proc_elapsed = time.time() - proc_start

    summary_res = requests.get(f"{base_url}/api/jobs/{job_id}/summary", timeout=30)
    summary_res.raise_for_status()
    summary = summary_res.json()

    return {
        "job_id": job_id,
        "upload_sec": upload_elapsed,
        "proc_sec": proc_elapsed,
        "chunks": chunk_index,
        "job": job_data,
        "summary": summary,
    }


def main():
    tmp_dir = Path(tempfile.mkdtemp(prefix="loglens_500mb_"))
    test_db = tmp_dir / "bench_500mb.db"
    test_uploads = tmp_dir / "uploads"
    test_uploads.mkdir(parents=True, exist_ok=True)

    class BenchConfig(Config):
        DATABASE_PATH = str(test_db)
        UPLOAD_FOLDER = str(test_uploads)

    app = create_app(BenchConfig)
    port = 5055
    server_thread = threading.Thread(
        target=lambda: serve(app, host="127.0.0.1", port=port, threads=4),
        daemon=True,
    )
    server_thread.start()
    time.sleep(1.0)

    base_url = f"http://127.0.0.1:{port}"
    # Progressive sizes: 10 MB, 100 MB, 500 MB (500 * 1024 * 1024 - 1024 bytes = 500.00 MiB)
    tiers = [
        ("10 MB", 10 * 1024 * 1024),
        ("100 MB", 100 * 1024 * 1024),
        ("500 MB", 500 * 1024 * 1024 - 1024),
    ]

    print("=" * 80)
    print("LOGLENS PROGRESSIVE CHUNKED UPLOAD & STREAMING BENCHMARK (UP TO 500 MB)")
    print("=" * 80)

    try:
        for label, target_bytes in tiers:
            log_path = tmp_dir / f"test_{label.replace(' ', '_')}.log"
            actual_bytes = generate_realistic_log_to_size(str(log_path), target_bytes)
            actual_mb = actual_bytes / (1024 * 1024)

            rss_before, _ = get_process_memory_mb()
            res = run_chunked_upload_e2e(base_url, str(log_path))
            rss_after, peak_rss = get_process_memory_mb()

            job = res["job"]
            print(f"\n--- Tier: {label} ({actual_mb:.2f} MB / {actual_bytes:,} bytes) ---")
            print(f"Chunks Uploaded:    {res['chunks']}")
            print(f"Upload Time:        {res['upload_sec']:.2f} s")
            print(f"Processing Time:    {res['proc_sec']:.2f} s")
            print(f"Total Lines:        {job['total_lines']:,}")
            print(f"Valid Lines:        {job['valid_lines']:,}")
            print(f"Invalid Lines:      {job['invalid_lines']:,}")
            print(f"Suspicious Events:  {job['suspicious_count']:,}")
            print(f"Process RSS Before: {rss_before:.2f} MB | After: {rss_after:.2f} MB | Peak: {peak_rss:.2f} MB")

            # Remove generated source log immediately to keep disk tidy
            log_path.unlink(missing_ok=True)
            # Verify staged upload file was cleaned up by job_processor
            leftover = list(test_uploads.iterdir())
            print(f"Upload Dir Leftover:{len(leftover)} file(s)")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        print("\nCleaned up temporary benchmark directory.")


if __name__ == "__main__":
    main()
