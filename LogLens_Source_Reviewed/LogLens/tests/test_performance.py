import time
import os
import uuid
import tempfile
import pytest
from backend.config import Config
from backend.parser.log_parser import LogParser
from backend.detector.threat_detector import ThreatDetector
from backend.services.job_processor import process_log_file_sync
from backend.database.models import JobModel, SuspiciousEventModel
from backend.database.db import init_db

def generate_synthetic_log(filepath, num_lines=10000):
    """Generates a synthetic log file with normal and malicious entries."""
    sample_templates = [
        '192.168.1.{i} - - [25/Nov/2026:10:00:00 +0000] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0"\n',
        '10.0.0.{i} - - [25/Nov/2026:10:01:00 +0000] "GET /images/logo.png HTTP/1.1" 304 - "-" "Mozilla/5.0"\n',
        '198.51.100.{i} - - [25/Nov/2026:10:02:00 +0000] "GET /products?id=1%20UNION%20SELECT%20null,pass%20FROM%20users HTTP/1.1" 200 4500 "-" "sqlmap"\n',
        '45.33.32.{i} - - [25/Nov/2026:10:03:00 +0000] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 200 2300 "-" "Mozilla/5.0"\n',
        '89.248.165.{i} - - [25/Nov/2026:10:04:00 +0000] "GET /download?file=../../../../etc/passwd HTTP/1.1" 403 250 "-" "curl/7.68.0"\n',
        'BAD LOG LINE WITH CORRUPTED FORMAT NO QUOTES\n'
    ]
    with open(filepath, "w", encoding="utf-8") as f:
        for idx in range(num_lines):
            template = sample_templates[idx % len(sample_templates)]
            f.write(template.format(i=(idx % 250) + 1))

def test_streaming_performance_10k_lines(tmp_path):
    log_file = tmp_path / "perf_10k.log"
    db_file = tmp_path / "perf_test.db"
    
    # Direct Config to temp db
    Config.DATABASE_PATH = str(db_file)
    init_db(str(db_file))

    num_lines = 10000
    generate_synthetic_log(str(log_file), num_lines=num_lines)

    file_size_mb = os.path.getsize(str(log_file)) / (1024 * 1024)

    # Process and measure throughput
    job_id = f"test-perf-{uuid.uuid4()}"
    JobModel.create_job(job_id, "perf_10k.log", os.path.getsize(str(log_file)))

    start_time = time.time()
    process_log_file_sync(job_id, str(log_file), os.path.getsize(str(log_file)))
    elapsed = time.time() - start_time

    lines_per_sec = num_lines / elapsed if elapsed > 0 else num_lines

    job = JobModel.get_job(job_id)
    assert job["status"] == "completed"
    assert job["total_lines"] == num_lines
    assert job["valid_lines"] > 0
    assert job["invalid_lines"] > 0
    assert job["suspicious_count"] > 0

    print(f"\n[PERFORMANCE] Processed {num_lines} lines ({file_size_mb:.2f} MB) in {elapsed:.2f}s ({lines_per_sec:.0f} lines/sec)")
    assert lines_per_sec > 1000
