import pytest
import time
import json
import io
from backend.app import create_app
from backend.config import Config
from backend.database.db import init_db

@pytest.fixture
def client(tmp_path):
    test_db = tmp_path / "test_loglens.db"
    test_upload = tmp_path / "test_uploads"
    test_upload.mkdir()

    class TestConfig(Config):
        TESTING = True
        DATABASE_PATH = str(test_db)
        UPLOAD_FOLDER = str(test_upload)

    app = create_app(TestConfig)
    with app.test_client() as client:
        yield client

def test_health_endpoint(client):
    res = client.get("/api/health")
    assert res.status_code == 200
    data = res.get_json()
    assert data["status"] == "healthy"
    assert "LogLens" in data["service"]

def test_upload_invalid_extension(client):
    data = {
        "file": (io.BytesIO(b"sample data"), "malicious.exe")
    }
    res = client.post("/api/upload", data=data, content_type="multipart/form-data")
    assert res.status_code == 400
    json_data = res.get_json()
    assert "Invalid file type" in json_data["error"]

def test_upload_empty_file(client):
    data = {
        "file": (io.BytesIO(b""), "empty.log")
    }
    res = client.post("/api/upload", data=data, content_type="multipart/form-data")
    assert res.status_code == 400
    json_data = res.get_json()
    assert "empty" in json_data["error"]

def test_demo_log_pipeline_execution(client):
    # 1. Trigger demo log processing
    res = client.post("/api/demo")
    assert res.status_code == 202
    job_info = res.get_json()
    job_id = job_info["job_id"]
    assert job_id is not None

    # 2. Poll job status until completed
    max_wait = 10
    start = time.time()
    completed = False
    while time.time() - start < max_wait:
        status_res = client.get(f"/api/jobs/{job_id}")
        assert status_res.status_code == 200
        job_data = status_res.get_json()
        if job_data["status"] == "completed":
            completed = True
            break
        elif job_data["status"] == "failed":
            pytest.fail(f"Job failed: {job_data.get('error_message')}")
        time.sleep(0.3)

    assert completed is True

    # 3. Verify Dashboard Summary
    summary_res = client.get(f"/api/jobs/{job_id}/summary")
    assert summary_res.status_code == 200
    summary = summary_res.get_json()
    assert summary["total_lines"] > 0
    assert summary["valid_lines"] > 0
    assert summary["invalid_lines"] > 0  # Our demo log has corrupt lines
    assert summary["total_suspicious"] > 0
    assert summary["unique_ips"] > 0

    # 4. Verify Timeline
    timeline_res = client.get(f"/api/jobs/{job_id}/timeline")
    assert timeline_res.status_code == 200
    timeline_data = timeline_res.get_json()
    assert "timeline" in timeline_data
    assert len(timeline_data["timeline"]) > 0

    # 5. Verify Distribution
    dist_res = client.get(f"/api/jobs/{job_id}/distribution")
    assert dist_res.status_code == 200
    dist_data = dist_res.get_json()
    categories = [d["category"] for d in dist_data]
    assert "SQL Injection" in categories
    assert "Cross-Site Scripting" in categories
    assert "Directory Traversal" in categories

    # 6. Verify Top Attackers
    top_res = client.get(f"/api/jobs/{job_id}/top-attackers")
    assert top_res.status_code == 200
    attackers = top_res.get_json()
    assert len(attackers) > 0
    assert "ip_address" in attackers[0]

    # 7. Verify Recent Events
    events_res = client.get(f"/api/jobs/{job_id}/recent-events?limit=10")
    assert events_res.status_code == 200
    events_data = events_res.get_json()
    assert len(events_data["events"]) > 0

    # 8. Verify GeoIP lookup
    geo_res = client.get(f"/api/jobs/{job_id}/geoip")
    assert geo_res.status_code == 200
    geo_data = geo_res.get_json()
    assert "locations" in geo_data
    assert "disclaimer" in geo_data

    # 9. Verify CSV Export
    csv_res = client.get(f"/api/jobs/{job_id}/export/csv")
    assert csv_res.status_code == 200
    assert "text/csv" in csv_res.content_type
    assert "ip_address,timestamp" in csv_res.get_data(as_text=True)

    # 10. Verify JSON Export
    json_res = client.get(f"/api/jobs/{job_id}/export/json")
    assert json_res.status_code == 200
    assert "application/json" in json_res.content_type
    exported = json.loads(json_res.get_data(as_text=True))
    assert exported["job_id"] == job_id
    assert len(exported["events"]) > 0


def test_upload_valid_log_file_cleanup_and_sample_errors(client, tmp_path):
    """
    Verifies valid .log upload, config isolation, malformed line error tracking,
    and cleanup of only the job's temporary file.
    """
    test_upload_dir = tmp_path / "test_uploads"
    unrelated_file = test_upload_dir / "keep_me.log"
    unrelated_file.write_text("unrelated file", encoding="utf-8")

    log_content = (
        '192.168.1.10 - - [25/Nov/2026:10:00:01 +0000] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0"\n'
        '185.220.101.5 - - [25/Nov/2026:10:01:00 +0000] "GET /items?id=1%20UNION%20SELECT%201,2 HTTP/1.1" 200 2048 "-" "sqlmap"\n'
        '185.220.101.5 - - [25/Nov/2026:10:02:00 +0000] "GET /search?q=alert(1) HTTP/1.1" 403 200 "-" "Mozilla/5.0"\n'
        'CORRUPT LINE WITHOUT QUOTES OR TIMESTAMP\n'
    ).encode("utf-8")

    res = client.post(
        "/api/upload",
        data={"file": (io.BytesIO(log_content), "valid_test.log")},
        content_type="multipart/form-data",
    )
    assert res.status_code == 202
    job_id = res.get_json()["job_id"]

    # Poll until completed
    job_data = None
    for _ in range(40):
        status_res = client.get(f"/api/jobs/{job_id}")
        assert status_res.status_code == 200
        job_data = status_res.get_json()
        if job_data["status"] == "completed":
            break
        elif job_data["status"] == "failed":
            pytest.fail(f"Job failed: {job_data.get('error_message')}")
        time.sleep(0.15)

    assert job_data is not None and job_data["status"] == "completed"
    assert job_data["total_lines"] == 4
    assert job_data["valid_lines"] == 3
    assert job_data["invalid_lines"] == 1
    assert job_data["suspicious_count"] == 2

    # Verify sample_errors preserves malformed line details
    assert isinstance(job_data["sample_errors"], list)
    assert len(job_data["sample_errors"]) == 1
    assert job_data["sample_errors"][0]["line"] == 4
    assert "does not match" in job_data["sample_errors"][0]["error"]

    # Verify temp file was cleaned up, while unrelated file was NOT touched
    uploaded_temp = test_upload_dir / f"{job_id}_valid_test.log"
    assert not uploaded_temp.exists()
    assert unrelated_file.exists()

    # Verify GeoIP max_severity uses High > Medium (not alphabetical Medium > High)
    geo_res = client.get(f"/api/jobs/{job_id}/geoip")
    assert geo_res.status_code == 200
    locations = geo_res.get_json()["locations"]
    assert len(locations) == 1
    assert locations[0]["ip"] == "185.220.101.5"
    assert locations[0]["max_severity"] == "High"


def test_geoip_severity_ranking_critical_over_medium(client, tmp_path):
    """
    Explicitly verifies Critical > High > Medium > Low ranking in get_distinct_ips.
    """
    from backend.database.models import JobModel, SuspiciousEventModel

    db_path = str(tmp_path / "test_loglens.db")
    job_id = "sev-rank-job-1"
    JobModel.create_job(job_id, "sev.log", 100, db_path=db_path)

    SuspiciousEventModel.insert_batch(
        [
            {
                "job_id": job_id,
                "ip_address": "8.8.8.8",
                "timestamp": "2026-11-25T10:00:00Z",
                "timestamp_hour": "2026-11-25 10:00",
                "http_method": "GET",
                "request_path": "/a",
                "status_code": 403,
                "attack_category": "Cross-Site Scripting",
                "severity": "Medium",
                "matched_signature": "XSS-005",
                "detection_reason": "test",
                "is_potential_success": False,
            },
            {
                "job_id": job_id,
                "ip_address": "8.8.8.8",
                "timestamp": "2026-11-25T10:01:00Z",
                "timestamp_hour": "2026-11-25 10:00",
                "http_method": "GET",
                "request_path": "/b",
                "status_code": 200,
                "attack_category": "SQL Injection",
                "severity": "Critical",
                "matched_signature": "SQLI-001",
                "detection_reason": "test",
                "is_potential_success": True,
            },
        ],
        db_path=db_path,
    )

    geo_res = client.get(f"/api/jobs/{job_id}/geoip")
    assert geo_res.status_code == 200
    locations = geo_res.get_json()["locations"]
    assert len(locations) == 1
    assert locations[0]["max_severity"] == "Critical"


def test_chunked_upload_pipeline_and_cleanup(client, tmp_path):
    """
    Tests chunked upload flow: /api/upload/init -> /api/upload/chunk (x3) -> /api/upload/complete
    and verifies background processing + temporary file cleanup.
    """
    test_upload_dir = tmp_path / "test_uploads"
    payload_lines = [
        '192.168.1.10 - - [25/Nov/2026:10:00:01 +0000] "GET /home HTTP/1.1" 200 512 "-" "Mozilla/5.0"\n',
        '185.220.101.5 - - [25/Nov/2026:10:01:00 +0000] "GET /items?id=1%20UNION%20SELECT%201,2 HTTP/1.1" 200 1024 "-" "sqlmap"\n',
        '45.33.32.156 - - [25/Nov/2026:10:02:00 +0000] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 403 200 "-" "Mozilla/5.0"\n',
        'MALFORMED_CHUNK_TEST_LINE\n',
    ]
    full_bytes = "".join(payload_lines).encode("utf-8")

    # 1. Init chunked upload
    init_res = client.post(
        "/api/upload/init",
        json={"filename": "chunked_test.log", "file_size": len(full_bytes)},
    )
    assert init_res.status_code == 200
    upload_id = init_res.get_json()["upload_id"]

    # 2. Split into 3 chunks and upload sequentially
    part1 = full_bytes[:80]
    part2 = full_bytes[80:190]
    part3 = full_bytes[190:]
    for idx, chunk_bytes in enumerate([part1, part2, part3]):
        chunk_res = client.post(
            "/api/upload/chunk",
            data={
                "upload_id": upload_id,
                "chunk_index": str(idx),
                "chunk": (io.BytesIO(chunk_bytes), "chunked_test.log"),
            },
            content_type="multipart/form-data",
        )
        assert chunk_res.status_code == 200
        assert chunk_res.get_json()["chunk_index"] == idx

    # 3. Complete upload
    complete_res = client.post("/api/upload/complete", json={"upload_id": upload_id})
    assert complete_res.status_code == 202
    job_id = complete_res.get_json()["job_id"]

    # 4. Poll until completed
    job_data = None
    for _ in range(40):
        status_res = client.get(f"/api/jobs/{job_id}")
        assert status_res.status_code == 200
        job_data = status_res.get_json()
        if job_data["status"] == "completed":
            break
        elif job_data["status"] == "failed":
            pytest.fail(f"Job failed: {job_data.get('error_message')}")
        time.sleep(0.15)

    assert job_data is not None and job_data["status"] == "completed"
    assert job_data["total_lines"] == 4
    assert job_data["valid_lines"] == 3
    assert job_data["invalid_lines"] == 1
    assert job_data["suspicious_count"] == 2

    # 5. Verify .part, .meta.json, and final staged file are all cleaned up
    assert not (test_upload_dir / f"{upload_id}.part").exists()
    assert not (test_upload_dir / f"{upload_id}.meta.json").exists()
    assert not (test_upload_dir / f"{job_id}_chunked_test.log").exists()


def test_chunked_upload_validation_and_cancel(client, tmp_path):
    """Tests chunked upload validation errors and DELETE cleanup."""
    test_upload_dir = tmp_path / "test_uploads"

    # Invalid extension
    res = client.post("/api/upload/init", json={"filename": "bad.exe", "file_size": 100})
    assert res.status_code == 400

    # Empty file
    res = client.post("/api/upload/init", json={"filename": "empty.log", "file_size": 0})
    assert res.status_code == 400

    # Exceeds 500 MB
    res = client.post(
        "/api/upload/init",
        json={"filename": "huge.log", "file_size": (500 * 1024 * 1024) + 1},
    )
    assert res.status_code == 413

    # Init valid session, send out-of-order chunk, then cancel
    init_res = client.post("/api/upload/init", json={"filename": "cancel.log", "file_size": 100})
    assert init_res.status_code == 200
    upload_id = init_res.get_json()["upload_id"]

    bad_chunk = client.post(
        "/api/upload/chunk",
        data={
            "upload_id": upload_id,
            "chunk_index": "2",
            "chunk": (io.BytesIO(b"abc"), "cancel.log"),
        },
        content_type="multipart/form-data",
    )
    assert bad_chunk.status_code == 409

    del_res = client.delete(f"/api/upload/{upload_id}")
    assert del_res.status_code == 200
    assert not (test_upload_dir / f"{upload_id}.part").exists()
    assert not (test_upload_dir / f"{upload_id}.meta.json").exists()
