import threading
import os
from pathlib import Path
from backend.database.models import JobModel, SuspiciousEventModel
from backend.parser.log_parser import LogParser
from backend.detector.threat_detector import ThreatDetector

BATCH_SIZE = 1000
PROGRESS_UPDATE_INTERVAL = 5000  # Lines between DB progress updates
MAX_SAMPLE_ERRORS = 10


def process_log_file_sync(
    job_id,
    file_path,
    file_size=0,
    db_path=None,
    cleanup_file=False,
):
    """
    Synchronous processing function executed in a background thread.
    Streams the log file line by line with O(1) memory complexity.

    Args:
        job_id: Unique job identifier.
        file_path: Path to the log file to analyze.
        file_size: Expected file size in bytes.
        db_path: Optional explicit SQLite database path (for thread/test isolation).
        cleanup_file: If True, removes `file_path` in a finally block after processing.
    """
    JobModel.update_job_status(job_id, "processing", db_path=db_path)

    total_lines = 0
    valid_lines = 0
    invalid_lines = 0
    suspicious_count = 0
    events_batch = []
    sample_errors = []
    bytes_read = 0

    detector = ThreatDetector()

    try:
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"Log file not found: {file_path}")

        actual_file_size = os.path.getsize(file_path)
        if actual_file_size == 0:
            JobModel.update_job_progress(
                job_id, 100, 0, 0, 0, 0, sample_errors=[], db_path=db_path
            )
            JobModel.update_job_status(job_id, "completed", db_path=db_path)
            return

        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                total_lines += 1
                bytes_read += len(line.encode("utf-8", errors="replace"))
                is_valid, parsed_data, err_msg = LogParser.parse_line(line)

                if is_valid:
                    valid_lines += 1
                    threat = detector.analyze_event(parsed_data)
                    if threat:
                        suspicious_count += 1
                        event_record = {
                            "job_id": job_id,
                            "ip_address": parsed_data["ip_address"],
                            "timestamp": parsed_data["timestamp"],
                            "timestamp_hour": parsed_data["timestamp_hour"],
                            "http_method": parsed_data["http_method"],
                            "request_path": parsed_data["request_path"],
                            "status_code": parsed_data["status_code"],
                            "response_size": parsed_data["response_size"],
                            "user_agent": parsed_data["user_agent"],
                            "referrer": parsed_data["referrer"],
                            "attack_category": threat["attack_category"],
                            "severity": threat["severity"],
                            "matched_signature": threat["matched_signature"],
                            "detection_reason": threat["detection_reason"],
                            "is_potential_success": threat["is_potential_success"],
                        }
                        events_batch.append(event_record)

                        if len(events_batch) >= BATCH_SIZE:
                            SuspiciousEventModel.insert_batch(events_batch, db_path=db_path)
                            events_batch = []
                else:
                    invalid_lines += 1
                    if len(sample_errors) < MAX_SAMPLE_ERRORS and err_msg:
                        sample_errors.append({
                            "line": total_lines,
                            "error": err_msg,
                        })

                if total_lines % PROGRESS_UPDATE_INTERVAL == 0:
                    pct = min(99, int((bytes_read / actual_file_size) * 100)) if actual_file_size > 0 else 50
                    JobModel.update_job_progress(
                        job_id,
                        pct,
                        total_lines,
                        valid_lines,
                        invalid_lines,
                        suspicious_count,
                        sample_errors=sample_errors,
                        db_path=db_path,
                    )

        if events_batch:
            SuspiciousEventModel.insert_batch(events_batch, db_path=db_path)
            events_batch = []

        JobModel.update_job_progress(
            job_id,
            100,
            total_lines,
            valid_lines,
            invalid_lines,
            suspicious_count,
            sample_errors=sample_errors,
            db_path=db_path,
        )
        JobModel.update_job_status(job_id, "completed", db_path=db_path)

    except Exception as e:
        error_msg = f"Processing error: {str(e)}"
        print(f"[Error] Job {job_id} failed: {error_msg}")
        if events_batch:
            try:
                SuspiciousEventModel.insert_batch(events_batch, db_path=db_path)
            except Exception:
                pass
        JobModel.update_job_progress(
            job_id,
            0,
            total_lines,
            valid_lines,
            invalid_lines,
            suspicious_count,
            sample_errors=sample_errors,
            db_path=db_path,
        )
        JobModel.update_job_status(
            job_id, "failed", error_message=error_msg, db_path=db_path
        )
    finally:
        if cleanup_file and file_path:
            try:
                target = Path(file_path)
                if target.is_file():
                    target.unlink()
            except Exception as cleanup_err:
                print(f"[Warning] Failed to clean up temporary file {file_path}: {cleanup_err}")


def start_background_job(
    job_id,
    file_path,
    file_size=0,
    db_path=None,
    cleanup_file=True,
):
    """Spawns a daemon thread to process the file asynchronously."""
    thread = threading.Thread(
        target=process_log_file_sync,
        args=(job_id, file_path, file_size, db_path, cleanup_file),
        daemon=True,
    )
    thread.start()
    return thread
