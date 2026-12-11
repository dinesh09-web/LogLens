import csv
import io
import json
from datetime import datetime, timezone
from backend.database.models import SuspiciousEventModel, JobModel

class ExportService:
    @staticmethod
    def generate_csv(job_id):
        """Generates RFC 4180 compliant CSV string for a job's suspicious events."""
        events = SuspiciousEventModel.get_all_events(job_id)
        output = io.StringIO()
        fieldnames = [
            "ip_address",
            "timestamp",
            "http_method",
            "status_code",
            "response_size",
            "attack_category",
            "severity",
            "is_potential_success",
            "matched_signature",
            "detection_reason",
            "request_path",
            "user_agent",
        ]
        
        writer = csv.DictWriter(
            output,
            fieldnames=fieldnames,
            extrasaction="ignore",
            quoting=csv.QUOTE_MINIMAL
        )
        writer.writeheader()

        for event in events:
            writer.writerow({
                "ip_address": event.get("ip_address"),
                "timestamp": event.get("timestamp"),
                "http_method": event.get("http_method"),
                "status_code": event.get("status_code"),
                "response_size": event.get("response_size"),
                "attack_category": event.get("attack_category"),
                "severity": event.get("severity"),
                "is_potential_success": "YES" if event.get("is_potential_success") else "NO",
                "matched_signature": event.get("matched_signature"),
                "detection_reason": event.get("detection_reason"),
                "request_path": event.get("request_path"),
                "user_agent": event.get("user_agent"),
            })

        return output.getvalue()

    @staticmethod
    def generate_json(job_id):
        """Generates structured JSON representation for a job's suspicious events."""
        job = JobModel.get_job(job_id)
        events = SuspiciousEventModel.get_all_events(job_id)

        data = {
            "job_id": job_id,
            "filename": job["filename"] if job else "unknown",
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "total_suspicious_events": len(events),
            "events": events,
        }
        return json.dumps(data, indent=2)
