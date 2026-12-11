import os
import json
import uuid
import shutil
from pathlib import Path
from flask import Blueprint, request, jsonify, Response, current_app
from werkzeug.utils import secure_filename
from backend.config import Config
from backend.database.models import JobModel, SuspiciousEventModel
from backend.services.job_processor import start_background_job
from backend.services.export_service import ExportService
from backend.geoip.geo_service import GeoIPService

api_bp = Blueprint("api", __name__)

def allowed_file(filename):
    allowed_exts = current_app.config.get("ALLOWED_EXTENSIONS", Config.ALLOWED_EXTENSIONS)
    return "." in filename and filename.rsplit(".", 1)[1].lower() in allowed_exts

@api_bp.route("/health", methods=["GET"])
def health_check():
    """Health check endpoint."""
    return jsonify({
        "status": "healthy",
        "service": "LogLens Security Log Analysis",
        "version": "1.0.0"
    }), 200

@api_bp.route("/jobs", methods=["GET"])
def list_jobs():
    """List recent analysis jobs."""
    try:
        limit = min(int(request.args.get("limit", 10)), 50)
        jobs = JobModel.list_jobs(limit=limit)
        return jsonify({"jobs": jobs}), 200
    except Exception as e:
        return jsonify({"error": "Failed to list jobs", "message": str(e)}), 500

@api_bp.route("/upload", methods=["POST"])
def upload_file():
    """
    Accepts log file upload, validates file type and size,
    persists it safely, and initiates asynchronous background processing.
    """
    if "file" not in request.files:
        return jsonify({"error": "No file part in the request"}), 400

    file = request.files["file"]
    if not file or file.filename == "":
        return jsonify({"error": "No file selected for upload"}), 400

    if not allowed_file(file.filename):
        allowed_exts = current_app.config.get("ALLOWED_EXTENSIONS", Config.ALLOWED_EXTENSIONS)
        return jsonify({
            "error": "Invalid file type",
            "message": f"Allowed extensions are: {', '.join(allowed_exts)}"
        }), 400

    raw_filename = secure_filename(file.filename)
    job_id = str(uuid.uuid4())
    stored_filename = f"{job_id}_{raw_filename}"
    upload_dir = Path(current_app.config.get("UPLOAD_FOLDER", Config.UPLOAD_FOLDER))
    db_path = current_app.config.get("DATABASE_PATH", Config.DATABASE_PATH)
    upload_dir.mkdir(parents=True, exist_ok=True)
    destination_path = upload_dir / stored_filename

    try:
        file.save(str(destination_path))
        file_size = destination_path.stat().st_size

        if file_size == 0:
            if destination_path.exists():
                destination_path.unlink()
            return jsonify({"error": "The uploaded log file is empty (0 bytes)"}), 400

        # Create job entry in SQLite
        JobModel.create_job(job_id, raw_filename, file_size, db_path=db_path)

        # Start asynchronous background processing thread
        start_background_job(
            job_id,
            str(destination_path),
            file_size,
            db_path=db_path,
            cleanup_file=True,
        )

        return jsonify({
            "job_id": job_id,
            "filename": raw_filename,
            "file_size": file_size,
            "status": "pending",
            "message": "File uploaded successfully. Background processing started."
        }), 202

    except Exception as e:
        if destination_path.exists():
            try:
                destination_path.unlink()
            except Exception:
                pass
        return jsonify({"error": "Upload failed", "message": str(e)}), 500


CHUNK_SIZE_BYTES = 5 * 1024 * 1024  # 5 MB per chunk


def _get_valid_upload_paths(upload_dir, upload_id):
    """Validates upload_id as a UUID and returns safe (.part, .meta.json) paths."""
    try:
        parsed_uuid = str(uuid.UUID(str(upload_id)))
    except ValueError:
        return None, None
    part_path = upload_dir / f"{parsed_uuid}.part"
    meta_path = upload_dir / f"{parsed_uuid}.meta.json"
    return part_path, meta_path


def _cleanup_partial_upload(part_path, meta_path):
    """Removes partial upload staging files safely."""
    for p in (part_path, meta_path):
        if p and p.exists():
            try:
                p.unlink()
            except Exception:
                pass


@api_bp.route("/upload/init", methods=["POST"])
def init_chunked_upload():
    """Initializes a chunked file upload session for large log files (up to 500 MB)."""
    payload = request.get_json(silent=True) or {}
    filename = payload.get("filename", "")
    file_size = payload.get("file_size", 0)

    if not filename:
        return jsonify({"error": "Filename is required"}), 400

    if not allowed_file(filename):
        allowed_exts = current_app.config.get("ALLOWED_EXTENSIONS", Config.ALLOWED_EXTENSIONS)
        return jsonify({
            "error": "Invalid file type",
            "message": f"Allowed extensions are: {', '.join(allowed_exts)}"
        }), 400

    try:
        file_size = int(file_size)
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid file_size value"}), 400

    max_size = current_app.config.get("MAX_CONTENT_LENGTH", Config.MAX_CONTENT_LENGTH)
    if file_size <= 0:
        return jsonify({"error": "The selected file is empty (0 bytes)"}), 400
    if file_size > max_size:
        return jsonify({
            "error": "File too large",
            "message": f"File size exceeds the maximum allowed size of {max_size // (1024 * 1024)} MB."
        }), 413

    raw_filename = secure_filename(filename) or "uploaded.log"
    upload_id = str(uuid.uuid4())
    upload_dir = Path(current_app.config.get("UPLOAD_FOLDER", Config.UPLOAD_FOLDER))
    upload_dir.mkdir(parents=True, exist_ok=True)
    part_path, meta_path = _get_valid_upload_paths(upload_dir, upload_id)

    try:
        part_path.touch()
        meta = {
            "upload_id": upload_id,
            "filename": raw_filename,
            "file_size": file_size,
            "bytes_received": 0,
            "next_chunk_index": 0,
        }
        meta_path.write_text(json.dumps(meta), encoding="utf-8")
        return jsonify({
            "upload_id": upload_id,
            "filename": raw_filename,
            "file_size": file_size,
            "chunk_size": CHUNK_SIZE_BYTES,
        }), 200
    except Exception as e:
        _cleanup_partial_upload(part_path, meta_path)
        return jsonify({"error": "Failed to initialize chunked upload", "message": str(e)}), 500


@api_bp.route("/upload/chunk", methods=["POST"])
def upload_chunk():
    """Appends a binary chunk to an initialized upload session in O(1) memory."""
    upload_id = request.form.get("upload_id", "")
    chunk_index_raw = request.form.get("chunk_index", "")
    chunk_file = request.files.get("chunk")

    if not upload_id or chunk_file is None:
        return jsonify({"error": "upload_id and chunk are required"}), 400

    try:
        chunk_index = int(chunk_index_raw)
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid chunk_index"}), 400

    upload_dir = Path(current_app.config.get("UPLOAD_FOLDER", Config.UPLOAD_FOLDER))
    part_path, meta_path = _get_valid_upload_paths(upload_dir, upload_id)
    if not part_path or not meta_path.exists() or not part_path.exists():
        return jsonify({"error": "Upload session not found or expired"}), 404

    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if chunk_index != meta["next_chunk_index"]:
            return jsonify({
                "error": "Unexpected chunk order",
                "expected_chunk_index": meta["next_chunk_index"],
                "received_chunk_index": chunk_index,
            }), 409

        max_size = current_app.config.get("MAX_CONTENT_LENGTH", Config.MAX_CONTENT_LENGTH)
        chunk_bytes = 0
        with open(part_path, "ab") as dest:
            while True:
                buf = chunk_file.stream.read(65536)
                if not buf:
                    break
                chunk_bytes += len(buf)
                if meta["bytes_received"] + chunk_bytes > meta["file_size"] or meta["bytes_received"] + chunk_bytes > max_size:
                    _cleanup_partial_upload(part_path, meta_path)
                    return jsonify({"error": "Uploaded bytes exceed declared or maximum allowed file size"}), 413
                dest.write(buf)

        meta["bytes_received"] += chunk_bytes
        meta["next_chunk_index"] += 1
        meta_path.write_text(json.dumps(meta), encoding="utf-8")

        return jsonify({
            "upload_id": upload_id,
            "chunk_index": chunk_index,
            "bytes_received": meta["bytes_received"],
            "file_size": meta["file_size"],
        }), 200
    except Exception as e:
        _cleanup_partial_upload(part_path, meta_path)
        return jsonify({"error": "Chunk upload failed", "message": str(e)}), 500


@api_bp.route("/upload/complete", methods=["POST"])
def complete_chunked_upload():
    """Finalizes a chunked upload and starts background log processing."""
    payload = request.get_json(silent=True) or {}
    upload_id = payload.get("upload_id", "")

    upload_dir = Path(current_app.config.get("UPLOAD_FOLDER", Config.UPLOAD_FOLDER))
    part_path, meta_path = _get_valid_upload_paths(upload_dir, upload_id)
    if not part_path or not meta_path.exists() or not part_path.exists():
        return jsonify({"error": "Upload session not found"}), 404

    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        actual_size = part_path.stat().st_size
        if actual_size != meta["file_size"] or actual_size <= 0:
            _cleanup_partial_upload(part_path, meta_path)
            return jsonify({
                "error": "Incomplete upload",
                "message": f"Expected {meta['file_size']} bytes, received {actual_size} bytes."
            }), 400

        job_id = str(uuid.uuid4())
        raw_filename = meta["filename"]
        destination_path = upload_dir / f"{job_id}_{raw_filename}"
        part_path.replace(destination_path)
        meta_path.unlink(missing_ok=True)

        db_path = current_app.config.get("DATABASE_PATH", Config.DATABASE_PATH)
        JobModel.create_job(job_id, raw_filename, actual_size, db_path=db_path)
        start_background_job(
            job_id,
            str(destination_path),
            actual_size,
            db_path=db_path,
            cleanup_file=True,
        )

        return jsonify({
            "job_id": job_id,
            "filename": raw_filename,
            "file_size": actual_size,
            "status": "pending",
            "message": "Chunked file upload completed. Background processing started."
        }), 202
    except Exception as e:
        _cleanup_partial_upload(part_path, meta_path)
        return jsonify({"error": "Failed to finalize upload", "message": str(e)}), 500


@api_bp.route("/upload/<upload_id>", methods=["DELETE"])
def cancel_chunked_upload(upload_id):
    """Aborts and cleans up an in-progress chunked upload session."""
    upload_dir = Path(current_app.config.get("UPLOAD_FOLDER", Config.UPLOAD_FOLDER))
    part_path, meta_path = _get_valid_upload_paths(upload_dir, upload_id)
    if not part_path:
        return jsonify({"error": "Invalid upload_id"}), 400
    _cleanup_partial_upload(part_path, meta_path)
    return jsonify({"status": "cancelled", "upload_id": upload_id}), 200

@api_bp.route("/demo", methods=["POST"])
def load_demo():
    """
    Triggers demo log processing through the exact same parsing and
    threat detection background pipeline as an uploaded file.
    """
    demo_source = Path(current_app.config.get("DEMO_LOG_PATH", Config.DEMO_LOG_PATH))
    if not demo_source.exists():
        return jsonify({"error": "Demo log file is not configured on server"}), 500

    job_id = str(uuid.uuid4())
    filename = "sample_access.log"
    upload_dir = Path(current_app.config.get("UPLOAD_FOLDER", Config.UPLOAD_FOLDER))
    db_path = current_app.config.get("DATABASE_PATH", Config.DATABASE_PATH)
    upload_dir.mkdir(parents=True, exist_ok=True)
    target_path = upload_dir / f"{job_id}_{filename}"

    try:
        shutil.copyfile(str(demo_source), str(target_path))
        file_size = target_path.stat().st_size

        JobModel.create_job(job_id, filename, file_size, db_path=db_path)
        start_background_job(
            job_id,
            str(target_path),
            file_size,
            db_path=db_path,
            cleanup_file=True,
        )

        return jsonify({
            "job_id": job_id,
            "filename": filename,
            "file_size": file_size,
            "status": "pending",
            "message": "Demo log analysis initialized through actual detection engine."
        }), 202
    except Exception as e:
        return jsonify({"error": "Failed to initialize demo", "message": str(e)}), 500

@api_bp.route("/jobs/<job_id>", methods=["GET"])
def get_job_status(job_id):
    """Retrieves current job status and progress percentage."""
    job = JobModel.get_job(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    return jsonify(job), 200

@api_bp.route("/jobs/<job_id>/summary", methods=["GET"])
def get_job_summary(job_id):
    """Retrieves summary metric cards for the dashboard."""
    summary = SuspiciousEventModel.get_summary(job_id)
    if not summary:
        return jsonify({"error": "Job not found"}), 404
    return jsonify(summary), 200

@api_bp.route("/jobs/<job_id>/timeline", methods=["GET"])
def get_job_timeline(job_id):
    """Retrieves hourly attack timeline for Recharts."""
    job = JobModel.get_job(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404

    data = SuspiciousEventModel.get_timeline(job_id)
    return jsonify(data), 200

@api_bp.route("/jobs/<job_id>/distribution", methods=["GET"])
def get_job_distribution(job_id):
    """Retrieves attack category counts for Recharts."""
    job = JobModel.get_job(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404

    data = SuspiciousEventModel.get_distribution(job_id)
    return jsonify(data), 200

@api_bp.route("/jobs/<job_id>/top-attackers", methods=["GET"])
def get_top_attackers(job_id):
    """Retrieves top suspicious IP addresses and their stats."""
    job = JobModel.get_job(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404

    limit = min(int(request.args.get("limit", 10)), 50)
    data = SuspiciousEventModel.get_top_attackers(job_id, limit=limit)
    return jsonify(data), 200

@api_bp.route("/jobs/<job_id>/recent-events", methods=["GET"])
def get_recent_events(job_id):
    """Retrieves paginated recent suspicious events with optional filters."""
    job = JobModel.get_job(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404

    limit = min(int(request.args.get("limit", 25)), 100)
    offset = max(int(request.args.get("offset", 0)), 0)
    category = request.args.get("category")
    severity = request.args.get("severity")
    search = request.args.get("search")

    data = SuspiciousEventModel.get_recent_events(
        job_id, limit=limit, offset=offset,
        category=category, severity=severity, search=search
    )
    return jsonify(data), 200

@api_bp.route("/jobs/<job_id>/geoip", methods=["GET"])
def get_geoip_data(job_id):
    """
    Resolves geographic locations for suspicious IPs in the job.
    Includes RFC 1918 private/public classifications and disclaimer.
    """
    job = JobModel.get_job(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404

    distinct_ips = SuspiciousEventModel.get_distinct_ips(job_id)
    geoip_db_path = current_app.config.get("GEOIP_DB_PATH", Config.GEOIP_DB_PATH)
    geo_service = GeoIPService(db_path=geoip_db_path)

    locations = []
    try:
        for item in distinct_ips:
            ip = item["ip_address"]
            geo = geo_service.lookup(ip)
            locations.append({
                "ip": ip,
                "event_count": item["event_count"],
                "categories": item["categories"].split(",") if item["categories"] else [],
                "max_severity": item["max_severity"],
                "country_code": geo["country_code"],
                "country_name": geo["country_name"],
                "city": geo["city"],
                "latitude": geo["latitude"],
                "longitude": geo["longitude"],
                "ip_type": geo["ip_type"],
                "is_public": geo["is_public"],
                "status": geo["status"],
            })
    finally:
        geo_service.close()

    return jsonify({
        "geoip_database_available": geo_service.is_available,
        "disclaimer": (
            "GeoIP data provides approximate regional ISP locations. "
            "Locations do not represent physical device addresses and should not be treated as proof of attacker physical location."
        ),
        "locations": locations,
    }), 200

@api_bp.route("/jobs/<job_id>/export/csv", methods=["GET"])
def export_csv(job_id):
    """Exports suspicious events to a structured CSV file."""
    job = JobModel.get_job(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404

    csv_data = ExportService.generate_csv(job_id)
    filename = f"loglens_events_{job_id[:8]}.csv"

    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )

@api_bp.route("/jobs/<job_id>/export/json", methods=["GET"])
def export_json(job_id):
    """Exports suspicious events to a structured JSON file."""
    job = JobModel.get_job(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404

    json_data = ExportService.generate_json(job_id)
    filename = f"loglens_events_{job_id[:8]}.json"

    return Response(
        json_data,
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )
