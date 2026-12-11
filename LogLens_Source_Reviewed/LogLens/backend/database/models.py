import json
import sqlite3
from datetime import datetime, timezone
from backend.database.db import get_db_connection

def utc_now_iso():
    return datetime.now(timezone.utc).isoformat()

def _parse_job_row(row):
    """Converts a SQLite job row to a dict and deserializes sample_errors JSON."""
    if not row:
        return None
    job_dict = dict(row)
    raw_errors = job_dict.get("sample_errors")
    if raw_errors:
        try:
            job_dict["sample_errors"] = json.loads(raw_errors)
        except Exception:
            job_dict["sample_errors"] = []
    else:
        job_dict["sample_errors"] = []
    return job_dict

class JobModel:
    @staticmethod
    def create_job(job_id, filename, file_size, db_path=None):
        conn = get_db_connection(db_path)
        try:
            now = utc_now_iso()
            conn.execute(
                """
                INSERT INTO jobs (id, filename, file_size, status, progress, created_at)
                VALUES (?, ?, ?, 'pending', 0, ?)
                """,
                (job_id, filename, file_size, now),
            )
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def update_job_status(job_id, status, error_message=None, db_path=None):
        conn = get_db_connection(db_path)
        try:
            now = utc_now_iso()
            if status == "processing":
                conn.execute(
                    "UPDATE jobs SET status = ?, started_at = ? WHERE id = ?",
                    (status, now, job_id),
                )
            elif status in ("completed", "failed"):
                conn.execute(
                    "UPDATE jobs SET status = ?, completed_at = ?, error_message = ? WHERE id = ?",
                    (status, now, error_message, job_id),
                )
            else:
                conn.execute(
                    "UPDATE jobs SET status = ? WHERE id = ?",
                    (status, job_id),
                )
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def update_job_progress(
        job_id,
        progress,
        total_lines=None,
        valid_lines=None,
        invalid_lines=None,
        suspicious_count=None,
        sample_errors=None,
        db_path=None,
    ):
        conn = get_db_connection(db_path)
        try:
            updates = ["progress = ?"]
            params = [progress]
            
            if total_lines is not None:
                updates.append("total_lines = ?")
                params.append(total_lines)
            if valid_lines is not None:
                updates.append("valid_lines = ?")
                params.append(valid_lines)
            if invalid_lines is not None:
                updates.append("invalid_lines = ?")
                params.append(invalid_lines)
            if suspicious_count is not None:
                updates.append("suspicious_count = ?")
                params.append(suspicious_count)
            if sample_errors is not None:
                updates.append("sample_errors = ?")
                params.append(json.dumps(sample_errors))
                
            params.append(job_id)
            query = f"UPDATE jobs SET {', '.join(updates)} WHERE id = ?"
            conn.execute(query, tuple(params))
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def get_job(job_id, db_path=None):
        conn = get_db_connection(db_path)
        try:
            cursor = conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,))
            return _parse_job_row(cursor.fetchone())
        finally:
            conn.close()

    @staticmethod
    def list_jobs(limit=10, db_path=None):
        conn = get_db_connection(db_path)
        try:
            cursor = conn.execute(
                "SELECT * FROM jobs ORDER BY created_at DESC LIMIT ?", (limit,)
            )
            return [_parse_job_row(r) for r in cursor.fetchall()]
        finally:
            conn.close()


class SuspiciousEventModel:
    @staticmethod
    def insert_batch(events, db_path=None):
        """Batch inserts a list of event dictionaries for high performance."""
        if not events:
            return
        conn = get_db_connection(db_path)
        try:
            records = [
                (
                    e["job_id"],
                    e["ip_address"],
                    e["timestamp"],
                    e.get("timestamp_hour"),
                    e["http_method"],
                    e["request_path"],
                    e["status_code"],
                    e.get("response_size", 0),
                    e.get("user_agent", ""),
                    e.get("referrer", ""),
                    e["attack_category"],
                    e["severity"],
                    e.get("matched_signature", ""),
                    e.get("detection_reason", ""),
                    1 if e.get("is_potential_success") else 0,
                )
                for e in events
            ]
            conn.executemany(
                """
                INSERT INTO suspicious_events (
                    job_id, ip_address, timestamp, timestamp_hour, http_method,
                    request_path, status_code, response_size, user_agent, referrer,
                    attack_category, severity, matched_signature, detection_reason,
                    is_potential_success
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                records,
            )
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def get_summary(job_id):
        conn = get_db_connection()
        try:
            # Job details
            job_cursor = conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,))
            job_row = job_cursor.fetchone()
            if not job_row:
                return None

            job_dict = _parse_job_row(job_row)
            
            # Metrics from suspicious events
            stats_cursor = conn.execute(
                """
                SELECT 
                    COUNT(*) as total_suspicious,
                    COUNT(DISTINCT ip_address) as unique_ips,
                    COUNT(DISTINCT attack_category) as unique_categories,
                    SUM(CASE WHEN is_potential_success = 1 THEN 1 ELSE 0 END) as potential_indicators,
                    SUM(CASE WHEN status_code IN (400, 401, 403, 404, 500, 502, 503) THEN 1 ELSE 0 END) as blocked_attempts,
                    SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END) as critical_count,
                    SUM(CASE WHEN severity = 'High' THEN 1 ELSE 0 END) as high_count,
                    SUM(CASE WHEN severity = 'Medium' THEN 1 ELSE 0 END) as medium_count,
                    SUM(CASE WHEN severity = 'Low' THEN 1 ELSE 0 END) as low_count
                FROM suspicious_events
                WHERE job_id = ?
                """,
                (job_id,),
            )
            stats = dict(stats_cursor.fetchone())

            return {
                "job": job_dict,
                "total_lines": job_dict["total_lines"],
                "valid_lines": job_dict["valid_lines"],
                "invalid_lines": job_dict["invalid_lines"],
                "total_suspicious": stats["total_suspicious"] or 0,
                "unique_ips": stats["unique_ips"] or 0,
                "unique_categories": stats["unique_categories"] or 0,
                "potential_compromises": stats["potential_indicators"] or 0,
                "potential_indicators": stats["potential_indicators"] or 0,
                "blocked_attempts": stats["blocked_attempts"] or 0,
                "severity_breakdown": {
                    "Critical": stats["critical_count"] or 0,
                    "High": stats["high_count"] or 0,
                    "Medium": stats["medium_count"] or 0,
                    "Low": stats["low_count"] or 0,
                },
            }
        finally:
            conn.close()

    @staticmethod
    def get_timeline(job_id):
        conn = get_db_connection()
        try:
            cursor = conn.execute(
                """
                SELECT 
                    timestamp_hour as time_group,
                    attack_category,
                    COUNT(*) as count
                FROM suspicious_events
                WHERE job_id = ? AND timestamp_hour IS NOT NULL
                GROUP BY timestamp_hour, attack_category
                ORDER BY timestamp_hour ASC
                """,
                (job_id,),
            )
            rows = cursor.fetchall()

            # Structure data for Recharts: list of { time: "...", SQLi: X, XSS: Y, ... }
            timeline_map = {}
            categories = set()
            for r in rows:
                t = r["time_group"]
                cat = r["attack_category"]
                cnt = r["count"]
                categories.add(cat)
                if t not in timeline_map:
                    timeline_map[t] = {"time": t, "total": 0}
                timeline_map[t][cat] = cnt
                timeline_map[t]["total"] += cnt

            timeline_list = sorted(timeline_map.values(), key=lambda x: x["time"])
            return {
                "categories": sorted(list(categories)),
                "timeline": timeline_list,
            }
        finally:
            conn.close()

    @staticmethod
    def get_distribution(job_id):
        conn = get_db_connection()
        try:
            cursor = conn.execute(
                """
                SELECT 
                    attack_category,
                    COUNT(*) as count
                FROM suspicious_events
                WHERE job_id = ?
                GROUP BY attack_category
                ORDER BY count DESC
                """,
                (job_id,),
            )
            return [
                {"category": r["attack_category"], "count": r["count"]}
                for r in cursor.fetchall()
            ]
        finally:
            conn.close()

    @staticmethod
    def get_top_attackers(job_id, limit=10):
        conn = get_db_connection()
        try:
            # Query top attackers by count, finding their top category, highest severity, and last seen
            cursor = conn.execute(
                """
                WITH IPCounts AS (
                    SELECT 
                        ip_address,
                        COUNT(*) as request_count,
                        MAX(timestamp) as last_seen,
                        SUM(CASE WHEN is_potential_success = 1 THEN 1 ELSE 0 END) as potential_success_count,
                        CASE 
                            WHEN SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END) > 0 THEN 'Critical'
                            WHEN SUM(CASE WHEN severity = 'High' THEN 1 ELSE 0 END) > 0 THEN 'High'
                            WHEN SUM(CASE WHEN severity = 'Medium' THEN 1 ELSE 0 END) > 0 THEN 'Medium'
                            ELSE 'Low'
                        END as max_severity
                    FROM suspicious_events
                    WHERE job_id = ?
                    GROUP BY ip_address
                    ORDER BY request_count DESC
                    LIMIT ?
                ),
                TopCat AS (
                    SELECT 
                        s.ip_address,
                        s.attack_category,
                        COUNT(*) as cat_count,
                        ROW_NUMBER() OVER (PARTITION BY s.ip_address ORDER BY COUNT(*) DESC) as rn
                    FROM suspicious_events s
                    JOIN IPCounts i ON s.ip_address = i.ip_address
                    WHERE s.job_id = ?
                    GROUP BY s.ip_address, s.attack_category
                )
                SELECT 
                    i.ip_address,
                    i.request_count,
                    i.last_seen,
                    i.max_severity,
                    i.potential_success_count,
                    i.potential_success_count as http_200_count,
                    t.attack_category as top_category
                FROM IPCounts i
                LEFT JOIN TopCat t ON i.ip_address = t.ip_address AND t.rn = 1
                ORDER BY i.request_count DESC
                """,
                (job_id, limit, job_id),
            )
            return [dict(r) for r in cursor.fetchall()]
        finally:
            conn.close()

    @staticmethod
    def get_recent_events(job_id, limit=50, offset=0, category=None, severity=None, search=None):
        conn = get_db_connection()
        try:
            conditions = ["job_id = ?"]
            params = [job_id]

            if category:
                conditions.append("attack_category = ?")
                params.append(category)
            if severity:
                conditions.append("severity = ?")
                params.append(severity)
            if search:
                conditions.append("(ip_address LIKE ? OR request_path LIKE ? OR detection_reason LIKE ?)")
                search_term = f"%{search}%"
                params.extend([search_term, search_term, search_term])

            where_clause = " WHERE " + " AND ".join(conditions)

            # Count total matching
            count_cursor = conn.execute(f"SELECT COUNT(*) FROM suspicious_events {where_clause}", tuple(params))
            total_matching = count_cursor.fetchone()[0]

            # Fetch page
            fetch_params = list(params) + [limit, offset]
            cursor = conn.execute(
                f"""
                SELECT * FROM suspicious_events
                {where_clause}
                ORDER BY id DESC
                LIMIT ? OFFSET ?
                """,
                tuple(fetch_params),
            )
            events = [dict(r) for r in cursor.fetchall()]

            return {
                "total": total_matching,
                "limit": limit,
                "offset": offset,
                "events": events,
            }
        finally:
            conn.close()

    @staticmethod
    def get_all_events(job_id):
        """Fetches all events for a job, used by CSV and JSON export."""
        conn = get_db_connection()
        try:
            cursor = conn.execute(
                """
                SELECT 
                    ip_address, timestamp, http_method, request_path,
                    status_code, response_size, user_agent, referrer,
                    attack_category, severity, matched_signature,
                    detection_reason, is_potential_success
                FROM suspicious_events
                WHERE job_id = ?
                ORDER BY id ASC
                """,
                (job_id,),
            )
            return [dict(r) for r in cursor.fetchall()]
        finally:
            conn.close()

    @staticmethod
    def get_distinct_ips(job_id):
        """Returns distinct IP addresses and their event count for GeoIP mapping."""
        conn = get_db_connection()
        try:
            cursor = conn.execute(
                """
                SELECT 
                    ip_address,
                    COUNT(*) as event_count,
                    GROUP_CONCAT(DISTINCT attack_category) as categories,
                    CASE 
                        WHEN SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END) > 0 THEN 'Critical'
                        WHEN SUM(CASE WHEN severity = 'High' THEN 1 ELSE 0 END) > 0 THEN 'High'
                        WHEN SUM(CASE WHEN severity = 'Medium' THEN 1 ELSE 0 END) > 0 THEN 'Medium'
                        ELSE 'Low'
                    END as max_severity
                FROM suspicious_events
                WHERE job_id = ?
                GROUP BY ip_address
                ORDER BY event_count DESC
                """,
                (job_id,),
            )
            return [dict(r) for r in cursor.fetchall()]
        finally:
            conn.close()
