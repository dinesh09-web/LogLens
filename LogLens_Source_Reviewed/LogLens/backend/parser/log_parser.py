import re
from datetime import datetime, timezone

# Regex pattern for Apache/Nginx Combined Log Format and Common Log Format (CLF)
# Robustly captures:
# 1. IP address (IPv4 or IPv6)
# 2. Remote logname / rfc931 identity
# 3. Authenticated remote user
# 4. [Timestamp]
# 5. "REQUEST" (Entire request line enclosed in quotes)
# 6. Status code
# 7. Response size (digits or -)
# 8. Optional Referer
# 9. Optional User-Agent
COMBINED_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+'                          # IP address
    r'(?P<ident>\S+)\s+'                        # Remote logname
    r'(?P<authuser>\S+)\s+'                     # Remote user
    r'\[(?P<timestamp>[^\]]+)\]\s+'             # [dd/MMM/yyyy:HH:mm:ss +zzzz]
    r'"(?P<request>[^"]*)"\s+'                  # Request line in quotes (preserves spaces in queries)
    r'(?P<status>\d{3})\s+'                     # Status code (3 digits)
    r'(?P<size>\d+|-)'                          # Response size (digits or -)
    r'(?:\s+"(?P<referrer>[^"]*)"\s+'           # Optional Referrer
    r'"(?P<user_agent>[^"]*)")?'                # Optional User Agent
    r'.*$'
)

# Fallback pattern for requests where the entire request string is unquoted or irregular
FALLBACK_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"?(?P<raw_request>[^"]*)"?\s+'
    r'(?P<status>\d{3})\s+'
    r'(?P<size>\d+|-)'
    r'(?:\s+"(?P<referrer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
)

MONTH_MAP = {
    "Jan": "01", "Feb": "02", "Mar": "03", "Apr": "04",
    "May": "05", "Jun": "06", "Jul": "07", "Aug": "08",
    "Sep": "09", "Oct": "10", "Nov": "11", "Dec": "12"
}

KNOWN_HTTP_METHODS = {
    "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE"
}


def extract_request_parts(request_str):
    """
    Accurately extracts HTTP method, requested URI/path, and protocol from a request line.
    Handles unencoded spaces inside query strings, e.g.:
    'GET /search?q=1 OR 1=1 HTTP/1.1' -> method='GET', path='/search?q=1 OR 1=1', protocol='HTTP/1.1'
    'GET /' -> method='GET', path='/', protocol='HTTP/1.1'
    """
    if not request_str:
        return "GET", "/", "HTTP/1.1"

    parts = request_str.strip().split()
    if not parts:
        return "GET", "/", "HTTP/1.1"

    # Identify method
    if parts[0].upper() in KNOWN_HTTP_METHODS:
        method = parts[0].upper()
        remainder = parts[1:]
    else:
        method = "GET"
        remainder = parts

    if not remainder:
        return method, "/", "HTTP/1.1"

    # Identify trailing HTTP protocol if present
    if len(remainder) > 1 and remainder[-1].upper().startswith("HTTP/"):
        protocol = remainder[-1].upper()
        path = " ".join(remainder[:-1])
    else:
        protocol = "HTTP/1.1"
        path = " ".join(remainder)

    return method, path or "/", protocol


def parse_log_timestamp(raw_ts):
    """
    Parses CLF timestamp format e.g. '10/Oct/2026:13:55:36 -0700' or '10/Oct/2026:13:55:36'.
    Returns (iso_timestamp, hour_bucket, dt_object).
    """
    if not raw_ts:
        now = datetime.now(timezone.utc)
        return now.isoformat(), now.strftime("%Y-%m-%d %H:00"), now.replace(tzinfo=None)

    try:
        parts = raw_ts.split()
        time_part = parts[0]
        colon_idx = time_part.find(":")
        if colon_idx != -1:
            date_str = time_part[:colon_idx]      # dd/Mon/yyyy
            hms_str = time_part[colon_idx + 1:]   # HH:MM:SS
            d_parts = date_str.split("/")
            if len(d_parts) == 3:
                day, mon, year = d_parts
                month_num = MONTH_MAP.get(mon, "01")
                iso_ts = f"{year}-{month_num}-{day.zfill(2)}T{hms_str}Z"
                hour_bucket = f"{year}-{month_num}-{day.zfill(2)} {hms_str[:2]}:00"
                dt = datetime(
                    int(year), int(month_num), int(day),
                    int(hms_str[:2]), int(hms_str[3:5]), int(hms_str[6:8])
                )
                return iso_ts, hour_bucket, dt
    except Exception:
        pass

    try:
        clean_ts = raw_ts.split()[0]
        dt = datetime.strptime(clean_ts, "%d/%b/%Y:%H:%M:%S")
        return dt.isoformat() + "Z", dt.strftime("%Y-%m-%d %H:00"), dt
    except Exception:
        fallback_now = datetime.now(timezone.utc).replace(tzinfo=None)
        return raw_ts, raw_ts[:13] if len(raw_ts) >= 13 else raw_ts, fallback_now


class LogParser:
    """High-performance streaming log parser for Apache & Nginx access logs."""

    @staticmethod
    def parse_line(line):
        """
        Parses a single log line.
        Returns (is_valid, parsed_data_dict, error_message).
        """
        line_str = line.strip()
        if not line_str:
            return False, None, "Empty line"

        # Try main combined/CLF regex
        match = COMBINED_PATTERN.match(line_str)
        if match:
            gd = match.groupdict()
            ip = gd.get("ip")
            raw_ts = gd.get("timestamp")
            raw_request = gd.get("request") or ""
            method, path, _ = extract_request_parts(raw_request)

            status_str = gd.get("status")
            size_str = gd.get("size")
            referrer = gd.get("referrer") or ""
            user_agent = gd.get("user_agent") or ""

            try:
                status_code = int(status_str)
            except (ValueError, TypeError):
                return False, None, f"Invalid HTTP status code: '{status_str}'"

            response_size = int(size_str) if (size_str and size_str != "-") else 0
            iso_ts, hour_bucket, dt = parse_log_timestamp(raw_ts)

            return True, {
                "ip_address": ip,
                "timestamp": iso_ts,
                "timestamp_hour": hour_bucket,
                "datetime": dt,
                "raw_timestamp": raw_ts,
                "http_method": method,
                "request_path": path,
                "status_code": status_code,
                "response_size": response_size,
                "referrer": referrer,
                "user_agent": user_agent,
                "raw_line": line_str,
            }, None

        # Fallback pattern for irregular formats
        f_match = FALLBACK_PATTERN.match(line_str)
        if f_match:
            gd = f_match.groupdict()
            raw_req = gd.get("raw_request") or ""
            method, path, _ = extract_request_parts(raw_req)

            status_str = gd.get("status")
            size_str = gd.get("size")
            try:
                status_code = int(status_str)
            except (ValueError, TypeError):
                return False, None, f"Invalid HTTP status code: '{status_str}'"

            response_size = int(size_str) if (size_str and size_str != "-") else 0
            iso_ts, hour_bucket, dt = parse_log_timestamp(gd.get("timestamp"))

            return True, {
                "ip_address": gd.get("ip"),
                "timestamp": iso_ts,
                "timestamp_hour": hour_bucket,
                "datetime": dt,
                "raw_timestamp": gd.get("timestamp"),
                "http_method": method,
                "request_path": path,
                "status_code": status_code,
                "response_size": response_size,
                "referrer": gd.get("referrer") or "",
                "user_agent": gd.get("user_agent") or "",
                "raw_line": line_str,
            }, None

        return False, None, f"Line does not match CLF or Combined log format: {line_str[:80]}"

    @classmethod
    def stream_parse(cls, file_obj):
        """
        Streaming generator that processes a file line-by-line.
        Yields (line_number, is_valid, parsed_data, error_message).
        O(1) memory footprint for files up to 500 MB+.
        """
        line_num = 0
        for line in file_obj:
            line_num += 1
            is_valid, data, err = cls.parse_line(line)
            yield line_num, is_valid, data, err
