import pytest
from datetime import datetime, timedelta, timezone
from backend.detector.threat_detector import ThreatDetector
from backend.detector.normalizer import InputNormalizer

@pytest.fixture
def detector():
    return ThreatDetector(brute_force_threshold=3, brute_force_window=60)

def test_sql_injection_detection(detector):
    path = "/products?category=books'%20OR%201=1--"
    threat = detector.check_signatures(path, status_code=200, response_size=5000)
    assert threat is not None
    assert threat["attack_category"] == "SQL Injection"
    assert threat["matched_signature"] in ("SQLI-001", "SQLI-006")
    assert threat["severity"] in ("High", "Critical")
    assert threat["is_potential_success"] is True
    assert "does not prove compromise" in threat["detection_reason"]

def test_http_200_is_potential_indicator_not_proof_of_compromise(detector):
    """
    Verify that HTTP 200 responses are treated as potential exposure indicators
    requiring manual verification, and NOT as proof of successful compromise.
    """
    path = "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"
    threat = detector.check_signatures(path, status_code=200, response_size=1500)
    assert threat is not None
    assert threat["is_potential_success"] is True
    # Reason must explicitly clarify it is an indicator, not proof of compromise
    assert "requires manual verification" in threat["detection_reason"]
    assert "does not prove compromise" in threat["detection_reason"]

def test_blocked_attack_status_recording(detector):
    """
    Blocked requests (403/404) must be clearly distinguished from 200 OK indicators.
    """
    path = "/download?file=../../../../etc/passwd"
    threat = detector.check_signatures(path, status_code=403, response_size=200)
    assert threat is not None
    assert threat["is_potential_success"] is False
    assert "Blocked or rejected attempt" in threat["detection_reason"]

def test_sql_injection_union_select(detector):
    path = "/items?id=1%20UNION%20SELECT%20null,username,password%20FROM%20users"
    threat = detector.check_signatures(path, status_code=403, response_size=200)
    assert threat is not None
    assert threat["attack_category"] == "SQL Injection"
    assert threat["matched_signature"] == "SQLI-002"
    assert threat["severity"] == "High"
    assert threat["is_potential_success"] is False

def test_xss_detection_script_tag(detector):
    path = "/search?q=%3Cscript%3Ealert('xss')%3C/script%3E"
    threat = detector.check_signatures(path, status_code=200, response_size=1200)
    assert threat is not None
    assert threat["attack_category"] == "Cross-Site Scripting"
    assert threat["matched_signature"] == "XSS-001"
    assert threat["is_potential_success"] is True

def test_xss_detection_event_handler(detector):
    path = "/profile?name=%3Cimg%20src=x%20onerror=alert(1)%3E"
    threat = detector.check_signatures(path, status_code=400, response_size=100)
    assert threat is not None
    assert threat["attack_category"] == "Cross-Site Scripting"
    assert threat["severity"] == "High"

def test_directory_traversal_passwd(detector):
    path = "/download?file=../../../../etc/passwd"
    threat = detector.check_signatures(path, status_code=200, response_size=1800)
    assert threat is not None
    assert threat["attack_category"] == "Directory Traversal"
    assert threat["is_potential_success"] is True

def test_directory_traversal_double_encoded(detector):
    # %252e%252e%252f is double URL-encoded ../
    path = "/files?path=%252e%252e%252f%252e%252e%252fwindows/win.ini"
    threat = detector.check_signatures(path, status_code=404, response_size=150)
    assert threat is not None
    assert threat["attack_category"] == "Directory Traversal"

def test_case_variation_handling(detector):
    path = "/search?id=1%20UnIoN%20SeLeCt%201,2"
    threat = detector.check_signatures(path, status_code=403, response_size=100)
    assert threat is not None
    assert threat["attack_category"] == "SQL Injection"

def test_brute_force_detection(detector):
    ip = "203.0.113.50"
    base_time = datetime(2026, 11, 25, 12, 0, 0)

    # 1st attempt: 401
    assert detector.check_brute_force(ip, 401, base_time) is None
    # 2nd attempt: 401
    assert detector.check_brute_force(ip, 401, base_time + timedelta(seconds=5)) is None
    # 3rd attempt: 401 (reaches threshold of 3)
    threat = detector.check_brute_force(ip, 401, base_time + timedelta(seconds=10))
    assert threat is not None
    assert threat["attack_category"] == "Brute Force"
    assert threat["severity"] == "High"
    assert "Repeated authentication failure" in threat["detection_reason"]

def test_brute_force_window_expiry(detector):
    ip = "203.0.113.60"
    base_time = datetime(2026, 11, 25, 12, 0, 0)
    detector.check_brute_force(ip, 401, base_time)
    detector.check_brute_force(ip, 401, base_time + timedelta(seconds=5))

    # After 70 seconds (> 60s window), previous attempts have expired
    future_time = base_time + timedelta(seconds=70)
    assert detector.check_brute_force(ip, 401, future_time) is None

def test_clean_request_not_flagged(detector):
    event = {
        "ip_address": "192.168.1.10",
        "request_path": "/static/images/logo.png",
        "status_code": 200,
        "response_size": 4096,
        "datetime": datetime.now(timezone.utc)
    }
    assert detector.analyze_event(event) is None
