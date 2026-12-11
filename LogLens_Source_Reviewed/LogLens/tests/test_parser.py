import pytest
from datetime import datetime
from backend.parser.log_parser import LogParser, parse_log_timestamp

def test_parse_combined_format():
    line = '192.168.1.10 - frank [25/Nov/2026:14:32:10 +0000] "GET /index.html HTTP/1.1" 200 4520 "http://example.com" "Mozilla/5.0"'
    is_valid, data, err = LogParser.parse_line(line)
    assert is_valid is True
    assert err is None
    assert data["ip_address"] == "192.168.1.10"
    assert data["http_method"] == "GET"
    assert data["request_path"] == "/index.html"
    assert data["status_code"] == 200
    assert data["response_size"] == 4520
    assert data["referrer"] == "http://example.com"
    assert data["user_agent"] == "Mozilla/5.0"
    assert data["timestamp_hour"] == "2026-11-25 14:00"

def test_parse_clf_format():
    line = '10.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326'
    is_valid, data, err = LogParser.parse_line(line)
    assert is_valid is True
    assert err is None
    assert data["ip_address"] == "10.0.0.1"
    assert data["http_method"] == "GET"
    assert data["request_path"] == "/apache_pb.gif"
    assert data["status_code"] == 200
    assert data["response_size"] == 2326

def test_parse_spaces_in_request_query():
    """
    Ensure unencoded attack payloads with spaces are fully preserved in request_path.
    """
    line = '185.220.101.5 - - [25/Nov/2026:10:12:30 +0000] "GET /products?category=books\' OR 1=1-- HTTP/1.1" 200 15420 "-" "curl/7.68.0"'
    is_valid, data, err = LogParser.parse_line(line)
    assert is_valid is True
    assert data["http_method"] == "GET"
    assert data["request_path"] == "/products?category=books' OR 1=1--"
    assert data["status_code"] == 200

def test_parse_nginx_format_with_hyphen_size():
    line = '172.16.0.5 - - [25/Nov/2026:12:00:00 +0000] "POST /api/v1/data HTTP/1.1" 304 - "-" "PostmanRuntime/7.28.4"'
    is_valid, data, err = LogParser.parse_line(line)
    assert is_valid is True
    assert data["http_method"] == "POST"
    assert data["status_code"] == 304
    assert data["response_size"] == 0

def test_parse_invalid_line():
    line = "THIS IS NOT A VALID LOG LINE 12345"
    is_valid, data, err = LogParser.parse_line(line)
    assert is_valid is False
    assert data is None
    assert "does not match" in err

def test_parse_empty_line():
    is_valid, data, err = LogParser.parse_line("   \n")
    assert is_valid is False
    assert data is None
    assert "Empty line" in err

def test_timestamp_parsing_accuracy():
    raw = "15/Mar/2026:09:45:12 +0000"
    iso_ts, hour_bucket, dt = parse_log_timestamp(raw)
    assert "2026-03-15T09:45:12" in iso_ts
    assert hour_bucket == "2026-03-15 09:00"
    assert dt.year == 2026
    assert dt.month == 3
    assert dt.day == 15
    assert dt.hour == 9
