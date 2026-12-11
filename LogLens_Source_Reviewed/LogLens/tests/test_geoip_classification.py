import pytest
from backend.geoip.geo_service import GeoIPService

def test_documentation_ip_classification_not_rfc1918():
    """
    RFC 5737 / RFC 3849 documentation IPs must NEVER be labeled RFC 1918 private!
    """
    # TEST-NET-3 (203.0.113.0/24)
    ip_type, is_public = GeoIPService.classify_ip("203.0.113.195")
    assert "Documentation" in ip_type
    assert "RFC 1918" not in ip_type
    assert is_public is False

    # TEST-NET-2 (198.51.100.0/24)
    ip_type, is_public = GeoIPService.classify_ip("198.51.100.42")
    assert "Documentation" in ip_type
    assert "RFC 1918" not in ip_type
    assert is_public is False

    # TEST-NET-1 (192.0.2.0/24)
    ip_type, is_public = GeoIPService.classify_ip("192.0.2.1")
    assert "Documentation" in ip_type
    assert "RFC 1918" not in ip_type
    assert is_public is False

    # IPv6 Documentation (2001:db8::/32)
    ip_type, is_public = GeoIPService.classify_ip("2001:db8::cafe")
    assert "Documentation" in ip_type
    assert "RFC 1918" not in ip_type
    assert is_public is False

def test_rfc1918_private_ip_classification():
    for ip in ["10.0.0.1", "172.16.50.8", "192.168.1.100"]:
        ip_type, is_public = GeoIPService.classify_ip(ip)
        assert ip_type == "Private (RFC 1918)"
        assert is_public is False

def test_loopback_and_link_local_classification():
    # Loopback
    ip_type, is_public = GeoIPService.classify_ip("127.0.0.1")
    assert ip_type == "Loopback (Localhost)"
    assert is_public is False

    ip_type_v6, is_public_v6 = GeoIPService.classify_ip("::1")
    assert ip_type_v6 == "Loopback (Localhost)"
    assert is_public_v6 is False

    # Link-Local
    ip_type_ll, is_public_ll = GeoIPService.classify_ip("169.254.10.20")
    assert ip_type_ll == "Link-Local"
    assert is_public_ll is False

def test_carrier_grade_nat_classification():
    ip_type, is_public = GeoIPService.classify_ip("100.64.0.1")
    assert "Carrier-Grade NAT" in ip_type
    assert is_public is False

def test_public_ip_classification():
    for ip in ["8.8.8.8", "1.1.1.1", "185.220.101.5", "45.33.32.156", "93.184.216.34"]:
        ip_type, is_public = GeoIPService.classify_ip(ip)
        assert ip_type == "Public"
        assert is_public is True

def test_documentation_ip_lookup_metadata():
    service = GeoIPService()
    res = service.lookup("203.0.113.50")
    assert "Documentation" in res["ip_type"]
    assert res["is_public"] is False
    assert "Documentation" in res["country_name"]
    assert res["status"] == "classified_documentation"
    assert res["latitude"] is None
    assert res["longitude"] is None
