import ipaddress
import os
from pathlib import Path
from backend.config import Config

try:
    import geoip2.database
    HAS_GEOIP2 = True
except ImportError:
    HAS_GEOIP2 = False

# Explicit network definitions to strictly differentiate documentation, private, and reserved ranges
RFC_1918_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),  # IPv6 Unique Local Address
]

DOCUMENTATION_NETWORKS = [
    ipaddress.ip_network("192.0.2.0/24"),      # TEST-NET-1 (RFC 5737)
    ipaddress.ip_network("198.51.100.0/24"),   # TEST-NET-2 (RFC 5737)
    ipaddress.ip_network("203.0.113.0/24"),    # TEST-NET-3 (RFC 5737)
    ipaddress.ip_network("2001:db8::/32"),     # IPv6 Documentation (RFC 3849)
]

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")  # Shared Address Space (RFC 6598)


class GeoIPService:
    """
    IP Geolocation service utilizing MaxMind GeoLite2-City database
    with strict classification of Private (RFC 1918), Documentation (RFC 5737),
    Loopback, Link-Local, Reserved, and Public IP addresses.
    """

    def __init__(self, db_path=None):
        self.db_path = Path(db_path) if db_path else Path(Config.GEOIP_DB_PATH)
        self._reader = None
        self._db_available = False
        self._init_reader()

    def _init_reader(self):
        """Initializes GeoLite2 reader if the file exists and geoip2 is installed."""
        if HAS_GEOIP2 and self.db_path.exists():
            try:
                self._reader = geoip2.database.Reader(str(self.db_path))
                self._db_available = True
            except Exception as e:
                print(f"[Warning] Failed to open GeoLite2 database at {self.db_path}: {e}")
                self._db_available = False
        else:
            self._db_available = False

    @property
    def is_available(self):
        return self._db_available

    @staticmethod
    def classify_ip(ip_str):
        """
        Accurately classifies an IP address into:
        - Loopback
        - Link-Local
        - Documentation (RFC 5737 / 3849)
        - Private (RFC 1918 / ULA)
        - Carrier-Grade NAT (RFC 6598)
        - Multicast
        - Reserved / Broadcast
        - Public

        Returns (ip_type, is_public).
        """
        try:
            ip_obj = ipaddress.ip_address(ip_str)

            if ip_obj.is_loopback:
                return "Loopback (Localhost)", False

            if ip_obj.is_link_local:
                return "Link-Local", False

            # Check documentation ranges BEFORE generic is_private check
            for doc_net in DOCUMENTATION_NETWORKS:
                if ip_obj in doc_net:
                    return "Documentation (RFC 5737 / 3849)", False

            # Check explicit RFC 1918 / ULA private ranges
            for priv_net in RFC_1918_NETWORKS:
                if ip_obj in priv_net:
                    return "Private (RFC 1918)", False

            # Check Carrier-Grade NAT
            if ip_obj.version == 4 and ip_obj in CGNAT_NETWORK:
                return "Carrier-Grade NAT (RFC 6598)", False

            if ip_obj.is_multicast:
                return "Multicast", False

            if ip_obj.is_reserved or ip_obj.is_unspecified:
                return "Reserved", False

            # If not in any special range, verify if globally routable
            if getattr(ip_obj, "is_global", False) or not ip_obj.is_private:
                return "Public", True

            return "Reserved", False
        except ValueError:
            return "Invalid IP", False

    def lookup(self, ip_str):
        """
        Resolves geolocation for an IP address.
        Returns a dict with location metadata, coordinates, and classification.
        Never crashes even if database is missing or lookup fails.
        """
        ip_type, is_public = self.classify_ip(ip_str)

        # Default geographic descriptions based on IP classification
        if "Documentation" in ip_type:
            default_country = "Documentation / Test Range (RFC 5737)"
            default_city = "Non-Routable Test IP"
            status = "classified_documentation"
        elif "Private" in ip_type:
            default_country = "Internal Network (RFC 1918)"
            default_city = "Local Private Subnet"
            status = "classified_private"
        elif "Loopback" in ip_type:
            default_country = "Loopback (Localhost)"
            default_city = "Local Device"
            status = "classified_loopback"
        elif "Link-Local" in ip_type:
            default_country = "Link-Local Subnet"
            default_city = "Auto-Configured Address"
            status = "classified_link_local"
        elif "Reserved" in ip_type:
            default_country = "Reserved / Broadcast"
            default_city = "Special Purpose"
            status = "classified_reserved"
        else:
            default_country = "Unknown"
            default_city = "Unknown"
            status = "unresolved"

        base_res = {
            "ip": ip_str,
            "ip_type": ip_type,
            "is_public": is_public,
            "country_code": None,
            "country_name": default_country,
            "city": default_city,
            "latitude": None,
            "longitude": None,
            "status": status,
            "disclaimer": "GeoIP locations are approximate estimates based on ISP IP allocation."
        }

        if not is_public:
            return base_res

        # If GeoLite2 database is available, lookup public IP
        if self._db_available and self._reader:
            try:
                response = self._reader.city(ip_str)
                base_res.update({
                    "country_code": response.country.iso_code,
                    "country_name": response.country.name or "Unknown",
                    "city": response.city.name or "Unknown",
                    "latitude": response.location.latitude,
                    "longitude": response.location.longitude,
                    "status": "resolved",
                })
                return base_res
            except Exception:
                # IP not in database or lookup error
                base_res["status"] = "not_in_database"
                return base_res

        base_res["status"] = "geoip_db_unavailable"
        base_res["country_name"] = "Public (GeoLite2 not loaded)"
        base_res["city"] = "GeoIP DB Unavailable"
        return base_res

    def close(self):
        if self._reader:
            try:
                self._reader.close()
            except Exception:
                pass
