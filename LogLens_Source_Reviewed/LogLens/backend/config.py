import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent

class Config:
    # A fixed development-only fallback keeps local setup simple. Always set SECRET_KEY
    # from the hosting provider's environment variables in production.
    SECRET_KEY = os.environ.get("SECRET_KEY") or "dev-only-change-this-secret-before-production"
    DATABASE_PATH = os.environ.get(
        "DATABASE_PATH", str(BASE_DIR / "database" / "loglens.db")
    )
    UPLOAD_FOLDER = os.environ.get(
        "UPLOAD_FOLDER", str(BASE_DIR / "uploads")
    )
    MAX_CONTENT_LENGTH = 500 * 1024 * 1024  # 500 MB limit
    ALLOWED_EXTENSIONS = {"log", "txt"}
    
    # Path to GeoLite2 City database
    GEOIP_DB_PATH = os.environ.get(
        "GEOIP_DB_PATH", str(BASE_DIR / "geoip" / "GeoLite2-City.mmdb")
    )
    
    # Sample demo log path
    DEMO_LOG_PATH = os.environ.get(
        "DEMO_LOG_PATH", str(BASE_DIR / "sample_logs" / "sample_access.log")
    )
    
    # Brute force detection thresholds
    BRUTE_FORCE_THRESHOLD = int(os.environ.get("BRUTE_FORCE_THRESHOLD", "5"))
    BRUTE_FORCE_WINDOW_SECONDS = int(os.environ.get("BRUTE_FORCE_WINDOW_SECONDS", "300"))  # 5 minutes
