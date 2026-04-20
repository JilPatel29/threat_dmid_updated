"""
Centralized configuration for the Threat Intelligence Platform.
All modules import from here instead of calling os.getenv() directly.
"""
import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

# Base paths
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
LOGS_DIR = BASE_DIR / "logs"

DB_PATH = str(DATA_DIR / "threat_intel.db")
SAMPLE_LOG_PATH = str(LOGS_DIR / "sample_logs.txt")
UPLOADED_LOG_PATH = str(LOGS_DIR / "uploaded_logs.txt")

# API keys
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
ABUSEIPDB_API_KEY  = os.getenv("ABUSEIPDB_API_KEY", "")
ALIENVAULT_OTX_KEY = os.getenv("ALIENVAULT_OTX_KEY", "")

# Email / alerts
GMAIL_SENDER_EMAIL    = os.getenv("GMAIL_SENDER_EMAIL", "")
GMAIL_APP_PASSWORD    = os.getenv("GMAIL_APP_PASSWORD", "")
ALERT_RECIPIENT_EMAIL = os.getenv("ALERT_RECIPIENT_EMAIL", "")

# Flask
FLASK_SECRET_KEY = os.getenv("FLASK_SECRET_KEY", "change-me-in-production")
FLASK_DEBUG      = os.getenv("FLASK_DEBUG", "false").lower() == "true"
FLASK_HOST       = os.getenv("FLASK_HOST", "127.0.0.1")
FLASK_PORT       = int(os.getenv("FLASK_PORT", "5000"))

# API authentication — clients send: X-API-Key: <value> on /api/* endpoints
# Set API_KEY in .env. Leave empty only for local dev (auth will be disabled).
API_KEY = os.getenv("API_KEY", "")

# DVWA scanner
DVWA_URL      = os.getenv("DVWA_URL", "http://localhost:4280")
DVWA_USERNAME = os.getenv("DVWA_USERNAME", "admin")
DVWA_PASSWORD = os.getenv("DVWA_PASSWORD", "password")

# Log correlation
MAX_LOG_SIZE_BYTES    = 5 * 1024 * 1024
MAX_LOG_LINES         = 10_000
MAX_UPLOAD_SIZE_BYTES = 1 * 1024 * 1024

# Risk thresholds
HIGH_RISK_THRESHOLD   = 80
MEDIUM_RISK_THRESHOLD = 50

# Pagination
DEFAULT_PAGE_SIZE = 100
MAX_PAGE_SIZE     = 500
