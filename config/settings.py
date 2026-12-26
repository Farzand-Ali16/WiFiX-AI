"""Central paths and constants."""
import os
from pathlib import Path

APP_NAME = "WiFiX AI"
VERSION = "1.1.0"

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("WIFIX_DATA_DIR", ROOT / "database"))
DB_PATH = DATA_DIR / "wifix.db"
DATASET_DIR = ROOT / "datasets"
MODEL_DIR = ROOT / "ai_engine" / "models"
MODEL_PATH = MODEL_DIR / "password_strength.joblib"
METRICS_PATH = MODEL_DIR / "metrics.json"

RANDOM_SEED = 42
MAX_PASSWORD_LENGTH = 128
MAX_LAN_PREFIX_HOSTS = 256  # /24 or smaller
ROUTER_PORTS = {
    21: ("FTP", "High", "Disable FTP on the router."),
    22: ("SSH", "Low", "Keep SSH only if you use it, with a strong key or password."),
    23: ("Telnet", "High", "Disable Telnet: it sends the admin password unencrypted."),
    80: ("HTTP admin", "Low", "Prefer HTTPS for the router admin page."),
    443: ("HTTPS admin", "Info", "Encrypted admin page."),
    445: ("SMB file sharing", "Medium", "Disable router file sharing if unused."),
    7547: ("TR-069 remote management", "Medium", "Ask your ISP whether TR-069 is required."),
}

RESPONSIBLE_USE = (
    "Use WiFiX AI only on networks and devices you own, or where you hold explicit written "
    "authorization. Unauthorized scanning or access may be a criminal offence."
)
