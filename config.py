# ============================================================
# IoT Camera Threat Detection System - Configuration
# ============================================================

import os

# --- Network Settings ---
NETWORK_RANGE = "192.168.1.0/24"       # Change to your network range
RTSP_PORT = 554
RTSP_TIMEOUT = 3                        # seconds

# --- RTSP Stream Settings ---
RTSP_PATHS = [
    "/", "/live", "/stream", "/cam",
    "/video", "/h264", "/mpeg4",
    "/live/ch00_0", "/live/ch01_0",
    "/Streaming/Channels/1",
    "/cam/realmonitor?channel=1&subtype=0",
]

# --- Default Credentials List (for detection testing) ---
DEFAULT_CREDENTIALS = [
    ("admin", "admin"),
    ("admin", "12345"),
    ("admin", "123456"),
    ("admin", "password"),
    ("admin", ""),
    ("root", "root"),
    ("root", ""),
    ("user", "user"),
    ("guest", "guest"),
]

# --- Threat Detection Thresholds ---
BRUTE_FORCE_THRESHOLD = 5              # failed attempts before alert
BRUTE_FORCE_WINDOW = 60               # seconds
ANOMALY_CONNECTION_THRESHOLD = 20     # connections/min from single IP
PORT_SCAN_THRESHOLD = 10              # ports scanned in window

# --- Logging ---
LOG_DIR = os.path.join(os.path.dirname(__file__), "logs")
LOG_FILE = os.path.join(LOG_DIR, "threat_detection.log")
EVENT_LOG = os.path.join(LOG_DIR, "events.json")
ALERT_LOG = os.path.join(LOG_DIR, "alerts.json")

# --- Flask Dashboard ---
DASHBOARD_HOST = "0.0.0.0"
DASHBOARD_PORT = 5000
SECRET_KEY = "iot-threat-detection-secret-2024"

# --- Alert Settings ---
ALERT_LEVELS = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}
