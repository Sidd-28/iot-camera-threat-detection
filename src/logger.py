# ============================================================
# logger.py - Centralized logging for all events & alerts
# ============================================================

import json
import logging
import os
from datetime import datetime
from config import LOG_DIR, LOG_FILE, EVENT_LOG, ALERT_LOG

# Ensure log directory exists
os.makedirs(LOG_DIR, exist_ok=True)

# --- Standard Python Logger ---
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("IDS")


def _append_json(filepath, record):
    """Append a JSON record to a log file."""
    try:
        if os.path.exists(filepath):
            with open(filepath, "r") as f:
                data = json.load(f)
        else:
            data = []
        data.append(record)
        # Keep only last 1000 records to avoid huge files
        data = data[-1000:]
        with open(filepath, "w") as f:
            json.dump(data, f, indent=2)
    except Exception as e:
        logger.error(f"Failed to write log: {e}")


def log_event(event_type, source_ip, details, severity="INFO"):
    """Log a network/connection event."""
    record = {
        "timestamp": datetime.now().isoformat(),
        "event_type": event_type,
        "source_ip": source_ip,
        "severity": severity,
        "details": details,
    }
    _append_json(EVENT_LOG, record)
    logger.info(f"[EVENT] {event_type} from {source_ip} - {details}")
    return record


def log_alert(alert_type, source_ip, description, severity="HIGH", extra=None):
    """Log a security alert."""
    record = {
        "timestamp": datetime.now().isoformat(),
        "alert_type": alert_type,
        "source_ip": source_ip,
        "severity": severity,
        "description": description,
        "extra": extra or {},
        "acknowledged": False,
    }
    _append_json(ALERT_LOG, record)
    logger.warning(f"[ALERT:{severity}] {alert_type} from {source_ip} - {description}")
    return record


def get_events(limit=100):
    """Retrieve recent events."""
    try:
        if os.path.exists(EVENT_LOG):
            with open(EVENT_LOG, "r") as f:
                data = json.load(f)
            return data[-limit:]
    except Exception:
        pass
    return []


def get_alerts(limit=100):
    """Retrieve recent alerts."""
    try:
        if os.path.exists(ALERT_LOG):
            with open(ALERT_LOG, "r") as f:
                data = json.load(f)
            return data[-limit:]
    except Exception:
        pass
    return []


def get_stats():
    """Return summary statistics for dashboard."""
    events = get_events(1000)
    alerts = get_alerts(1000)

    severity_counts = {"INFO": 0, "LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    alert_type_counts = {}
    ip_counts = {}

    for a in alerts:
        sev = a.get("severity", "INFO")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        atype = a.get("alert_type", "Unknown")
        alert_type_counts[atype] = alert_type_counts.get(atype, 0) + 1
        ip = a.get("source_ip", "unknown")
        ip_counts[ip] = ip_counts.get(ip, 0) + 1

    top_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:5]

    return {
        "total_events": len(events),
        "total_alerts": len(alerts),
        "severity_counts": severity_counts,
        "alert_type_counts": alert_type_counts,
        "top_threat_ips": top_ips,
    }
