# ============================================================
# app.py - Flask Web Application & SOC Dashboard
# ============================================================

import sys, os
sys.path.insert(0, os.path.dirname(__file__))

import json
import threading
from flask import Flask, render_template, jsonify, request, redirect, url_for
from config import DASHBOARD_HOST, DASHBOARD_PORT, SECRET_KEY, LOG_DIR
from src.logger import get_events, get_alerts, get_stats
from src.alerts import AlertManager
from src.monitor import StreamMonitor
from src.detector import ThreatDetector

app = Flask(__name__)
app.secret_key = SECRET_KEY

# Global instances
alert_manager = AlertManager()
stream_monitor = StreamMonitor()
detector = ThreatDetector()

os.makedirs(LOG_DIR, exist_ok=True)


# ── Routes ───────────────────────────────────────────────────

@app.route("/")
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/stats")
def api_stats():
    """Dashboard statistics endpoint."""
    stats = get_stats()
    alert_counts = alert_manager.get_alert_counts()
    camera_status = stream_monitor.get_status()
    threat_summary = detector.get_threat_summary()

    return jsonify({
        "stats": stats,
        "alert_counts": alert_counts,
        "cameras": camera_status,
        "threats": threat_summary,
    })


@app.route("/api/alerts")
def api_alerts():
    """Get recent alerts."""
    limit = request.args.get("limit", 50, type=int)
    severity = request.args.get("severity", None)
    alerts = get_alerts(limit)
    if severity:
        alerts = [a for a in alerts if a.get("severity") == severity.upper()]
    return jsonify({"alerts": list(reversed(alerts))})


@app.route("/api/events")
def api_events():
    """Get recent events."""
    limit = request.args.get("limit", 100, type=int)
    events = get_events(limit)
    return jsonify({"events": list(reversed(events))})


@app.route("/api/timeline")
def api_timeline():
    """Get alert timeline data for chart."""
    timeline = alert_manager.get_timeline(hours=24)
    return jsonify({"timeline": timeline})


@app.route("/api/cameras")
def api_cameras():
    """Get monitored camera status."""
    return jsonify({"cameras": stream_monitor.get_status()})


@app.route("/api/acknowledge/<int:index>", methods=["POST"])
def acknowledge_alert(index):
    """Acknowledge an alert."""
    success = alert_manager.acknowledge_alert(index)
    return jsonify({"success": success})


@app.route("/api/simulate", methods=["POST"])
def simulate_attack():
    """Trigger attack simulation for demo purposes."""
    data = request.get_json() or {}
    attacker_ip = data.get("attacker_ip", "10.0.0.99")
    target_ip = data.get("target_ip", "192.168.1.10")

    def run_sim():
        stream_monitor.simulate_attack(attacker_ip, target_ip)

    t = threading.Thread(target=run_sim, daemon=True)
    t.start()

    return jsonify({
        "success": True,
        "message": f"Simulation started: {attacker_ip} → {target_ip}"
    })


@app.route("/api/report")
def get_report():
    """Generate incident report."""
    report = alert_manager.generate_report()
    return jsonify({"report": report})


@app.route("/api/add_camera", methods=["POST"])
def add_camera():
    """Add a camera for monitoring."""
    data = request.get_json() or {}
    ip = data.get("ip")
    path = data.get("path", "/")
    label = data.get("label", "")
    if not ip:
        return jsonify({"success": False, "error": "IP required"}), 400
    stream_monitor.add_camera(ip, path=path, label=label)
    return jsonify({"success": True, "message": f"Camera {ip} added"})


@app.route("/api/scan", methods=["POST"])
def scan_network():
    """Trigger network scan (runs in background)."""
    from src.scanner import RTSPScanner
    from config import NETWORK_RANGE
    data = request.get_json() or {}
    network = data.get("network", NETWORK_RANGE)

    def run_scan():
        scanner = RTSPScanner(network)
        cameras = scanner.scan_network()
        for cam in cameras:
            stream_monitor.add_camera(
                cam["ip"],
                label=f"Camera-{cam['ip']}",
                path=cam.get("accessible_path") or "/"
            )

    t = threading.Thread(target=run_scan, daemon=True)
    t.start()
    return jsonify({"success": True, "message": f"Scan started on {network}"})


# ── Launch ───────────────────────────────────────────────────

if __name__ == "__main__":
    print("""
╔══════════════════════════════════════════════════════════╗
║      IoT Camera Threat Detection System v1.0             ║
║      SOC Dashboard starting...                           ║
╚══════════════════════════════════════════════════════════╝
    """)
    print(f"[+] Dashboard: http://localhost:{DASHBOARD_PORT}")
    print(f"[+] Logs: {LOG_DIR}")
    print(f"[+] Use the SIMULATE button to demo attack detection\n")

    app.run(
        host=DASHBOARD_HOST,
        port=DASHBOARD_PORT,
        debug=True,
        use_reloader=False
    )
