# ============================================================
# monitor.py - Real-Time RTSP Stream Monitor
# ============================================================
# Connects to known RTSP cameras, monitors stream health,
# detects drops/reconnects, and simulates IDS-style monitoring.
# ============================================================

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import threading
import time
import socket
from datetime import datetime
from config import RTSP_TIMEOUT, RTSP_PORT
from src.logger import log_event, log_alert
from src.detector import ThreatDetector


class StreamMonitor:
    """
    Monitors one or more RTSP camera streams.
    Tracks stream health, reconnects, and detects anomalies.
    """

    def __init__(self):
        self.monitored_streams = {}   # ip -> stream state dict
        self.detector = ThreatDetector()
        self._running = False
        self._threads = []

    def add_camera(self, ip, port=RTSP_PORT, path="/", credentials=None, label=None):
        """Register a camera for monitoring."""
        self.monitored_streams[ip] = {
            "ip": ip,
            "port": port,
            "path": path,
            "credentials": credentials,
            "label": label or f"Camera-{ip}",
            "status": "UNKNOWN",
            "last_seen": None,
            "uptime_seconds": 0,
            "reconnect_count": 0,
            "bytes_received": 0,
            "alerts": [],
        }
        log_event("CAMERA_ADDED", ip,
                  f"Added camera {label or ip} for monitoring at rtsp://{ip}:{port}{path}",
                  severity="INFO")

    def _check_stream(self, ip):
        """
        Check if RTSP stream is alive by sending OPTIONS request.
        Returns (is_alive, status_code, latency_ms)
        """
        cam = self.monitored_streams[ip]
        start = time.time()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(RTSP_TIMEOUT)
            sock.connect((ip, cam["port"]))

            # Build RTSP OPTIONS request
            creds = cam.get("credentials")
            auth_header = ""
            if creds:
                import base64
                encoded = base64.b64encode(f"{creds[0]}:{creds[1]}".encode()).decode()
                auth_header = f"Authorization: Basic {encoded}\r\n"

            request = (
                f"OPTIONS rtsp://{ip}:{cam['port']}{cam['path']} RTSP/1.0\r\n"
                f"CSeq: 1\r\n"
                f"User-Agent: StreamMonitor/1.0\r\n"
                f"{auth_header}"
                f"\r\n"
            )
            sock.sendall(request.encode())
            resp = sock.recv(512).decode(errors="ignore")
            latency = round((time.time() - start) * 1000, 2)
            sock.close()

            if "RTSP/1.0" in resp:
                parts = resp.split("\r\n")[0].split(" ")
                code = int(parts[1]) if len(parts) > 1 else 0
                return True, code, latency

        except Exception as e:
            pass

        latency = round((time.time() - start) * 1000, 2)
        return False, 0, latency

    def _monitor_loop(self, ip, interval=10):
        """Continuous monitoring loop for a single camera."""
        cam = self.monitored_streams[ip]
        was_online = None

        while self._running:
            alive, code, latency = self._check_stream(ip)

            if alive:
                cam["status"] = "ONLINE"
                cam["last_seen"] = datetime.now().isoformat()
                cam["uptime_seconds"] += interval
                cam["bytes_received"] += 512  # approximate

                if was_online is False:
                    # Camera came back online
                    cam["reconnect_count"] += 1
                    log_event("STREAM_RESTORED", ip,
                              f"{cam['label']} back online after outage (reconnect #{cam['reconnect_count']})",
                              severity="INFO")

                # Check for suspicious unauthenticated access
                if code == 200 and not cam.get("credentials"):
                    self.detector.check_unauthorized_access(ip, cam["path"], code)

                was_online = True

            else:
                cam["status"] = "OFFLINE"
                if was_online is True:
                    log_event("STREAM_LOST", ip,
                              f"{cam['label']} went offline (latency was {latency}ms)",
                              severity="MEDIUM")
                    # Sudden stream loss can indicate tampering
                    if cam["uptime_seconds"] > 0:
                        log_alert(
                            "STREAM_INTERRUPTION",
                            ip,
                            f"Unexpected stream loss on {cam['label']} — possible tampering or DoS",
                            severity="MEDIUM",
                            extra={"uptime_before_loss": cam["uptime_seconds"]}
                        )
                was_online = False

            time.sleep(interval)

    def start(self, interval=10):
        """Start monitoring all registered cameras."""
        self._running = True
        for ip in self.monitored_streams:
            t = threading.Thread(
                target=self._monitor_loop,
                args=(ip, interval),
                daemon=True
            )
            self._threads.append(t)
            t.start()
            print(f"[+] Monitoring started for {self.monitored_streams[ip]['label']} ({ip})")

    def stop(self):
        """Stop all monitoring threads."""
        self._running = False
        for t in self._threads:
            t.join(timeout=2)
        print("[*] Monitoring stopped.")

    def get_status(self):
        """Return current status of all monitored cameras."""
        return {
            ip: {
                "label": cam["label"],
                "status": cam["status"],
                "last_seen": cam["last_seen"],
                "uptime_seconds": cam["uptime_seconds"],
                "reconnect_count": cam["reconnect_count"],
            }
            for ip, cam in self.monitored_streams.items()
        }

    def simulate_attack(self, attacker_ip="10.0.0.99", target_ip="192.168.1.10"):
        """
        Simulate attack scenarios for demo/testing purposes.
        Generates realistic log entries without needing a real camera.
        """
        print(f"\n[DEMO] Simulating attack from {attacker_ip} on {target_ip}...")

        # Simulate brute-force
        for i in range(7):
            self.detector.check_brute_force(attacker_ip, success=False)
            time.sleep(0.1)

        # Simulate path enumeration
        paths = ["/live", "/stream", "/cam", "/video", "/h264", "/Streaming/Channels/1"]
        for p in paths:
            self.detector.check_path_enumeration(attacker_ip, p)
            time.sleep(0.05)

        # Simulate connection flood
        for _ in range(22):
            self.detector.check_connection_rate(attacker_ip)
            time.sleep(0.02)

        # Simulate unauthorized access
        self.detector.check_unauthorized_access(attacker_ip, "/live", 200)

        # Simulate malicious user agent
        self.detector.check_user_agent(attacker_ip, "masscan/1.0")

        print(f"[DEMO] Attack simulation complete. Check dashboard for alerts.\n")
