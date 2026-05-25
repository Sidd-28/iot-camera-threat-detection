# ============================================================
# scanner.py - Network Scanner for RTSP/IoT Camera Discovery
# ============================================================

import socket
import threading
import ipaddress
from datetime import datetime
from config import NETWORK_RANGE, RTSP_PORT, RTSP_TIMEOUT, RTSP_PATHS, DEFAULT_CREDENTIALS
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from src.logger import log_event, log_alert


class RTSPScanner:
    """
    Scans a network range for RTSP-enabled IP cameras.
    Identifies open ports, accessible streams, and weak/no authentication.
    """

    def __init__(self, network_range=NETWORK_RANGE):
        self.network_range = network_range
        self.discovered_cameras = []
        self.vulnerable_cameras = []
        self._lock = threading.Lock()

    def ping_rtsp_port(self, ip, port=RTSP_PORT, timeout=RTSP_TIMEOUT):
        """Check if a host has RTSP port open."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((str(ip), port))
            sock.close()
            return result == 0
        except Exception:
            return False

    def probe_rtsp_stream(self, ip, path="/", credentials=None):
        """
        Send a raw RTSP OPTIONS request to check if stream is accessible.
        Returns status code or None on failure.
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(RTSP_TIMEOUT)
            sock.connect((str(ip), RTSP_PORT))

            if credentials:
                import base64
                cred_str = f"{credentials[0]}:{credentials[1]}"
                encoded = base64.b64encode(cred_str.encode()).decode()
                auth_header = f"Authorization: Basic {encoded}\r\n"
            else:
                auth_header = ""

            request = (
                f"OPTIONS rtsp://{ip}:{RTSP_PORT}{path} RTSP/1.0\r\n"
                f"CSeq: 1\r\n"
                f"User-Agent: IDS-Scanner/1.0\r\n"
                f"{auth_header}"
                f"\r\n"
            )
            sock.sendall(request.encode())
            response = sock.recv(1024).decode(errors="ignore")
            sock.close()

            if "RTSP/1.0" in response:
                status_line = response.split("\r\n")[0]
                status_code = int(status_line.split(" ")[1]) if len(status_line.split(" ")) > 1 else 0
                return status_code, response
        except Exception:
            pass
        return None, None

    def check_unauthenticated_access(self, ip):
        """Test if camera stream is accessible without credentials."""
        for path in RTSP_PATHS:
            code, response = self.probe_rtsp_stream(ip, path)
            if code and code in [200, 400, 401]:
                if code == 200:
                    return True, path, "NO_AUTH_REQUIRED"
                elif code == 400:
                    return True, path, "STREAM_FOUND"
        return False, None, None

    def check_default_credentials(self, ip):
        """Test camera against list of known default credentials."""
        vulnerable_creds = []
        for username, password in DEFAULT_CREDENTIALS:
            for path in RTSP_PATHS[:3]:  # Test top 3 paths
                code, _ = self.probe_rtsp_stream(ip, path, credentials=(username, password))
                if code and code == 200:
                    vulnerable_creds.append((username, password))
                    break
        return vulnerable_creds

    def scan_host(self, ip):
        """Full scan of a single host."""
        ip_str = str(ip)

        if not self.ping_rtsp_port(ip_str):
            return

        # RTSP port is open — log discovery
        log_event("CAMERA_DISCOVERED", ip_str, f"RTSP port {RTSP_PORT} open", severity="INFO")

        camera_info = {
            "ip": ip_str,
            "port": RTSP_PORT,
            "discovered_at": datetime.now().isoformat(),
            "vulnerabilities": [],
            "accessible_path": None,
        }

        # Check unauthenticated access
        unauth, path, reason = self.check_unauthenticated_access(ip_str)
        if unauth:
            camera_info["accessible_path"] = path
            camera_info["vulnerabilities"].append("UNAUTHENTICATED_ACCESS")
            log_alert(
                "UNAUTHENTICATED_STREAM",
                ip_str,
                f"Camera stream at {path} accessible without authentication",
                severity="CRITICAL"
            )

        # Check default credentials
        weak_creds = self.check_default_credentials(ip_str)
        if weak_creds:
            camera_info["vulnerabilities"].append("DEFAULT_CREDENTIALS")
            log_alert(
                "DEFAULT_CREDENTIALS",
                ip_str,
                f"Camera uses default credentials: {weak_creds[0][0]}:{weak_creds[0][1]}",
                severity="HIGH"
            )

        with self._lock:
            self.discovered_cameras.append(camera_info)
            if camera_info["vulnerabilities"]:
                self.vulnerable_cameras.append(camera_info)

    def scan_network(self, callback=None):
        """Scan entire network range using threads."""
        print(f"\n[+] Starting network scan on {self.network_range}")
        print(f"[+] Scanning for RTSP cameras on port {RTSP_PORT}...\n")

        try:
            network = ipaddress.ip_network(self.network_range, strict=False)
            hosts = list(network.hosts())
        except ValueError as e:
            print(f"[-] Invalid network range: {e}")
            return []

        threads = []
        for ip in hosts:
            t = threading.Thread(target=self.scan_host, args=(ip,), daemon=True)
            threads.append(t)
            t.start()
            # Limit concurrent threads
            if len([t for t in threads if t.is_alive()]) >= 50:
                for t in threads:
                    t.join(timeout=0.1)

        for t in threads:
            t.join()

        print(f"\n[+] Scan complete.")
        print(f"[+] Discovered cameras: {len(self.discovered_cameras)}")
        print(f"[+] Vulnerable cameras: {len(self.vulnerable_cameras)}")

        if callback:
            callback(self.discovered_cameras, self.vulnerable_cameras)

        return self.discovered_cameras

    def scan_single(self, ip):
        """Scan a single IP address."""
        self.scan_host(ip)
        return self.discovered_cameras


# ── Standalone test ───────────────────────────────────────────
if __name__ == "__main__":
    scanner = RTSPScanner()
    cameras = scanner.scan_network()
    for cam in cameras:
        print(f"\n  Camera: {cam['ip']}")
        print(f"  Vulnerabilities: {cam['vulnerabilities']}")
        print(f"  Accessible Path: {cam['accessible_path']}")
