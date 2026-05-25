# ============================================================
# detector.py - Threat Detection Engine
# ============================================================
# Monitors RTSP connection attempts and detects:
#   - Brute-force credential attacks
#   - Unauthorized stream access
#   - Anomalous connection rates (DDoS/scanning)
#   - Port scanning behavior
#   - Known malicious patterns
# ============================================================

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from collections import defaultdict
from datetime import datetime, timedelta
from config import (BRUTE_FORCE_THRESHOLD, BRUTE_FORCE_WINDOW,
                    ANOMALY_CONNECTION_THRESHOLD, PORT_SCAN_THRESHOLD)
from src.logger import log_event, log_alert


class ThreatDetector:
    """
    Real-time threat detection engine.
    Tracks connection events and applies detection rules.
    """

    def __init__(self):
        # ip -> list of timestamps of failed auth attempts
        self.failed_auths = defaultdict(list)
        # ip -> list of connection timestamps
        self.connection_history = defaultdict(list)
        # ip -> set of ports targeted
        self.port_scan_tracker = defaultdict(set)
        # ip -> set of RTSP paths tried
        self.path_enum_tracker = defaultdict(set)
        # Active threats
        self.active_threats = []

    def _clean_old_entries(self, ip, store, window_seconds):
        """Remove entries older than window."""
        cutoff = datetime.now() - timedelta(seconds=window_seconds)
        store[ip] = [t for t in store[ip] if t > cutoff]

    # ── Rule 1: Brute-Force Detection ─────────────────────────
    def check_brute_force(self, ip, success=False):
        """
        Detect brute-force login attempts on RTSP streams.
        Triggers alert after N failed attempts in time window.
        """
        now = datetime.now()

        if not success:
            self.failed_auths[ip].append(now)
            self._clean_old_entries(ip, self.failed_auths, BRUTE_FORCE_WINDOW)

            count = len(self.failed_auths[ip])
            log_event("AUTH_FAILURE", ip,
                      f"Failed authentication attempt #{count}",
                      severity="MEDIUM" if count < BRUTE_FORCE_THRESHOLD else "HIGH")

            if count == BRUTE_FORCE_THRESHOLD:
                alert = log_alert(
                    "BRUTE_FORCE_ATTACK",
                    ip,
                    f"Brute-force detected: {count} failed auth attempts in {BRUTE_FORCE_WINDOW}s",
                    severity="HIGH",
                    extra={"attempt_count": count, "window_seconds": BRUTE_FORCE_WINDOW}
                )
                self.active_threats.append(alert)
                return alert

            elif count > BRUTE_FORCE_THRESHOLD and count % 5 == 0:
                alert = log_alert(
                    "BRUTE_FORCE_ONGOING",
                    ip,
                    f"Brute-force still active: {count} total attempts",
                    severity="CRITICAL",
                    extra={"attempt_count": count}
                )
                self.active_threats.append(alert)
                return alert

        else:
            # Successful login after failures = credential stuffing success
            if len(self.failed_auths[ip]) >= 2:
                alert = log_alert(
                    "CREDENTIAL_STUFFING_SUCCESS",
                    ip,
                    f"Login succeeded after {len(self.failed_auths[ip])} failures — possible credential stuffing",
                    severity="CRITICAL",
                    extra={"prior_failures": len(self.failed_auths[ip])}
                )
                self.active_threats.append(alert)
                return alert

        return None

    # ── Rule 2: Connection Rate Anomaly ───────────────────────
    def check_connection_rate(self, ip):
        """
        Detect abnormally high connection rates from single IP.
        Could indicate DDoS, automated scanning, or botnet activity.
        """
        now = datetime.now()
        self.connection_history[ip].append(now)
        self._clean_old_entries(ip, self.connection_history, 60)

        count = len(self.connection_history[ip])
        log_event("CONNECTION", ip, f"Connection #{count} in last 60s", severity="INFO")

        if count == ANOMALY_CONNECTION_THRESHOLD:
            alert = log_alert(
                "CONNECTION_FLOOD",
                ip,
                f"Anomalous connection rate: {count} connections/minute",
                severity="HIGH",
                extra={"connections_per_min": count}
            )
            self.active_threats.append(alert)
            return alert

        return None

    # ── Rule 3: Path Enumeration Detection ────────────────────
    def check_path_enumeration(self, ip, path):
        """
        Detect systematic enumeration of RTSP stream paths.
        Attackers probe /live, /stream, /cam, etc. to find active streams.
        """
        self.path_enum_tracker[ip].add(path)
        paths_tried = len(self.path_enum_tracker[ip])

        log_event("PATH_PROBE", ip, f"Probing RTSP path: {path}", severity="LOW")

        if paths_tried == 5:
            alert = log_alert(
                "PATH_ENUMERATION",
                ip,
                f"Stream path enumeration detected: {paths_tried} paths probed",
                severity="MEDIUM",
                extra={"paths_probed": list(self.path_enum_tracker[ip])}
            )
            self.active_threats.append(alert)
            return alert

        return None

    # ── Rule 4: Unauthorized Stream Access ────────────────────
    def check_unauthorized_access(self, ip, path, status_code):
        """
        Log and alert on successful unauthorized stream access.
        """
        if status_code == 200:
            alert = log_alert(
                "UNAUTHORIZED_STREAM_ACCESS",
                ip,
                f"Unauthorized access to stream at {path} (HTTP {status_code})",
                severity="CRITICAL",
                extra={"path": path, "status_code": status_code}
            )
            self.active_threats.append(alert)
            return alert

        elif status_code == 401:
            log_event("AUTH_REQUIRED", ip,
                      f"Auth challenge returned for {path}",
                      severity="INFO")

        return None

    # ── Rule 5: Known Malicious User-Agent ────────────────────
    MALICIOUS_USER_AGENTS = [
        "masscan", "zgrab", "shodan", "censys",
        "python-requests", "Go-http-client", "curl/", "nikto"
    ]

    def check_user_agent(self, ip, user_agent):
        """Detect known scanner/bot user-agents."""
        ua_lower = user_agent.lower()
        for bad_ua in self.MALICIOUS_USER_AGENTS:
            if bad_ua.lower() in ua_lower:
                alert = log_alert(
                    "MALICIOUS_USER_AGENT",
                    ip,
                    f"Known scanning tool detected: {user_agent}",
                    severity="MEDIUM",
                    extra={"user_agent": user_agent, "matched": bad_ua}
                )
                self.active_threats.append(alert)
                return alert
        return None

    # ── Rule 6: Replay Attack Detection ───────────────────────
    def check_replay_attack(self, ip, session_id):
        """
        Detect reuse of captured RTSP session tokens (replay attacks).
        In real deployment, track session IDs per IP.
        """
        log_event("SESSION_REUSE", ip,
                  f"Session ID {session_id} reuse attempt detected",
                  severity="HIGH")
        alert = log_alert(
            "REPLAY_ATTACK",
            ip,
            f"Possible replay attack: reused session token {session_id}",
            severity="HIGH",
            extra={"session_id": session_id}
        )
        self.active_threats.append(alert)
        return alert

    def get_threat_summary(self):
        """Return summary of active detected threats."""
        return {
            "active_threats": len(self.active_threats),
            "brute_force_ips": [ip for ip, attempts in self.failed_auths.items()
                                if len(attempts) >= BRUTE_FORCE_THRESHOLD],
            "high_rate_ips": [ip for ip, conns in self.connection_history.items()
                              if len(conns) >= ANOMALY_CONNECTION_THRESHOLD],
        }
