# ============================================================
# alerts.py - Alert Management & Notification Engine
# ============================================================

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import json
from datetime import datetime
from config import ALERT_LOG, ALERT_LEVELS
from src.logger import get_alerts, logger


class AlertManager:
    """
    Manages security alerts: retrieval, acknowledgment, escalation.
    In production: integrate with email/Slack/PagerDuty here.
    """

    SEVERITY_COLORS = {
        "INFO":     "#6c757d",
        "LOW":      "#17a2b8",
        "MEDIUM":   "#ffc107",
        "HIGH":     "#fd7e14",
        "CRITICAL": "#dc3545",
    }

    def get_active_alerts(self):
        """Return all unacknowledged alerts sorted by severity."""
        alerts = get_alerts(500)
        active = [a for a in alerts if not a.get("acknowledged", False)]
        severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        active.sort(key=lambda x: severity_order.index(x.get("severity", "INFO")))
        return active

    def get_alert_counts(self):
        """Count alerts by severity level."""
        alerts = get_alerts(500)
        counts = {level: 0 for level in ALERT_LEVELS}
        for a in alerts:
            sev = a.get("severity", "INFO")
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    def acknowledge_alert(self, alert_index):
        """Mark an alert as acknowledged."""
        try:
            with open(ALERT_LOG, "r") as f:
                alerts = json.load(f)
            if 0 <= alert_index < len(alerts):
                alerts[alert_index]["acknowledged"] = True
                alerts[alert_index]["ack_time"] = datetime.now().isoformat()
                with open(ALERT_LOG, "w") as f:
                    json.dump(alerts, f, indent=2)
                logger.info(f"Alert #{alert_index} acknowledged")
                return True
        except Exception as e:
            logger.error(f"Failed to acknowledge alert: {e}")
        return False

    def get_timeline(self, hours=24):
        """
        Return alerts grouped by hour for timeline visualization.
        """
        from datetime import timedelta
        now = datetime.now()
        cutoff = now - timedelta(hours=hours)

        alerts = get_alerts(1000)
        timeline = {}

        for a in alerts:
            try:
                ts = datetime.fromisoformat(a["timestamp"])
                if ts < cutoff:
                    continue
                hour_key = ts.strftime("%Y-%m-%d %H:00")
                if hour_key not in timeline:
                    timeline[hour_key] = {"total": 0, "critical": 0, "high": 0, "medium": 0}
                timeline[hour_key]["total"] += 1
                sev = a.get("severity", "INFO").lower()
                if sev in timeline[hour_key]:
                    timeline[hour_key][sev] += 1
            except Exception:
                continue

        return dict(sorted(timeline.items()))

    def generate_report(self):
        """
        Generate a plain-text incident report for SOC documentation.
        """
        alerts = get_alerts(1000)
        counts = self.get_alert_counts()
        timeline = self.get_timeline()

        report = [
            "=" * 60,
            "  IoT CAMERA THREAT DETECTION - INCIDENT REPORT",
            f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "=" * 60,
            "",
            "ALERT SUMMARY:",
        ]
        for level, count in counts.items():
            report.append(f"  {level:<10}: {count}")

        report += ["", "TOP THREAT IPs:"]
        ip_counts = {}
        for a in alerts:
            ip = a.get("source_ip", "unknown")
            ip_counts[ip] = ip_counts.get(ip, 0) + 1
        for ip, count in sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:10]:
            report.append(f"  {ip:<20}: {count} alerts")

        report += ["", "CRITICAL ALERTS:"]
        critical = [a for a in alerts if a.get("severity") == "CRITICAL"]
        for a in critical[-10:]:
            report.append(
                f"  [{a['timestamp'][:19]}] {a['alert_type']} from {a['source_ip']}"
            )
            report.append(f"    → {a['description']}")

        report += ["", "=" * 60]
        return "\n".join(report)
