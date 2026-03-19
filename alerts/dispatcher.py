"""
WiFi Watchdog — Alert System
Delivers threat alerts via desktop notification, terminal output,
sound alarm, and optional email.
"""

import os
import platform
import logging
import threading
import subprocess
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime

logger = logging.getLogger("watchdog.alerts")

SEVERITY_COLOR = {
    "LOW":      "\033[93m",   # yellow
    "MEDIUM":   "\033[33m",   # orange
    "HIGH":     "\033[91m",   # red
    "CRITICAL": "\033[95m",   # magenta
}
RESET = "\033[0m"
BOLD  = "\033[1m"

SEVERITY_EMOJI = {
    "LOW":      "🟡",
    "MEDIUM":   "🟠",
    "HIGH":     "🔴",
    "CRITICAL": "🚨",
}


# ─────────────────────────────────────────────
# Terminal Alert
# ─────────────────────────────────────────────

def terminal_alert(alert: dict):
    sev   = alert.get("severity", "MEDIUM")
    color = SEVERITY_COLOR.get(sev, "")
    emoji = SEVERITY_EMOJI.get(sev, "⚠️")
    ts    = alert.get("timestamp", datetime.utcnow().isoformat())

    print("\n" + "═" * 60)
    print(f"{color}{BOLD}{emoji}  WIFI WATCHDOG ALERT  —  {sev}{RESET}")
    print("═" * 60)
    print(f"  SSID       : {alert.get('ssid')}")
    print(f"  Type       : {alert.get('alert_type', '').replace('_', ' ').title()}")
    print(f"  Threat MAC : {alert.get('threat_bssid')}")
    print(f"  Trusted MAC: {alert.get('trusted_bssid')}")
    print(f"  Security   : {alert.get('trusted_security')} → {alert.get('threat_security')}")
    print(f"  Time       : {ts}")
    print(f"\n  {alert.get('details', '')}")
    print("═" * 60 + "\n")


# ─────────────────────────────────────────────
# Desktop Notification
# ─────────────────────────────────────────────

def desktop_notification(alert: dict):
    sev   = alert.get("severity", "MEDIUM")
    ssid  = alert.get("ssid", "Unknown")
    title = f"⚠️ WiFi Watchdog — {sev} ALERT"
    body  = f"Evil Twin detected on '{ssid}'\n{alert.get('details','')[:120]}"

    system = platform.system()
    try:
        if system == "Linux":
            subprocess.Popen(["notify-send", "-u", "critical", title, body])
        elif system == "Darwin":
            script = f'display notification "{body}" with title "{title}" sound name "Basso"'
            subprocess.Popen(["osascript", "-e", script])
        elif system == "Windows":
            try:
                from win10toast import ToastNotifier
                ToastNotifier().show_toast(title, body, duration=8, threaded=True)
            except ImportError:
                pass  # Optional dependency
    except Exception as e:
        logger.debug(f"[Alert] Desktop notification failed: {e}")


# ─────────────────────────────────────────────
# Sound Alarm
# ─────────────────────────────────────────────

def sound_alarm(severity: str = "HIGH"):
    if severity not in ("HIGH", "CRITICAL"):
        return
    system = platform.system()
    try:
        if system == "Linux":
            subprocess.Popen(["paplay", "/usr/share/sounds/freedesktop/stereo/alarm-clock-elapsed.oga"],
                             stderr=subprocess.DEVNULL)
        elif system == "Darwin":
            subprocess.Popen(["afplay", "/System/Library/Sounds/Basso.aiff"])
        elif system == "Windows":
            import winsound
            winsound.MessageBeep(winsound.MB_ICONHAND)
    except Exception:
        # Fallback: terminal bell
        print("\a", end="", flush=True)


# ─────────────────────────────────────────────
# Email Alert
# ─────────────────────────────────────────────

class EmailAlerter:
    def __init__(self, config: dict):
        self.host     = config.get("smtp_host", "smtp.gmail.com")
        self.port     = config.get("smtp_port", 587)
        self.user     = config.get("smtp_user", "")
        self.password = config.get("smtp_pass", "")
        self.to       = config.get("alert_emails", [])
        self.enabled  = bool(self.user and self.password and self.to)
        self.min_sev  = config.get("email_min_severity", "HIGH")
        self._rank    = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

    def send(self, alert: dict):
        if not self.enabled:
            return
        if self._rank.get(alert.get("severity","LOW"), 0) < self._rank.get(self.min_sev, 2):
            return

        def _send():
            sev  = alert.get("severity","HIGH")
            ssid = alert.get("ssid","Unknown")
            subject = f"🚨 WiFi Watchdog: {sev} — Evil Twin on '{ssid}'"
            html = f"""
<html><body style="font-family:Arial;background:#0d0d0d;color:#e0e0e0;padding:24px;">
<div style="max-width:580px;margin:auto;border:1px solid #333;border-radius:8px;overflow:hidden">
  <div style="background:#1a1a1a;padding:16px 24px;border-bottom:2px solid #ff3c3c">
    <h2 style="margin:0;color:#ff3c3c">🛡 WiFi Watchdog Alert</h2>
  </div>
  <div style="padding:24px">
    <table style="width:100%;border-collapse:collapse">
      <tr><td style="padding:8px;color:#888">Network (SSID)</td><td style="padding:8px;color:#fff;font-weight:bold">{ssid}</td></tr>
      <tr style="background:#1a1a1a"><td style="padding:8px;color:#888">Severity</td><td style="padding:8px;color:#ff3c3c;font-weight:bold">{sev}</td></tr>
      <tr><td style="padding:8px;color:#888">Alert Type</td><td style="padding:8px;color:#fff">{alert.get('alert_type','').replace('_',' ').title()}</td></tr>
      <tr style="background:#1a1a1a"><td style="padding:8px;color:#888">Threat MAC</td><td style="padding:8px;color:#00cfff">{alert.get('threat_bssid')}</td></tr>
      <tr><td style="padding:8px;color:#888">Trusted MAC</td><td style="padding:8px;color:#00ff88">{alert.get('trusted_bssid')}</td></tr>
      <tr style="background:#1a1a1a"><td style="padding:8px;color:#888">Time</td><td style="padding:8px;color:#fff">{alert.get('timestamp')}</td></tr>
    </table>
    <div style="margin-top:16px;background:#111;border-radius:6px;padding:14px">
      <p style="color:#aaa;margin:0">{alert.get('details','')}</p>
    </div>
    <p style="margin-top:16px;color:#ff9900;font-weight:bold">
      ⚠️ Do NOT connect to '{ssid}' until you verify this alert is a false positive.
    </p>
  </div>
</div>
</body></html>"""

            msg = MIMEMultipart("alternative")
            msg["Subject"] = subject
            msg["From"]    = self.user
            msg["To"]      = ", ".join(self.to)
            msg.attach(MIMEText(html, "html"))

            try:
                with smtplib.SMTP(self.host, self.port) as s:
                    s.starttls()
                    s.login(self.user, self.password)
                    s.sendmail(self.user, self.to, msg.as_string())
                logger.info(f"[Email] Alert sent for '{ssid}'")
            except Exception as e:
                logger.error(f"[Email] Failed: {e}")

        threading.Thread(target=_send, daemon=True).start()


# ─────────────────────────────────────────────
# Master Alert Dispatcher
# ─────────────────────────────────────────────

class AlertDispatcher:
    def __init__(self, config: dict):
        self.email = EmailAlerter(config.get("email", {}))

    def dispatch(self, alert: dict):
        terminal_alert(alert)
        threading.Thread(target=desktop_notification, args=(alert,), daemon=True).start()
        threading.Thread(target=sound_alarm, args=(alert.get("severity","HIGH"),), daemon=True).start()
        self.email.send(alert)
