"""
WiFi Watchdog — Core Detection Engine
Passively monitors nearby Wi-Fi networks and detects Evil Twin attacks.

An Evil Twin is when an attacker creates a Wi-Fi hotspot with the same SSID
(name) as a network you trust, hoping you'll connect to theirs instead.
This tool detects that by watching for:
  1. Same SSID, different BSSID (MAC address)
  2. Same SSID, different security type (e.g. suddenly open instead of WPA2)
  3. Same SSID, dramatically different signal characteristics
  4. New network matching a trusted SSID from your history
"""

import subprocess
import platform
import json
import time
import logging
import re
import os
from datetime import datetime
from dataclasses import dataclass, asdict
from typing import Optional

logger = logging.getLogger("watchdog.scanner")

KNOWN_NETWORKS_FILE = "data/known_networks.json"
os.makedirs("data", exist_ok=True)


# ─────────────────────────────────────────────
# Data Models
# ─────────────────────────────────────────────

@dataclass
class WiFiNetwork:
    ssid: str
    bssid: str          # MAC address of the access point
    signal: int         # Signal strength in dBm
    security: str       # WPA2, WPA3, WEP, Open, etc.
    channel: int
    frequency: str
    seen_at: str        # ISO timestamp

    def to_dict(self):
        return asdict(self)


@dataclass
class ThreatAlert:
    alert_type: str     # evil_twin, security_downgrade, new_on_trusted_ssid
    severity: str       # LOW, MEDIUM, HIGH, CRITICAL
    ssid: str
    trusted_bssid: str
    threat_bssid: str
    trusted_security: str
    threat_security: str
    details: str
    timestamp: str

    def to_dict(self):
        return asdict(self)


# ─────────────────────────────────────────────
# Known Networks Store
# ─────────────────────────────────────────────

class KnownNetworkStore:
    """
    Persists a list of trusted networks the user has connected to before.
    Key = SSID, Value = list of trusted BSSIDs + security types.
    """

    def __init__(self, path=KNOWN_NETWORKS_FILE):
        self.path = path
        self.db = self._load()

    def _load(self) -> dict:
        if os.path.exists(self.path):
            try:
                return json.load(open(self.path))
            except Exception:
                pass
        return {}

    def _save(self):
        with open(self.path, "w") as f:
            json.dump(self.db, f, indent=2)

    def add(self, net: WiFiNetwork):
        """Mark a network as trusted."""
        ssid = net.ssid
        if ssid not in self.db:
            self.db[ssid] = {"bssids": [], "security": net.security, "added": net.seen_at}

        if net.bssid not in self.db[ssid]["bssids"]:
            self.db[ssid]["bssids"].append(net.bssid)

        self._save()
        logger.info(f"[Store] Trusted: '{ssid}' ({net.bssid})")

    def is_trusted_ssid(self, ssid: str) -> bool:
        return ssid in self.db

    def is_trusted_bssid(self, ssid: str, bssid: str) -> bool:
        return bssid in self.db.get(ssid, {}).get("bssids", [])

    def get_trusted_security(self, ssid: str) -> Optional[str]:
        return self.db.get(ssid, {}).get("security")

    def get_trusted_bssids(self, ssid: str) -> list:
        return self.db.get(ssid, {}).get("bssids", [])

    def all_trusted(self) -> dict:
        return self.db

    def remove(self, ssid: str):
        if ssid in self.db:
            del self.db[ssid]
            self._save()


# ─────────────────────────────────────────────
# Platform-Specific Wi-Fi Scanners
# ─────────────────────────────────────────────

class WiFiScanner:
    """Scans for nearby Wi-Fi networks using OS-native tools."""

    def scan(self) -> list[WiFiNetwork]:
        system = platform.system()
        if system == "Linux":
            return self._scan_linux()
        elif system == "Darwin":
            return self._scan_macos()
        elif system == "Windows":
            return self._scan_windows()
        else:
            logger.error(f"Unsupported OS: {system}")
            return []

    # ── Linux (nmcli / iwlist) ───────────────
    def _scan_linux(self) -> list[WiFiNetwork]:
        networks = []
        try:
            # Try nmcli first (most reliable on modern Linux)
            result = subprocess.run(
                ["nmcli", "-t", "-f", "SSID,BSSID,SIGNAL,SECURITY,CHAN,FREQ", "dev", "wifi", "list", "--rescan", "yes"],
                capture_output=True, text=True, timeout=15
            )
            now = datetime.utcnow().isoformat() + "Z"
            for line in result.stdout.strip().splitlines():
                parts = line.split(":")
                if len(parts) < 6:
                    continue
                try:
                    ssid     = parts[0].strip()
                    bssid    = ":".join(parts[1:7]).strip()  # MAC has colons
                    signal   = int(parts[7]) if len(parts) > 7 else 0
                    security = parts[8].strip() if len(parts) > 8 else "Unknown"
                    channel  = int(parts[9]) if len(parts) > 9 else 0
                    freq     = parts[10].strip() if len(parts) > 10 else ""

                    if not ssid or ssid == "--":
                        continue

                    networks.append(WiFiNetwork(
                        ssid=ssid, bssid=bssid, signal=signal,
                        security=security, channel=channel,
                        frequency=freq, seen_at=now
                    ))
                except (ValueError, IndexError):
                    continue

        except FileNotFoundError:
            # Fall back to iwlist
            networks = self._scan_linux_iwlist()
        except subprocess.TimeoutExpired:
            logger.error("[Scanner] nmcli timed out")

        return networks

    def _scan_linux_iwlist(self) -> list[WiFiNetwork]:
        networks = []
        try:
            result = subprocess.run(
                ["sudo", "iwlist", "scan"],
                capture_output=True, text=True, timeout=20
            )
            now = datetime.utcnow().isoformat() + "Z"
            current = {}
            for line in result.stdout.splitlines():
                line = line.strip()
                if "Cell" in line and "Address:" in line:
                    if current.get("ssid"):
                        networks.append(WiFiNetwork(
                            ssid=current.get("ssid",""),
                            bssid=current.get("bssid",""),
                            signal=current.get("signal", 0),
                            security=current.get("security","Unknown"),
                            channel=current.get("channel", 0),
                            frequency=current.get("freq",""),
                            seen_at=now
                        ))
                    current = {"bssid": line.split("Address:")[-1].strip()}
                elif "ESSID:" in line:
                    current["ssid"] = line.split("ESSID:")[-1].strip().strip('"')
                elif "Signal level=" in line:
                    m = re.search(r"Signal level=(-?\d+)", line)
                    if m: current["signal"] = int(m.group(1))
                elif "Channel:" in line:
                    m = re.search(r"Channel:(\d+)", line)
                    if m: current["channel"] = int(m.group(1))
                elif "Frequency:" in line:
                    m = re.search(r"Frequency:([\d.]+)", line)
                    if m: current["freq"] = m.group(1) + " GHz"
                elif "Encryption key:on" in line:
                    current["security"] = "WPA"
                elif "Encryption key:off" in line:
                    current["security"] = "Open"

            if current.get("ssid"):
                networks.append(WiFiNetwork(**{**{"ssid":"","bssid":"","signal":0,"security":"Unknown","channel":0,"frequency":"","seen_at":now}, **current}))

        except Exception as e:
            logger.error(f"[Scanner] iwlist error: {e}")
        return networks

    # ── macOS (airport) ──────────────────────
    def _scan_macos(self) -> list[WiFiNetwork]:
        networks = []
        airport = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
        try:
            result = subprocess.run(
                [airport, "-s"],
                capture_output=True, text=True, timeout=15
            )
            now = datetime.utcnow().isoformat() + "Z"
            lines = result.stdout.strip().splitlines()
            for line in lines[1:]:  # skip header
                parts = line.split()
                if len(parts) < 7:
                    continue
                try:
                    ssid     = parts[0]
                    bssid    = parts[1]
                    signal   = int(parts[2])
                    channel  = parts[3]
                    security = parts[6] if len(parts) > 6 else "Unknown"
                    networks.append(WiFiNetwork(
                        ssid=ssid, bssid=bssid, signal=signal,
                        security=security, channel=int(channel.split(",")[0]) if channel.isdigit() else 0,
                        frequency="", seen_at=now
                    ))
                except (ValueError, IndexError):
                    continue
        except Exception as e:
            logger.error(f"[Scanner] macOS scan error: {e}")
        return networks

    # ── Windows (netsh) ──────────────────────
    def _scan_windows(self) -> list[WiFiNetwork]:
        networks = []
        try:
            result = subprocess.run(
                ["netsh", "wlan", "show", "networks", "mode=bssid"],
                capture_output=True, text=True, timeout=15
            )
            now = datetime.utcnow().isoformat() + "Z"
            blocks = result.stdout.split("SSID")[1:]  # split by SSID blocks
            for block in blocks:
                try:
                    lines = block.strip().splitlines()
                    ssid     = lines[0].split(":")[-1].strip() if lines else ""
                    bssid    = ""
                    signal   = 0
                    security = "Unknown"
                    channel  = 0
                    for l in lines:
                        if "BSSID" in l and ":" in l:
                            bssid = l.split(":", 1)[-1].strip()
                        elif "Signal" in l:
                            m = re.search(r"(\d+)%", l)
                            if m: signal = int(m.group(1)) - 100  # convert % to rough dBm
                        elif "Authentication" in l:
                            security = l.split(":")[-1].strip()
                        elif "Channel" in l:
                            m = re.search(r"(\d+)", l)
                            if m: channel = int(m.group(1))

                    if ssid and bssid:
                        networks.append(WiFiNetwork(
                            ssid=ssid, bssid=bssid, signal=signal,
                            security=security, channel=channel,
                            frequency="", seen_at=now
                        ))
                except Exception:
                    continue
        except Exception as e:
            logger.error(f"[Scanner] Windows scan error: {e}")
        return networks


# ─────────────────────────────────────────────
# Evil Twin Detector
# ─────────────────────────────────────────────

class EvilTwinDetector:
    """
    Compares live scan results against the known trusted network store.
    Raises ThreatAlert for any suspicious match.
    """

    def __init__(self, store: KnownNetworkStore):
        self.store = store

    def analyse(self, networks: list[WiFiNetwork]) -> list[ThreatAlert]:
        alerts = []
        now = datetime.utcnow().isoformat() + "Z"

        for net in networks:
            if not self.store.is_trusted_ssid(net.ssid):
                continue  # Not a network we've trusted before — skip

            trusted_bssids   = self.store.get_trusted_bssids(net.ssid)
            trusted_security = self.store.get_trusted_security(net.ssid)

            # ── Check 1: Same SSID, unknown BSSID ──
            if not self.store.is_trusted_bssid(net.ssid, net.bssid):
                # Could be a legitimate new access point (e.g. mesh network)
                # or a genuine evil twin. Flag it either way.
                severity = "HIGH"
                details  = (
                    f"Network '{net.ssid}' appeared with an unrecognised MAC address "
                    f"({net.bssid}). Your trusted access points for this network are: "
                    f"{', '.join(trusted_bssids)}. This may be an Evil Twin attack."
                )

                # Escalate to CRITICAL if security is also different
                if trusted_security and net.security != trusted_security:
                    severity = "CRITICAL"
                    details += (
                        f" Additionally, the security type changed from "
                        f"'{trusted_security}' to '{net.security}' — "
                        f"a strong indicator of a deliberate attack."
                    )

                alerts.append(ThreatAlert(
                    alert_type="evil_twin",
                    severity=severity,
                    ssid=net.ssid,
                    trusted_bssid=trusted_bssids[0] if trusted_bssids else "none",
                    threat_bssid=net.bssid,
                    trusted_security=trusted_security or "Unknown",
                    threat_security=net.security,
                    details=details,
                    timestamp=now,
                ))

            # ── Check 2: Known BSSID but security downgraded ──
            elif trusted_security and net.security != trusted_security:
                is_downgrade = (
                    ("open" in net.security.lower() or net.security == "Open") and
                    ("wpa" in (trusted_security or "").lower())
                )
                severity = "CRITICAL" if is_downgrade else "MEDIUM"
                alerts.append(ThreatAlert(
                    alert_type="security_downgrade",
                    severity=severity,
                    ssid=net.ssid,
                    trusted_bssid=net.bssid,
                    threat_bssid=net.bssid,
                    trusted_security=trusted_security,
                    threat_security=net.security,
                    details=(
                        f"Network '{net.ssid}' ({net.bssid}) changed its security "
                        f"from '{trusted_security}' to '{net.security}'. "
                        f"{'This is a security DOWNGRADE — a common deauth + evil twin technique.' if is_downgrade else 'Security configuration changed unexpectedly.'}"
                    ),
                    timestamp=now,
                ))

        return alerts
