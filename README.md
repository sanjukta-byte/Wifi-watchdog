# 📡 WiFi Watchdog

**A passive Evil Twin attack detector that protects you from fake Wi-Fi networks.**

An Evil Twin attack is when someone creates a Wi-Fi hotspot with the exact same name (SSID) as a network you trust — your home Wi-Fi, your office network, a café you visit regularly. If your device connects to their fake network, they can intercept everything you do online.

WiFi Watchdog monitors nearby networks continuously and alerts you the moment it detects a network that matches a name you trust but comes from an unfamiliar or suspicious access point.

---

## What It Detects

| Threat | How |
|--------|-----|
| **Evil Twin (new MAC)** | Same SSID, different BSSID (access point MAC address) |
| **Security Downgrade** | Same SSID, security changed from WPA2 → Open (classic deauth attack) |
| **Unknown AP on trusted SSID** | Any new access point broadcasting your trusted network name |

---

## How It Works

1. You run WiFi Watchdog and tell it which networks you trust (by selecting them in the dashboard and clicking **Trust**)
2. Every 30 seconds it scans nearby Wi-Fi networks
3. If it sees a trusted SSID broadcasting from an unknown MAC address or with different security settings, it fires an alert immediately
4. You get a terminal warning, desktop notification, sound alarm, and optional email

---

## Quick Start

```bash
git clone https://github.com/YOUR_USERNAME/wifi-watchdog.git
cd wifi-watchdog
pip install -r requirements.txt
python app.py
```

Open the dashboard at **http://localhost:5000**

> On Linux you may need `sudo` for Wi-Fi scanning via `iwlist`. `nmcli` works without root on most systems.

---

## Dashboard

The dashboard lets you:
- See all nearby Wi-Fi networks in real time
- Click a network and **Trust** it to add it to your watchlist
- View all alerts with full details — threat MAC, trusted MAC, security change
- Remove networks from your trusted list

---

## Project Structure

```
wifi-watchdog/
├── app.py                    # Main server + monitoring loop
├── config.json               # Scan interval, email settings
├── requirements.txt
├── engine/
│   └── detector.py           # Scanner + Evil Twin detection logic
├── alerts/
│   └── dispatcher.py         # Terminal, desktop, sound, email alerts
├── templates/
│   └── dashboard.html        # Live web dashboard
├── data/
│   └── known_networks.json   # Your trusted networks (auto-created)
└── logs/
    └── alerts.jsonl          # Persistent alert log
```

---

## Platform Support

| OS | Scanner Used |
|----|-------------|
| Linux | `nmcli` (preferred) or `iwlist` fallback |
| macOS | `airport` utility |
| Windows | `netsh wlan show networks` |

---

## Email Alerts

Edit `config.json` with your Gmail App Password (not your account password):

```json
"email": {
  "smtp_user": "you@gmail.com",
  "smtp_pass": "your-app-password",
  "alert_emails": ["you@gmail.com"],
  "email_min_severity": "HIGH"
}
```

Get an App Password at: Google Account → Security → App Passwords

---

## Severity Levels

| Level | Trigger |
|-------|---------|
| 🟡 LOW | Single unknown AP on trusted SSID |
| 🟠 MEDIUM | Unexpected security change on known MAC |
| 🔴 HIGH | Unknown MAC on trusted SSID |
| 🚨 CRITICAL | Unknown MAC + security downgraded to Open |

---

## Legal Notice

WiFi Watchdog is a **purely passive, defensive tool**. It only reads Wi-Fi beacon broadcasts that are publicly transmitted by access points — the same information your phone uses to display the list of available networks. It does not connect to, probe, or interfere with any network.

---

## License

MIT
