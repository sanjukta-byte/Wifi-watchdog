"""
WiFi Watchdog — Main Application
Runs the monitoring loop and serves the live dashboard.
"""

import os, sys, json, time, logging, threading
from datetime import datetime
from flask import Flask, render_template, jsonify, request, Response

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from engine.detector  import WiFiScanner, EvilTwinDetector, KnownNetworkStore
from alerts.dispatcher import AlertDispatcher

logging.basicConfig(level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("watchdog.main")

os.makedirs("logs", exist_ok=True)
os.makedirs("data", exist_ok=True)

# ── Config ────────────────────────────────────
def load_config():
    if os.path.exists("config.json"):
        return json.load(open("config.json"))
    return {
        "scan_interval": 30,
        "web_port": 5000,
        "log_path": "logs/alerts.jsonl",
        "email": {}
    }

CFG = load_config()

# ── Core components ───────────────────────────
store      = KnownNetworkStore()
scanner    = WiFiScanner()
detector   = EvilTwinDetector(store)
dispatcher = AlertDispatcher(CFG)

# ── State ─────────────────────────────────────
alerts_log    = []      # all alerts ever fired
live_networks = []      # last scan results
scan_count    = 0
last_scan_at  = None
running       = True


# ─────────────────────────────────────────────
# Watchdog Loop
# ─────────────────────────────────────────────

def watchdog_loop():
    global live_networks, scan_count, last_scan_at

    logger.info("[Watchdog] Starting monitoring loop...")
    interval = CFG.get("scan_interval", 30)

    while running:
        try:
            networks = scanner.scan()
            live_networks = [n.to_dict() for n in networks]
            scan_count += 1
            last_scan_at = datetime.utcnow().isoformat() + "Z"

            logger.info(f"[Watchdog] Scan #{scan_count} — {len(networks)} networks found")

            # Auto-learn: if a network has never been seen, just log it
            # User must explicitly trust networks via /api/trust

            # Detect evil twins
            new_alerts = detector.analyse(networks)
            for alert in new_alerts:
                d = alert.to_dict()
                alerts_log.append(d)
                _persist_alert(d)
                dispatcher.dispatch(d)

        except Exception as e:
            logger.error(f"[Watchdog] Scan error: {e}")

        time.sleep(interval)


def _persist_alert(alert: dict):
    with open(CFG.get("log_path", "logs/alerts.jsonl"), "a") as f:
        f.write(json.dumps(alert) + "\n")


# ── Start watchdog in background ──────────────
t = threading.Thread(target=watchdog_loop, daemon=True)
t.start()


# ─────────────────────────────────────────────
# Flask Dashboard
# ─────────────────────────────────────────────

app = Flask(__name__, template_folder="templates")


@app.route("/")
def dashboard():
    return render_template("dashboard.html")


# ── API ───────────────────────────────────────

@app.route("/api/networks")
def api_networks():
    """Current nearby networks from last scan."""
    return jsonify(live_networks)


@app.route("/api/alerts")
def api_alerts():
    limit = int(request.args.get("limit", 100))
    return jsonify(alerts_log[-limit:][::-1])


@app.route("/api/trusted")
def api_trusted():
    return jsonify(store.all_trusted())


@app.route("/api/trust", methods=["POST"])
def api_trust():
    """Mark a network BSSID as trusted."""
    data = request.json or {}
    ssid  = data.get("ssid", "").strip()
    bssid = data.get("bssid", "").strip()

    if not ssid or not bssid:
        return jsonify({"error": "ssid and bssid required"}), 400

    from engine.detector import WiFiNetwork
    net = WiFiNetwork(
        ssid=ssid, bssid=bssid,
        signal=0, security=data.get("security", "Unknown"),
        channel=0, frequency="",
        seen_at=datetime.utcnow().isoformat() + "Z"
    )
    store.add(net)
    return jsonify({"ok": True, "ssid": ssid, "bssid": bssid})


@app.route("/api/untrust", methods=["POST"])
def api_untrust():
    ssid = (request.json or {}).get("ssid", "").strip()
    if not ssid:
        return jsonify({"error": "ssid required"}), 400
    store.remove(ssid)
    return jsonify({"ok": True})


@app.route("/api/status")
def api_status():
    return jsonify({
        "running":       running,
        "scan_count":    scan_count,
        "last_scan_at":  last_scan_at,
        "trusted_count": len(store.all_trusted()),
        "alert_count":   len(alerts_log),
        "scan_interval": CFG.get("scan_interval", 30),
    })


@app.route("/api/stream")
def api_stream():
    """SSE stream — pushes new alerts to dashboard in real time."""
    last = [len(alerts_log)]
    def gen():
        yield "data: {\"connected\": true}\n\n"
        while True:
            cur = len(alerts_log)
            if cur > last[0]:
                for ev in alerts_log[last[0]:cur]:
                    yield f"data: {json.dumps(ev)}\n\n"
                last[0] = cur
            time.sleep(1)
    return Response(gen(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


if __name__ == "__main__":
    port = CFG.get("web_port", 5000)
    logger.info(f"[App] Dashboard → http://localhost:{port}")
    app.run(host="0.0.0.0", port=port, debug=False, threaded=True, use_reloader=False)
