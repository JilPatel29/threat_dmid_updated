from flask import Flask, jsonify, render_template, request, Response, g
from flask_cors import CORS
import sqlite3
import sys
import os
import threading
import time
import json
from datetime import datetime
from functools import wraps

sys.path.insert(0, os.path.dirname(__file__))

import config
from scripts.db_init import init_database
from scripts.api_ingest import ThreatIngestor
from scripts.correlate_logs import LogCorrelator

app = Flask(__name__)
app.secret_key = config.FLASK_SECRET_KEY
CORS(app)

# ── DB helpers (per-request connection via Flask g) ────────────────────────────
def get_db():
    if "db" not in g:
        conn = sqlite3.connect(config.DB_PATH, check_same_thread=False, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=30000")
        g.db = conn
    return g.db

@app.teardown_appcontext
def close_db(error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()

# ── API key authentication ─────────────────────────────────────────────────────
def require_api_key(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not config.API_KEY:
            # No key configured — auth disabled (dev mode)
            return f(*args, **kwargs)
        key = request.headers.get("X-API-Key", "")
        if key != config.API_KEY:
            return jsonify({"error": "Unauthorized — invalid or missing X-API-Key header"}), 401
        return f(*args, **kwargs)
    return decorated

# ── Continuous ingestion state ─────────────────────────────────────────────────
_ingestion_state = {
    "running": False,
    "thread": None,
    "interval": 30,
    "last_scan": None,
    "scan_count": 0,
    "log": [],
}
_ingestion_lock = threading.Lock()

BACKOFF_INITIAL = 5
BACKOFF_MAX = 300

def _continuous_ingestion_worker(interval):
    from scripts.dvwa_scanner import run_automated_scan
    backoff = BACKOFF_INITIAL
    while True:
        with _ingestion_lock:
            if not _ingestion_state["running"]:
                break
        try:
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            with _ingestion_lock:
                _ingestion_state["log"].insert(0, {"time": ts, "status": "scanning", "msg": "Scanning DVWA for new IOCs..."})
                _ingestion_state["log"] = _ingestion_state["log"][:50]

            iocs = run_automated_scan()

            ts2 = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            new_ips = len(iocs.get("ips", []))
            new_domains = len(iocs.get("domains", []))
            new_urls = len(iocs.get("urls", []))
            new_hashes = len(iocs.get("hashes", []))
            new_total = new_ips + new_domains + new_urls + new_hashes

            # run_automated_scan returns all-empty dict when DVWA is offline
            dvwa_offline = (new_total == 0 and
                            iocs.get("ips") == [] and iocs.get("domains") == [] and
                            iocs.get("urls") == [] and iocs.get("hashes") == [])
            if dvwa_offline:
                msg = "Scan skipped — DVWA is not running. Start it with: docker-compose up -d"
            elif new_total > 0:
                msg = (f"Scan complete. New IOCs: {new_total} "
                       f"(IPs: {new_ips}, Domains: {new_domains}, URLs: {new_urls}, Hashes: {new_hashes})")
            else:
                msg = "Scan complete. No new IOCs (all already ingested)"
            with _ingestion_lock:
                _ingestion_state["last_scan"] = ts2
                _ingestion_state["scan_count"] += 1
                _ingestion_state["log"].insert(0, {"time": ts2, "status": "warn" if dvwa_offline else "ok", "msg": msg})
                _ingestion_state["log"] = _ingestion_state["log"][:50]
            backoff = BACKOFF_INITIAL  # reset on success

        except Exception as e:
            ts_e = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            with _ingestion_lock:
                _ingestion_state["log"].insert(0, {"time": ts_e, "status": "error", "msg": f"Error: {e}"})
                _ingestion_state["log"] = _ingestion_state["log"][:50]
            # Exponential back-off on repeated errors
            time.sleep(backoff)
            backoff = min(backoff * 2, BACKOFF_MAX)
            continue

        elapsed = 0
        with _ingestion_lock:
            interval_val = _ingestion_state["interval"]
        while elapsed < interval_val:
            with _ingestion_lock:
                if not _ingestion_state["running"]:
                    return
            time.sleep(1)
            elapsed += 1


# ── Page routes ────────────────────────────────────────────────────────────────
@app.route("/")
def dashboard():
    return render_template("dashboard.html")

@app.route("/threats")
def threats():
    return render_template("threats.html")

@app.route("/logs")
def logs():
    return render_template("logs.html")

@app.route("/mitre")
def mitre():
    return render_template("mitre.html")

@app.route("/reports")
def reports():
    return render_template("reports.html")

@app.route("/add-indicator")
def add_indicator():
    return render_template("add_indicator.html")

@app.route("/alerts")
def alerts():
    return render_template("alerts.html")


# ── API: stats & charts ────────────────────────────────────────────────────────
@app.route("/api/stats", methods=["GET"])
@require_api_key
def get_stats():
    try:
        cursor = get_db().cursor()
        cursor.execute("SELECT COUNT(*) FROM risk_scores")
        total = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM risk_scores WHERE risk_level='High'")
        high = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM risk_scores WHERE risk_level='Medium'")
        medium = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM log_correlations")
        correlations = cursor.fetchone()[0]
        return jsonify({"total_indicators": total, "high_risk": high, "medium_risk": medium, "log_correlations": correlations})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/risk-distribution", methods=["GET"])
@require_api_key
def get_risk_distribution():
    try:
        cursor = get_db().cursor()
        cursor.execute("SELECT risk_level, COUNT(*) FROM risk_scores GROUP BY risk_level")
        rows = cursor.fetchall()
        return jsonify({"labels": [r[0] for r in rows], "values": [r[1] for r in rows]})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/type-distribution", methods=["GET"])
@require_api_key
def get_type_distribution():
    try:
        cursor = get_db().cursor()
        cursor.execute("SELECT type, COUNT(*) FROM risk_scores GROUP BY type")
        rows = cursor.fetchall()
        return jsonify({"labels": [r[0] for r in rows], "values": [r[1] for r in rows]})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── API: indicators (paginated) ────────────────────────────────────────────────
@app.route("/api/indicators/high-risk", methods=["GET"])
@require_api_key
def get_high_risk_indicators():
    try:
        page = max(1, int(request.args.get("page", 1)))
        size = min(int(request.args.get("size", config.DEFAULT_PAGE_SIZE)), config.MAX_PAGE_SIZE)
        offset = (page - 1) * size
        cursor = get_db().cursor()
        cursor.execute(
            "SELECT indicator, type, risk_score, risk_level, threat_category, country "
            "FROM risk_scores WHERE risk_level='High' ORDER BY risk_score DESC LIMIT ? OFFSET ?",
            (size, offset),
        )
        rows = cursor.fetchall()
        return jsonify([dict(r) for r in rows])
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/indicators/all", methods=["GET"])
@require_api_key
def get_all_indicators():
    try:
        page = max(1, int(request.args.get("page", 1)))
        size = min(int(request.args.get("size", config.DEFAULT_PAGE_SIZE)), config.MAX_PAGE_SIZE)
        offset = (page - 1) * size
        cursor = get_db().cursor()
        cursor.execute(
            "SELECT indicator, type, risk_score, risk_level, threat_category, country "
            "FROM risk_scores ORDER BY risk_score DESC LIMIT ? OFFSET ?",
            (size, offset),
        )
        rows = cursor.fetchall()
        return jsonify([dict(r) for r in rows])
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── API: MITRE ─────────────────────────────────────────────────────────────────
@app.route("/api/mitre/techniques", methods=["GET"])
@require_api_key
def get_mitre_techniques():
    try:
        cursor = get_db().cursor()
        # Only return techniques for genuinely malicious threat categories
        cursor.execute(
            """
            SELECT mitre_technique, mitre_tactic, COUNT(*) as count
            FROM mitre_mapping
            WHERE mitre_technique != 'N/A'
            GROUP BY mitre_technique, mitre_tactic
            ORDER BY count DESC
            """
        )
        rows = cursor.fetchall()
        return jsonify([{"technique": r[0], "tactic": r[1], "count": r[2]} for r in rows])
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── API: log correlations ──────────────────────────────────────────────────────
@app.route("/api/log-matches", methods=["GET"])
@require_api_key
def get_log_matches():
    try:
        page = max(1, int(request.args.get("page", 1)))
        size = min(int(request.args.get("size", config.DEFAULT_PAGE_SIZE)), config.MAX_PAGE_SIZE)
        offset = (page - 1) * size
        cursor = get_db().cursor()
        cursor.execute(
            "SELECT timestamp, source_ip, destination_ip, destination_domain, "
            "matched_indicator, indicator_type, risk_level "
            "FROM log_correlations ORDER BY timestamp DESC LIMIT ? OFFSET ?",
            (size, offset),
        )
        rows = cursor.fetchall()
        return jsonify([dict(r) for r in rows])
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── API: reports ───────────────────────────────────────────────────────────────
@app.route("/api/reports/summary", methods=["GET"])
@require_api_key
def get_report_summary():
    try:
        cursor = get_db().cursor()
        cursor.execute("SELECT COUNT(*) FROM risk_scores WHERE risk_level='High'")
        high_risk = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM risk_scores WHERE risk_level='Medium'")
        medium_risk = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM log_correlations WHERE risk_level='High'")
        critical_events = cursor.fetchone()[0]
        cursor.execute(
            "SELECT threat_category, COUNT(*) as count FROM risk_scores "
            "GROUP BY threat_category ORDER BY count DESC LIMIT 5"
        )
        top_threats = [{"category": r[0], "count": r[1]} for r in cursor.fetchall()]
        cursor.execute(
            "SELECT mitre_tactic, COUNT(*) as count FROM mitre_mapping "
            "WHERE mitre_technique != 'N/A' GROUP BY mitre_tactic ORDER BY count DESC"
        )
        mitre_tactics = [{"tactic": r[0], "count": r[1]} for r in cursor.fetchall()]
        return jsonify({
            "summary": {"high_risk_indicators": high_risk, "medium_risk_indicators": medium_risk, "critical_log_events": critical_events},
            "top_threats": top_threats,
            "mitre_tactics": mitre_tactics,
            "recommendations": [
                "Block all high-risk IP addresses at perimeter firewalls",
                "Enable DNS filtering for malicious domains",
                "Update endpoint protection signatures",
                "Review logs for indicators of compromise",
                "Conduct threat hunting for MITRE ATT&CK techniques",
                "Monitor for C2 communication patterns",
                "Implement network segmentation",
                "Update incident response procedures",
            ],
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Shared post-ingest tasks ───────────────────────────────────────────────────
def _run_alert_check_async():
    try:
        from scripts.alert_system import AlertSystem
        a = AlertSystem()
        a.check_for_suspicious_activity()
        a.close()
    except Exception as e:
        print(f"[ALERT_CHECK] Error: {e}")

def _post_ingest_tasks():
    LogCorrelator.correlate_logs()
    threading.Thread(target=_run_alert_check_async, daemon=True).start()


# ── API: ingest endpoints ──────────────────────────────────────────────────────
@app.route("/api/ingest/ip", methods=["POST"])
@require_api_key
def ingest_ip():
    try:
        data = request.get_json(silent=True) or {}
        ip_addresses = data.get("ip_addresses", [])
        if not ip_addresses:
            return jsonify({"error": "No IP addresses provided"}), 400
        ingestor = ThreatIngestor()
        results = ingestor.ingest_ip_addresses(ip_addresses)
        ingestor.close()
        _post_ingest_tasks()
        return jsonify({"success": True, "ingested": len(results), "results": results})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/ingest/domain", methods=["POST"])
@require_api_key
def ingest_domain():
    try:
        data = request.get_json(silent=True) or {}
        domains = data.get("domains", [])
        if not domains:
            return jsonify({"error": "No domains provided"}), 400
        ingestor = ThreatIngestor()
        results = ingestor.ingest_domains(domains)
        ingestor.close()
        _post_ingest_tasks()
        return jsonify({"success": True, "ingested": len(results), "results": results})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/ingest/hash", methods=["POST"])
@require_api_key
def ingest_hash():
    try:
        data = request.get_json(silent=True) or {}
        hashes = data.get("hashes", [])
        if not hashes:
            return jsonify({"error": "No file hashes provided"}), 400
        ingestor = ThreatIngestor()
        results = ingestor.ingest_file_hashes(hashes)
        ingestor.close()
        _post_ingest_tasks()
        return jsonify({"success": True, "ingested": len(results), "results": results})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/ingest/url", methods=["POST"])
@require_api_key
def ingest_url():
    try:
        data = request.get_json(silent=True) or {}
        urls = data.get("urls", [])
        if not urls:
            return jsonify({"error": "No URLs provided"}), 400
        ingestor = ThreatIngestor()
        results = ingestor.ingest_urls(urls)
        ingestor.close()
        _post_ingest_tasks()
        return jsonify({"success": True, "ingested": len(results), "results": results})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── API: log upload ────────────────────────────────────────────────────────────
@app.route("/api/upload-logs", methods=["POST"])
@require_api_key
def upload_logs():
    try:
        data = request.get_json(silent=True) or {}
        log_content = data.get("log_content", "")
        filename = data.get("filename", "uploaded_logs.txt")

        if not log_content:
            return jsonify({"error": "No log content provided"}), 400

        # Size guard
        if len(log_content.encode("utf-8")) > config.MAX_UPLOAD_SIZE_BYTES:
            return jsonify({"error": f"Log content too large (max {config.MAX_UPLOAD_SIZE_BYTES // 1024} KB)"}), 413

        # Sanitize filename — no path traversal
        filename = os.path.basename(filename) or "uploaded_logs.txt"

        conn = get_db()
        conn.execute(
            "INSERT INTO uploaded_logs (filename, content) VALUES (?, ?)",
            (filename, log_content),
        )
        conn.commit()

        with open(config.UPLOADED_LOG_PATH, "a", encoding="utf-8") as f:
            f.write("\n" + log_content)

        LogCorrelator.correlate_logs()
        return jsonify({"success": True, "message": "Logs uploaded and correlated successfully"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── API: PDF report ────────────────────────────────────────────────────────────
@app.route("/api/generate-pdf-report", methods=["GET"])
@require_api_key
def generate_pdf_report():
    try:
        from scripts.pdf_generator import PDFReportGenerator
        from flask import send_file
        import tempfile

        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".pdf")
        tmp.close()
        gen = PDFReportGenerator()
        gen.generate_report(tmp.name)
        gen.close()
        return send_file(tmp.name, mimetype="application/pdf", as_attachment=True, download_name="threat_intelligence_report.pdf")
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── API: misc ──────────────────────────────────────────────────────────────────
@app.route("/api/refresh", methods=["POST"])
@require_api_key
def refresh_data():
    try:
        LogCorrelator.correlate_logs()
        return jsonify({"success": True, "message": "Data refreshed successfully"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/health", methods=["GET"])
def health_check():
    return jsonify({"status": "healthy", "service": "threat-intelligence-api"})


# ── API: alerts ────────────────────────────────────────────────────────────────
@app.route("/api/alerts", methods=["GET"])
@require_api_key
def get_alerts():
    try:
        from scripts.alert_system import AlertSystem
        a = AlertSystem()
        result = a.get_all_alerts(limit=200)
        a.close()
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/alerts/stats", methods=["GET"])
@require_api_key
def get_alert_stats():
    try:
        from scripts.alert_system import AlertSystem
        a = AlertSystem()
        stats = a.get_alert_statistics()
        a.close()
        return jsonify(stats)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/alerts/acknowledge/<int:alert_id>", methods=["POST"])
@require_api_key
def acknowledge_alert(alert_id):
    try:
        from scripts.alert_system import AlertSystem
        a = AlertSystem()
        a.acknowledge_alert(alert_id)
        a.close()
        return jsonify({"success": True, "message": f"Alert {alert_id} acknowledged"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/alerts/acknowledge-all", methods=["POST"])
@require_api_key
def acknowledge_all_alerts():
    try:
        from scripts.alert_system import AlertSystem
        a = AlertSystem()
        a.acknowledge_all_alerts()
        a.close()
        return jsonify({"success": True, "message": "All alerts acknowledged"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── API: scan logs ─────────────────────────────────────────────────────────────
@app.route("/api/scan-logs", methods=["GET"])
@require_api_key
def get_scan_logs():
    try:
        cursor = get_db().cursor()
        cursor.execute(
            "SELECT scan_timestamp, target, ips_found, domains_found, "
            "urls_found, hashes_found, total_iocs, scan_status "
            "FROM scan_logs ORDER BY scan_timestamp DESC LIMIT 50"
        )
        keys = ["timestamp", "target", "ips_found", "domains_found", "urls_found", "hashes_found", "total_iocs", "status"]
        return jsonify([dict(zip(keys, r)) for r in cursor.fetchall()])
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── API: triggers ──────────────────────────────────────────────────────────────
@app.route("/api/trigger/scan", methods=["POST"])
@require_api_key
def trigger_scan():
    try:
        from scripts.dvwa_scanner import run_automated_scan
        iocs = run_automated_scan()
        return jsonify({"success": True, "message": "DVWA scan completed", "iocs": {k: len(v) for k, v in iocs.items()}})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/trigger/alert-check", methods=["POST"])
@require_api_key
def trigger_alert_check():
    try:
        from scripts.alert_system import run_alert_check
        run_alert_check()
        return jsonify({"success": True, "message": "Alert check completed"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/trigger/report", methods=["POST"])
@require_api_key
def trigger_report():
    try:
        from scripts.daily_report import generate_daily_report
        pdf_path = generate_daily_report()
        return jsonify({"success": True, "message": "Daily report generated", "report_path": pdf_path})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── API: continuous ingestion ──────────────────────────────────────────────────
@app.route("/api/ingestion/start", methods=["POST"])
@require_api_key
def start_ingestion():
    data = request.get_json(silent=True) or {}
    interval = max(10, min(int(data.get("interval", 30)), 3600))
    with _ingestion_lock:
        if _ingestion_state["running"]:
            return jsonify({"success": False, "message": "Already running"})
        _ingestion_state["running"] = True
        _ingestion_state["interval"] = interval
        t = threading.Thread(target=_continuous_ingestion_worker, args=(interval,), daemon=True)
        _ingestion_state["thread"] = t
        t.start()
    return jsonify({"success": True, "message": f"Continuous ingestion started (every {interval}s)"})

@app.route("/api/ingestion/stop", methods=["POST"])
@require_api_key
def stop_ingestion():
    with _ingestion_lock:
        if not _ingestion_state["running"]:
            return jsonify({"success": False, "message": "Not running"})
        _ingestion_state["running"] = False
    return jsonify({"success": True, "message": "Continuous ingestion stopped"})

@app.route("/api/ingestion/status", methods=["GET"])
@require_api_key
def ingestion_status():
    with _ingestion_lock:
        return jsonify({
            "running": _ingestion_state["running"],
            "interval": _ingestion_state["interval"],
            "last_scan": _ingestion_state["last_scan"],
            "scan_count": _ingestion_state["scan_count"],
            "log": _ingestion_state["log"][:20],
        })

@app.route("/api/ingestion/stream")
@require_api_key
def ingestion_stream():
    def event_stream():
        last_count = -1
        while True:
            with _ingestion_lock:
                current_count = len(_ingestion_state["log"])
                payload = {
                    "running": _ingestion_state["running"],
                    "interval": _ingestion_state["interval"],
                    "last_scan": _ingestion_state["last_scan"],
                    "scan_count": _ingestion_state["scan_count"],
                    "log": _ingestion_state["log"][:20],
                }
            if current_count != last_count:
                last_count = current_count
                yield f"data: {json.dumps(payload)}\n\n"
            time.sleep(1)
    return Response(event_stream(), mimetype="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ── App initialization ─────────────────────────────────────────────────────────
def initialize_app():
    config.DATA_DIR.mkdir(exist_ok=True)
    config.LOGS_DIR.mkdir(exist_ok=True)

    if not os.path.exists(config.DB_PATH):
        print("Initializing database...")
        init_database()
        print("Running initial data ingestion...")
        from scripts.api_ingest import ingest_sample_data
        ingest_sample_data()
        print("Correlating logs...")
        LogCorrelator.correlate_logs()
        print("Setup complete!")

    if not config.API_KEY:
        print("\n[WARNING] API_KEY is not set in .env — API authentication is DISABLED.")
        print("          Set API_KEY in your .env for production use.\n")

    if config.FLASK_SECRET_KEY == "change-me-in-production":
        print("[WARNING] FLASK_SECRET_KEY is using the default value. Set it in .env.\n")


if __name__ == "__main__":
    initialize_app()
    print("\n" + "=" * 70)
    print("THREAT INTELLIGENCE PLATFORM")
    print("=" * 70)
    print(f"\nServer running on http://{config.FLASK_HOST}:{config.FLASK_PORT}")
    print("\nEndpoints:")
    print(f"  Dashboard : http://{config.FLASK_HOST}:{config.FLASK_PORT}/")
    print(f"  API stats : http://{config.FLASK_HOST}:{config.FLASK_PORT}/api/stats")
    print(f"  Auth      : X-API-Key header required on /api/* (if API_KEY is set)")
    print("\nPress Ctrl+C to stop\n")
    print("=" * 70 + "\n")

    app.run(debug=config.FLASK_DEBUG, host=config.FLASK_HOST, port=config.FLASK_PORT)
