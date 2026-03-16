import os
from flask import Flask, render_template, request, jsonify, send_file, Response
from urllib.parse import urlparse
import threading
import json
import io
from datetime import datetime

from scanner.port_scanner import run_port_scan
from scanner.sqli_scanner import check_sqli
from scanner.xss_scanner import check_xss
from scanner.header_checker import check_headers
from scanner.dir_scanner import run_directory_scan
from scanner.risk_score import calculate_risk_score
from scanner.report_gen import generate_html_report
from scanner.subdomain_scanner import run_subdomain_scan
from scanner.cve_scanner import run_cve_scan

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "vulnprobe-dev-key-change-in-prod")
scan_results_store = {}

def extract_host(url):
    parsed = urlparse(url)
    return parsed.hostname or url

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/scan", methods=["POST"])
def start_scan():
    data       = request.get_json()
    target_url = data.get("url", "").strip()
    cookies    = data.get("cookies", "").strip() or None
    username   = data.get("username", "").strip() or None
    password   = data.get("password", "").strip() or None
    login_url  = data.get("login_url", "").strip() or None

    if not target_url:
        return jsonify({"error": "URL is required"}), 400
    if not target_url.startswith(("http://", "https://")):
        target_url = "http://" + target_url

    scan_id = datetime.now().strftime("%Y%m%d%H%M%S%f")
    scan_results_store[scan_id] = {"status": "running", "progress": 0, "target": target_url}

    def run_full_scan():
        try:
            host    = extract_host(target_url)
            results = {"target": target_url, "host": host,
                       "scanned_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}

            scan_results_store[scan_id]["progress"] = 10
            scan_results_store[scan_id]["stage"]    = "Port Scanning..."
            results["ports"] = run_port_scan(host)

            scan_results_store[scan_id]["progress"] = 30
            scan_results_store[scan_id]["stage"]    = "Checking Security Headers..."
            results["headers"] = check_headers(target_url)

            scan_results_store[scan_id]["progress"] = 50
            scan_results_store[scan_id]["stage"]    = "Testing SQL Injection..."
            results["sqli"] = check_sqli(target_url, cookies=cookies,
                                         username=username, password=password,
                                         login_url=login_url)

            scan_results_store[scan_id]["progress"] = 70
            scan_results_store[scan_id]["stage"]    = "Testing XSS..."
            results["xss"] = check_xss(target_url, cookies=cookies)

            scan_results_store[scan_id]["progress"] = 85
            scan_results_store[scan_id]["stage"]    = "Directory Enumeration..."
            results["directories"] = run_directory_scan(target_url)

            scan_results_store[scan_id]["progress"] = 88
            scan_results_store[scan_id]["stage"]    = "Enumerating Subdomains..."
            results["subdomains"] = run_subdomain_scan(target_url)

            scan_results_store[scan_id]["progress"] = 92
            scan_results_store[scan_id]["stage"]    = "Looking up CVEs..."
            results["cves"] = run_cve_scan(results)

            scan_results_store[scan_id]["progress"] = 98
            scan_results_store[scan_id]["stage"]    = "Calculating Risk Score..."
            results["risk"] = calculate_risk_score(results)

            scan_results_store[scan_id]["progress"] = 100
            scan_results_store[scan_id]["status"]   = "complete"
            scan_results_store[scan_id]["results"]  = results

        except Exception as e:
            scan_results_store[scan_id]["status"] = "error"
            scan_results_store[scan_id]["error"]  = str(e)

    thread = threading.Thread(target=run_full_scan)
    thread.daemon = True
    thread.start()
    return jsonify({"scan_id": scan_id})

@app.route("/api/scan/<scan_id>/status")
def scan_status(scan_id):
    data = scan_results_store.get(scan_id)
    if not data:
        return jsonify({"error": "Scan not found"}), 404
    return jsonify(data)

# JSON report
@app.route("/api/scan/<scan_id>/report/json")
def download_json(scan_id):
    data = scan_results_store.get(scan_id)
    if not data or data.get("status") != "complete":
        return jsonify({"error": "Scan not complete"}), 404
    report   = json.dumps(data["results"], indent=2)
    buf      = io.BytesIO(report.encode())
    buf.seek(0)
    filename = f"vulnprobe_{data['results']['host']}_{scan_id}.json"
    return send_file(buf, mimetype="application/json",
                     as_attachment=True, download_name=filename)

# HTML report (printable as PDF from browser)
@app.route("/api/scan/<scan_id>/report/html")
def download_html(scan_id):
    data = scan_results_store.get(scan_id)
    if not data or data.get("status") != "complete":
        return jsonify({"error": "Scan not complete"}), 404
    html     = generate_html_report(data["results"])
    filename = f"vulnprobe_{data['results']['host']}_{scan_id}.html"
    return Response(html, mimetype="text/html",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})

# Preview report in browser (then Ctrl+P to save as PDF)
@app.route("/api/scan/<scan_id>/report/preview")
def preview_report(scan_id):
    data = scan_results_store.get(scan_id)
    if not data or data.get("status") != "complete":
        return "<h1 style='color:red;font-family:monospace'>Scan not complete or not found</h1>", 404
    try:
        html = generate_html_report(data["results"])
        return Response(html, mimetype="text/html",
                       headers={"X-Frame-Options": "SAMEORIGIN"})
    except Exception as e:
        return f"<h1 style='color:red;font-family:monospace'>Report error: {str(e)}</h1>", 500

@app.route("/favicon.ico")
def favicon():
    return send_file("static/favicon.svg", mimetype="image/svg+xml")

if __name__ == "__main__":
    import os
    port = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_ENV") == "development"
    app.run(debug=debug, host="0.0.0.0", port=port)