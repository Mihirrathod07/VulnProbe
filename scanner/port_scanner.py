import socket
import requests
import re
import concurrent.futures
import urllib3
from datetime import datetime

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

import os
IS_PRODUCTION = os.environ.get("RENDER") or os.environ.get("PRODUCTION")

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 27017: "MongoDB", 9200: "Elasticsearch"
}

RISKY_PORTS = {21, 23, 3306, 5432, 6379, 27017, 9200, 445, 3389, 22}

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
}

def parse_hackertarget(text, host):
    """Parse HackerTarget nmap API response."""
    open_ports = []
    lines = text.strip().split('\n')

    for line in lines:
        # Format: 80/tcp  open  http
        match = re.search(r'(\d+)/tcp\s+open\s+(\S+)', line)
        if match:
            port    = int(match.group(1))
            service = COMMON_PORTS.get(port, match.group(2).upper())
            risk    = "HIGH" if port in RISKY_PORTS else "LOW"
            open_ports.append({
                "port":    port,
                "service": service,
                "status":  "OPEN",
                "risk":    risk
            })

    return open_ports

def scan_via_hackertarget(host):
    """Use HackerTarget free API for port scan — works on Render."""
    try:
        r = requests.get(
            f"https://api.hackertarget.com/nmap/?q={host}",
            headers=HEADERS,
            timeout=30
        )
        if r.status_code == 200 and "open" in r.text:
            return parse_hackertarget(r.text, host), "HackerTarget API"
        elif "error" in r.text.lower() or "limit" in r.text.lower():
            return [], f"API limit reached: {r.text[:80]}"
        return [], "No open ports found via API"
    except Exception as e:
        return [], f"API error: {str(e)[:80]}"

def scan_port_local(host, port, timeout=2):
    """Direct TCP scan — works on local machine."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((host, port)) == 0:
                service = COMMON_PORTS.get(port, "Unknown")
                risk    = "HIGH" if port in RISKY_PORTS else "LOW"
                return {"port": port, "service": service, "status": "OPEN", "risk": risk}
    except Exception:
        pass
    return None

def run_port_scan(host, ports=None):
    if ports is None:
        ports = list(COMMON_PORTS.keys())

    # Resolve hostname
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        ip = host

    open_ports = []
    method     = "Local TCP"
    error_note = None

    if IS_PRODUCTION:
        # On Render — use HackerTarget API
        open_ports, note = scan_via_hackertarget(host)
        method = "HackerTarget API"
        if not open_ports and "error" in note.lower():
            error_note = note
    else:
        # Local — direct TCP scan
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
            futures = {executor.submit(scan_port_local, ip, port): port for port in ports}
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    open_ports.append(result)

    open_ports.sort(key=lambda x: x["port"])
    high_risk = [p for p in open_ports if p["risk"] == "HIGH"]

    result = {
        "host":            host,
        "ip":              ip,
        "total_open":      len(open_ports),
        "high_risk_count": len(high_risk),
        "ports":           open_ports,
        "method":          method,
        "scanned_at":      datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }

    if error_note:
        result["note"] = error_note

    return result