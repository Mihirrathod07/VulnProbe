import requests
import urllib3
import json
from datetime import datetime

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ── Local CVE mapping — works without internet ───────────────────────────────
LOCAL_CVE_DB = {
    # MySQL
    "mysql": [
        {"id": "CVE-2024-21096", "desc": "MySQL Server privilege escalation vulnerability",
         "severity": "HIGH", "cvss": 7.2, "affected": "MySQL <= 8.3.0"},
        {"id": "CVE-2023-21980", "desc": "MySQL Client/Server protocol authentication bypass",
         "severity": "CRITICAL", "cvss": 9.8, "affected": "MySQL <= 8.0.32"},
        {"id": "CVE-2023-21912", "desc": "MySQL Server remote code execution via SQL",
         "severity": "HIGH", "cvss": 7.5, "affected": "MySQL <= 8.0.32"},
    ],
    # Apache
    "apache": [
        {"id": "CVE-2024-38476", "desc": "Apache HTTP Server information disclosure via backend apps",
         "severity": "HIGH", "cvss": 7.5, "affected": "Apache <= 2.4.59"},
        {"id": "CVE-2024-38477", "desc": "Apache HTTP Server null pointer dereference DoS",
         "severity": "HIGH", "cvss": 7.5, "affected": "Apache <= 2.4.59"},
        {"id": "CVE-2023-43622", "desc": "Apache HTTP Server HTTP/2 DoS vulnerability",
         "severity": "HIGH", "cvss": 7.5, "affected": "Apache <= 2.4.57"},
        {"id": "CVE-2023-25690", "desc": "Apache HTTP Server request smuggling vulnerability",
         "severity": "CRITICAL", "cvss": 9.8, "affected": "Apache <= 2.4.55"},
    ],
    # Nginx
    "nginx": [
        {"id": "CVE-2024-7347", "desc": "Nginx HTTP/3 QUIC module worker process crash",
         "severity": "MEDIUM", "cvss": 5.5, "affected": "Nginx <= 1.27.0"},
        {"id": "CVE-2023-44487", "desc": "HTTP/2 Rapid Reset Attack (affects Nginx)",
         "severity": "HIGH", "cvss": 7.5, "affected": "Nginx <= 1.25.2"},
    ],
    # PHP
    "php": [
        {"id": "CVE-2024-4577", "desc": "PHP CGI argument injection — Remote Code Execution",
         "severity": "CRITICAL", "cvss": 9.8, "affected": "PHP 8.1 < 8.1.29, 8.2 < 8.2.20"},
        {"id": "CVE-2024-2961", "desc": "PHP glibc iconv buffer overflow",
         "severity": "HIGH", "cvss": 7.5, "affected": "PHP < 8.3.4"},
        {"id": "CVE-2023-3824", "desc": "PHP phar buffer overflow leading to RCE",
         "severity": "CRITICAL", "cvss": 9.8, "affected": "PHP < 8.0.30"},
    ],
    # FTP
    "ftp": [
        {"id": "CVE-2023-40373", "desc": "ProFTPD arbitrary file read vulnerability",
         "severity": "HIGH", "cvss": 7.5, "affected": "ProFTPD <= 1.3.8"},
        {"id": "CVE-2022-20778", "desc": "vsftpd denial of service vulnerability",
         "severity": "MEDIUM", "cvss": 5.3, "affected": "vsftpd <= 3.0.5"},
    ],
    # SSH
    "ssh": [
        {"id": "CVE-2024-6387", "desc": "OpenSSH regreSSHion — Remote Unauthenticated RCE",
         "severity": "CRITICAL", "cvss": 8.1, "affected": "OpenSSH 8.5p1 - 9.7p1"},
        {"id": "CVE-2023-38408", "desc": "OpenSSH ssh-agent remote code execution",
         "severity": "CRITICAL", "cvss": 9.8, "affected": "OpenSSH < 9.3p2"},
    ],
    # SMB
    "smb": [
        {"id": "CVE-2020-0796", "desc": "SMBGhost — Windows SMBv3 Remote Code Execution",
         "severity": "CRITICAL", "cvss": 10.0, "affected": "Windows 10 1903/1909"},
        {"id": "CVE-2017-0144", "desc": "EternalBlue — SMB Remote Code Execution (WannaCry)",
         "severity": "CRITICAL", "cvss": 9.3, "affected": "Windows SMBv1"},
    ],
    # RDP
    "rdp": [
        {"id": "CVE-2019-0708", "desc": "BlueKeep — RDP Remote Code Execution (pre-auth)",
         "severity": "CRITICAL", "cvss": 9.8, "affected": "Windows 7, Server 2008"},
        {"id": "CVE-2023-28267", "desc": "Windows RDP information disclosure",
         "severity": "MEDIUM", "cvss": 6.5, "affected": "Multiple Windows versions"},
    ],
    # Redis
    "redis": [
        {"id": "CVE-2023-41056", "desc": "Redis heap overflow in integer overflow handling",
         "severity": "HIGH", "cvss": 8.1, "affected": "Redis < 7.0.13"},
        {"id": "CVE-2022-0543", "desc": "Redis Lua sandbox escape — Remote Code Execution",
         "severity": "CRITICAL", "cvss": 10.0, "affected": "Redis Debian packages"},
    ],
    # MongoDB
    "mongodb": [
        {"id": "CVE-2024-1351", "desc": "MongoDB incorrect access control vulnerability",
         "severity": "HIGH", "cvss": 7.7, "affected": "MongoDB < 7.0.5"},
        {"id": "CVE-2021-32050", "desc": "MongoDB BSON parsing integer overflow",
         "severity": "HIGH", "cvss": 7.5, "affected": "MongoDB < 5.0.14"},
    ],
    # PostgreSQL
    "postgresql": [
        {"id": "CVE-2024-0985", "desc": "PostgreSQL non-owner REFRESH MATERIALIZED VIEW execution",
         "severity": "HIGH", "cvss": 8.0, "affected": "PostgreSQL < 16.2"},
        {"id": "CVE-2023-5869", "desc": "PostgreSQL buffer overflow in PG_getaddrinfo",
         "severity": "CRITICAL", "cvss": 9.8, "affected": "PostgreSQL < 16.1"},
    ],
    # Elasticsearch
    "elasticsearch": [
        {"id": "CVE-2023-31419", "desc": "Elasticsearch StackOverflow in _search API",
         "severity": "MEDIUM", "cvss": 6.5, "affected": "Elasticsearch < 8.9.2"},
        {"id": "CVE-2023-46673", "desc": "Elasticsearch improper certificate validation",
         "severity": "HIGH", "cvss": 7.5, "affected": "Elasticsearch < 8.10.3"},
    ],
    # Telnet
    "telnet": [
        {"id": "CVE-2020-10188", "desc": "Telnet unencrypted credentials — MITM attack possible",
         "severity": "CRITICAL", "cvss": 9.8, "affected": "All Telnet implementations"},
    ],
}

# Service name → CVE DB key mapping
SERVICE_MAP = {
    "mysql":         "mysql",
    "http":          "apache",
    "https":         "apache",
    "http-alt":      "apache",
    "https-alt":     "apache",
    "ftp":           "ftp",
    "ssh":           "ssh",
    "smb":           "smb",
    "rdp":           "rdp",
    "redis":         "redis",
    "mongodb":       "mongodb",
    "postgresql":    "postgresql",
    "elasticsearch": "elasticsearch",
    "telnet":        "telnet",
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

def fetch_nvd_cves(keyword, max_results=3):
    """Fetch CVEs from NVD API for a keyword."""
    try:
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        params = {
            "keywordSearch": keyword,
            "resultsPerPage": max_results,
            "startIndex": 0,
        }
        headers = {"User-Agent": "VulnProbe/2.0 Security Scanner"}
        r = requests.get(url, params=params, headers=headers, timeout=8)
        if r.status_code != 200:
            return []

        data = r.json()
        cves = []
        for item in data.get("vulnerabilities", []):
            cve    = item.get("cve", {})
            cve_id = cve.get("id", "")
            desc   = ""
            for d in cve.get("descriptions", []):
                if d.get("lang") == "en":
                    desc = d.get("value", "")[:150]
                    break
            metrics = cve.get("metrics", {})
            cvss    = 0.0
            sev     = "MEDIUM"
            for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                if key in metrics and metrics[key]:
                    cvss_data = metrics[key][0].get("cvssData", {})
                    cvss      = cvss_data.get("baseScore", 0.0)
                    sev       = metrics[key][0].get("baseSeverity",
                                cvss_data.get("baseSeverity", "MEDIUM"))
                    break
            if cve_id:
                cves.append({
                    "id":       cve_id,
                    "desc":     desc,
                    "severity": sev.upper(),
                    "cvss":     cvss,
                    "source":   "NVD"
                })
        return cves
    except Exception:
        return []

def get_cves_for_service(service_name, use_nvd=True):
    """Get CVEs for a given service — local DB first, NVD as fallback."""
    key   = SERVICE_MAP.get(service_name.lower(), service_name.lower())
    cves  = list(LOCAL_CVE_DB.get(key, []))

    # Try NVD for additional CVEs
    if use_nvd and key in LOCAL_CVE_DB:
        nvd_cves = fetch_nvd_cves(key, max_results=2)
        # Add only new ones not already in local
        local_ids = {c["id"] for c in cves}
        for nc in nvd_cves:
            if nc["id"] not in local_ids:
                nc["source"] = "NVD"
                cves.append(nc)

    # Sort by severity
    cves.sort(key=lambda x: SEVERITY_ORDER.get(x.get("severity","LOW"), 3))
    return cves[:5]  # max 5 per service

def get_cves_from_banner(banner):
    """Extract CVEs from server banner like 'Apache/2.4.58'"""
    banner_lower = banner.lower()
    cves = []
    if "apache" in banner_lower:
        cves.extend(LOCAL_CVE_DB.get("apache", [])[:3])
    if "php" in banner_lower:
        cves.extend(LOCAL_CVE_DB.get("php", [])[:3])
    if "nginx" in banner_lower:
        cves.extend(LOCAL_CVE_DB.get("nginx", [])[:3])
    cves.sort(key=lambda x: SEVERITY_ORDER.get(x.get("severity","LOW"), 3))
    return cves[:5]

def run_cve_scan(scan_results):
    """Run CVE lookup based on scan results."""
    findings = []

    # ── From open ports ──────────────────────────────────────────
    ports_data = scan_results.get("ports", {})
    for port in ports_data.get("ports", []):
        service = port.get("service", "").lower()
        cves    = get_cves_for_service(service)
        if cves:
            findings.append({
                "source":  f"Port {port['port']}/{service.upper()}",
                "trigger": f"Open port {port['port']} ({service})",
                "cves":    cves,
                "count":   len(cves),
                "critical": sum(1 for c in cves if c.get("severity") == "CRITICAL"),
            })

    # ── From server banner ───────────────────────────────────────
    headers_data = scan_results.get("headers", {})
    for dh in headers_data.get("dangerous", []):
        if dh.get("header") in ["Server", "X-Powered-By"]:
            banner = dh.get("value", "")
            cves   = get_cves_from_banner(banner)
            if cves:
                findings.append({
                    "source":  f"Banner: {banner[:40]}",
                    "trigger": f"Server version exposed: {banner[:60]}",
                    "cves":    cves,
                    "count":   len(cves),
                    "critical": sum(1 for c in cves if c.get("severity") == "CRITICAL"),
                })

    # ── Summary ──────────────────────────────────────────────────
    all_cves     = [c for f in findings for c in f["cves"]]
    total_crit   = sum(1 for c in all_cves if c.get("severity") == "CRITICAL")
    total_high   = sum(1 for c in all_cves if c.get("severity") == "HIGH")

    return {
        "findings":       findings,
        "total_cves":     len(all_cves),
        "critical_count": total_crit,
        "high_count":     total_high,
        "scanned_at":     datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }