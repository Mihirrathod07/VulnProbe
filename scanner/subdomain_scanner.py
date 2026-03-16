import socket
import requests
import concurrent.futures
import urllib3
from urllib.parse import urlparse

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# 100+ common subdomains wordlist
SUBDOMAINS = [
    "www", "mail", "ftp", "admin", "webmail", "server", "ns1", "ns2",
    "smtp", "pop", "imap", "vpn", "remote", "dev", "staging", "test",
    "api", "app", "blog", "shop", "store", "forum", "portal", "support",
    "help", "docs", "wiki", "status", "monitor", "dashboard", "panel",
    "cpanel", "whm", "plesk", "secure", "login", "auth", "sso", "oauth",
    "cdn", "static", "assets", "media", "img", "images", "video",
    "beta", "demo", "old", "new", "v1", "v2", "v3", "api2", "api3",
    "mobile", "m", "wap", "web", "main", "home", "intranet", "internal",
    "extranet", "gateway", "proxy", "cache", "backup", "bak", "archive",
    "db", "database", "mysql", "sql", "redis", "mongo", "elastic",
    "jenkins", "gitlab", "github", "jira", "confluence", "slack",
    "office", "exchange", "outlook", "calendar", "meet", "video",
    "stream", "live", "download", "upload", "files", "data",
    "analytics", "tracking", "metrics", "logs", "report", "reports",
    "crm", "erp", "hr", "finance", "billing", "payment", "pay",
    "checkout", "cart", "order", "orders", "invoice", "account",
    "accounts", "user", "users", "member", "members", "customer",
    "clients", "partners", "affiliate", "ads", "marketing", "email",
    "newsletter", "news", "press", "media2", "social", "connect",
    "search", "discover", "explore", "network", "cloud", "aws", "azure",
]

# High risk subdomains
HIGH_RISK = {
    "admin", "dev", "staging", "test", "beta", "old", "backup", "bak",
    "db", "database", "mysql", "sql", "redis", "mongo", "elastic",
    "jenkins", "gitlab", "internal", "intranet", "panel", "cpanel",
    "phpmyadmin", "dashboard", "monitor", "vpn", "remote"
}

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
}

def check_subdomain(domain, sub, timeout=4):
    full = f"{sub}.{domain}"
    result = {
        "subdomain": full,
        "sub":       sub,
        "ip":        None,
        "status":    "DEAD",
        "http_code": None,
        "risk":      "HIGH" if sub in HIGH_RISK else "LOW"
    }

    # DNS resolve
    try:
        ip = socket.gethostbyname(full)
        result["ip"]     = ip
        result["status"] = "LIVE"
    except socket.gaierror:
        return result  # dead — skip HTTP check

    # HTTP check
    for scheme in ["https", "http"]:
        try:
            r = requests.get(
                f"{scheme}://{full}",
                headers=HEADERS, timeout=timeout,
                verify=False, allow_redirects=True
            )
            result["http_code"] = r.status_code
            result["scheme"]    = scheme
            break
        except Exception:
            continue

    return result

def run_subdomain_scan(url, max_workers=30):
    parsed = urlparse(url)
    domain = parsed.hostname or url

    # Remove www prefix for clean scanning
    if domain.startswith("www."):
        domain = domain[4:]

    # Skip localhost / IPs — no subdomains possible
    if domain in ["localhost", "127.0.0.1"] or domain.replace(".", "").isdigit():
        return {
            "domain":       domain,
            "total_found":  0,
            "live_count":   0,
            "high_risk":    0,
            "subdomains":   [],
            "skipped":      True,
            "reason":       "Localhost/IP — subdomain scan not applicable"
        }

    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {
            executor.submit(check_subdomain, domain, sub): sub
            for sub in SUBDOMAINS
        }
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result["status"] == "LIVE":
                found.append(result)

    # Sort — HIGH risk first, then by subdomain name
    found.sort(key=lambda x: (x["risk"] == "LOW", x["subdomain"]))

    live       = [f for f in found if f["status"] == "LIVE"]
    high_risk  = [f for f in found if f["risk"] == "HIGH"]

    return {
        "domain":      domain,
        "total_found": len(found),
        "live_count":  len(live),
        "high_risk":   len(high_risk),
        "subdomains":  found,
        "skipped":     False
    }