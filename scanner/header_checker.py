import requests
import ssl
import socket
import urllib3
from urllib.parse import urlparse

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

SECURITY_HEADERS = {
    "Strict-Transport-Security": {"desc": "Enforces HTTPS", "severity": "HIGH"},
    "Content-Security-Policy": {"desc": "Prevents XSS & injection", "severity": "HIGH"},
    "X-Frame-Options": {"desc": "Prevents clickjacking", "severity": "MEDIUM"},
    "X-Content-Type-Options": {"desc": "Prevents MIME sniffing", "severity": "MEDIUM"},
    "Referrer-Policy": {"desc": "Controls referrer leakage", "severity": "LOW"},
    "Permissions-Policy": {"desc": "Controls browser features", "severity": "LOW"},
    "X-XSS-Protection": {"desc": "Legacy XSS filter", "severity": "INFO"},
}

DANGEROUS_HEADERS = {
    "Server": "Exposes server software",
    "X-Powered-By": "Exposes backend tech",
    "X-AspNet-Version": "Exposes ASP.NET version",
    "X-AspNetMvc-Version": "Exposes MVC version",
}

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
}

def check_ssl(hostname):
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=hostname) as s:
            s.settimeout(6)
            s.connect((hostname, 443))
            cert = s.getpeercert()
            return {
                "valid": True,
                "subject": dict(x[0] for x in cert.get("subject", [])),
                "issuer": dict(x[0] for x in cert.get("issuer", [])),
                "expires": cert.get("notAfter", "Unknown")
            }
    except Exception as e:
        return {"valid": False, "error": str(e)[:100]}

def check_headers(url, timeout=10):
    results = {"missing": [], "present": [], "dangerous": [], "ssl": None}

    try:
        resp = requests.get(url, headers=HEADERS, timeout=timeout,
                            allow_redirects=True, verify=False)
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        results["status_code"] = resp.status_code
        results["final_url"] = resp.url

        for header, meta in SECURITY_HEADERS.items():
            if header.lower() in resp_headers:
                results["present"].append({
                    "header": header,
                    "value": resp_headers[header.lower()][:80],
                    "desc": meta["desc"],
                    "severity": meta["severity"]
                })
            else:
                results["missing"].append({
                    "header": header,
                    "desc": meta["desc"],
                    "severity": meta["severity"]
                })

        for header, reason in DANGEROUS_HEADERS.items():
            if header.lower() in resp_headers:
                results["dangerous"].append({
                    "header": header,
                    "value": resp_headers[header.lower()],
                    "reason": reason,
                    "severity": "MEDIUM"
                })

        parsed = urlparse(url)
        if parsed.scheme == "https":
            results["ssl"] = check_ssl(parsed.hostname)
        else:
            results["ssl"] = {"valid": False, "error": "Site not using HTTPS"}

    except requests.exceptions.ConnectionError as e:
        results["error"] = f"Connection failed: {str(e)[:100]}"
    except Exception as e:
        results["error"] = str(e)[:100]

    return results