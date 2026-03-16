import requests
import urllib3
import concurrent.futures

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

COMMON_PATHS = [
    "/admin", "/admin/login", "/administrator", "/login",
    "/wp-admin", "/wp-login.php", "/phpmyadmin", "/cpanel",
    "/dashboard", "/backup", "/backup.zip", "/backup.sql",
    "/db.sql", "/.env", "/.git", "/.git/config",
    "/config.php", "/config.yml", "/config.json",
    "/robots.txt", "/sitemap.xml", "/.htaccess", "/web.config",
    "/api", "/api/v1", "/api/v2", "/swagger", "/swagger-ui.html",
    "/console", "/actuator", "/actuator/env", "/metrics",
    "/server-status", "/debug", "/test", "/uploads",
    "/files", "/old", "/bak", "/temp", "/tmp", "/logs",
    "/passwd", "/etc/passwd", "/proc/self/environ",
]

HIGH_RISK_PATHS = {
    "/.env", "/.git", "/.git/config", "/config.php", "/config.json",
    "/config.yml", "/backup.zip", "/backup.sql", "/db.sql",
    "/phpmyadmin", "/admin", "/actuator/env", "/passwd"
}

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
}

def check_path(base_url, path, timeout=6):
    url = base_url.rstrip("/") + path
    try:
        resp = requests.get(url, headers=HEADERS, timeout=timeout,
                            allow_redirects=False, verify=False)
        if resp.status_code in [200, 301, 302, 403]:
            risk = "HIGH" if path in HIGH_RISK_PATHS else "MEDIUM"
            return {
                "path": path, "url": url,
                "status": resp.status_code,
                "risk": risk,
                "size": len(resp.content)
            }
    except Exception:
        pass
    return None

def run_directory_scan(base_url):
    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
        futures = {executor.submit(check_path, base_url, path): path
                   for path in COMMON_PATHS}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                found.append(result)

    found.sort(key=lambda x: (x["risk"] == "MEDIUM", x["status"]))
    high_risk = [f for f in found if f["risk"] == "HIGH"]

    return {
        "total_found": len(found),
        "high_risk_count": len(high_risk),
        "paths": found
    }