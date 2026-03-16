def calculate_risk_score(scan_results):
    score = 0
    breakdown = []

    # Port scan scoring
    port_data = scan_results.get("ports", {})
    high_risk_ports = port_data.get("high_risk_count", 0)
    total_open = port_data.get("total_open", 0)
    if high_risk_ports > 0:
        pts = min(high_risk_ports * 10, 25)
        score += pts
        breakdown.append({"module": "Port Scan", "points": pts,
                           "reason": f"{high_risk_ports} high-risk port(s) open"})
    elif total_open > 5:
        score += 5
        breakdown.append({"module": "Port Scan", "points": 5,
                           "reason": f"{total_open} ports open"})

    # SQLi scoring
    sqli_data = scan_results.get("sqli", [])
    for item in sqli_data:
        if item.get("status") == "VULNERABLE":
            score += 30
            breakdown.append({"module": "SQL Injection", "points": 30,
                               "reason": f"SQLi in param '{item.get('parameter')}'"})
            break

    # XSS scoring
    xss_data = scan_results.get("xss", [])
    for item in xss_data:
        if item.get("status") == "VULNERABLE":
            score += 20
            breakdown.append({"module": "XSS", "points": 20,
                               "reason": f"XSS in param '{item.get('parameter')}'"})
            break

    # Headers scoring
    header_data = scan_results.get("headers", {})
    missing = header_data.get("missing", [])
    dangerous = header_data.get("dangerous", [])
    high_missing = [h for h in missing if h.get("severity") == "HIGH"]
    if high_missing:
        pts = len(high_missing) * 8
        score += pts
        breakdown.append({"module": "Security Headers", "points": pts,
                           "reason": f"{len(high_missing)} critical header(s) missing"})
    if dangerous:
        pts = len(dangerous) * 5
        score += pts
        breakdown.append({"module": "Info Disclosure", "points": pts,
                           "reason": f"{len(dangerous)} sensitive header(s) exposed"})

    ssl_info = header_data.get("ssl", {})
    if ssl_info and not ssl_info.get("valid"):
        score += 15
        breakdown.append({"module": "SSL/TLS", "points": 15, "reason": "Invalid or missing SSL certificate"})

    # Directory scan scoring
    dir_data = scan_results.get("directories", {})
    dir_high = dir_data.get("high_risk_count", 0)
    if dir_high > 0:
        pts = min(dir_high * 8, 20)
        score += pts
        breakdown.append({"module": "Directory Scan", "points": pts,
                           "reason": f"{dir_high} sensitive path(s) exposed"})

    # Subdomain scoring
    sub_data = scan_results.get("subdomains", {})
    if not sub_data.get("skipped"):
        sub_high = sub_data.get("high_risk", 0)
        if sub_high > 0:
            pts = min(sub_high * 5, 15)
            score += pts
            breakdown.append({"module": "Subdomains", "points": pts,
                               "reason": f"{sub_high} high-risk subdomain(s) found"})

    # CVE scoring
    cve_data = scan_results.get("cves", {})
    crit_cves = cve_data.get("critical_count", 0)
    high_cves = cve_data.get("high_count", 0)
    if crit_cves > 0:
        pts = min(crit_cves * 8, 20)
        score += pts
        breakdown.append({"module": "CVE Intelligence", "points": pts,
                          "reason": f"{crit_cves} CRITICAL CVE(s) matched"})
    elif high_cves > 0:
        pts = min(high_cves * 4, 10)
        score += pts
        breakdown.append({"module": "CVE Intelligence", "points": pts,
                          "reason": f"{high_cves} HIGH CVE(s) matched"})

    score = min(score, 100)

    if score == 0:
        label, color, emoji = "SECURE", "#00ff88", "✅"
    elif score < 25:
        label, color, emoji = "LOW RISK", "#88ff00", "🟢"
    elif score < 50:
        label, color, emoji = "MEDIUM RISK", "#ffcc00", "🟡"
    elif score < 75:
        label, color, emoji = "HIGH RISK", "#ff8800", "🟠"
    else:
        label, color, emoji = "CRITICAL", "#ff3333", "🔴"

    return {
        "score": score,
        "label": label,
        "color": color,
        "emoji": emoji,
        "breakdown": breakdown
    }