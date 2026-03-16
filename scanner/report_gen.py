from datetime import datetime
from html import escape as he

def severity_color(sev):
    return {
        "CRITICAL": "#ff3355",
        "HIGH":     "#ff8844",
        "MEDIUM":   "#ffcc00",
        "LOW":      "#00ff88",
        "INFO":     "#8b949e",
    }.get(sev, "#8b949e")

def generate_html_report(results):
    r       = results
    risk    = r.get("risk", {})
    score   = risk.get("score", 0)
    label   = risk.get("label", "UNKNOWN")
    target  = r.get("target", "")
    host    = r.get("host", "")
    scanned = r.get("scanned_at", "")

    risk_col = {
        "SECURE":      "#00ff88",
        "LOW RISK":    "#88ff00",
        "MEDIUM RISK": "#ffcc00",
        "HIGH RISK":   "#ff8844",
        "CRITICAL":    "#ff3355",
    }.get(label, "#00d4ff")

    # ── Port Scan rows ────────────────────────────────────────────
    port_rows = ""
    ports_data = r.get("ports", {})
    for p in ports_data.get("ports", []):
        col = "#ff3355" if p["risk"] == "HIGH" else "#00ff88"
        port_rows += f"""
        <tr>
          <td style="color:#00d4ff">{he(str(p['port']))}/tcp</td>
          <td>{he(str(p['service']))}</td>
          <td style="color:{col}">{he(str(p['risk']))}</td>
          <td style="color:#00ff88">{he(str(p['status']))}</td>
        </tr>"""
    if not port_rows:
        port_rows = '<tr><td colspan="4" style="color:#8b949e">No open ports detected</td></tr>'

    # ── Security Headers rows ─────────────────────────────────────
    header_rows = ""
    hdata = r.get("headers", {})
    for h in hdata.get("missing", []):
        col = severity_color(h.get("severity","INFO"))
        header_rows += f"""
        <tr>
          <td style="color:#ff3355">✗ MISSING</td>
          <td style="color:#c9d1d9">{h['header']}</td>
          <td style="color:{col}">{h['severity']}</td>
          <td style="color:#8b949e">{h['desc']}</td>
        </tr>"""
    for h in hdata.get("present", []):
        header_rows += f"""
        <tr>
          <td style="color:#00ff88">✓ PRESENT</td>
          <td style="color:#c9d1d9">{h['header']}</td>
          <td style="color:#00ff88">OK</td>
          <td style="color:#8b949e">{h['desc']}</td>
        </tr>"""
    for h in hdata.get("dangerous", []):
        header_rows += f"""
        <tr>
          <td style="color:#ffcc00">⚠ EXPOSED</td>
          <td style="color:#c9d1d9">{h['header']}</td>
          <td style="color:#ffcc00">MEDIUM</td>
          <td style="color:#ff8844">{h.get('value','')} — Info Leak</td>
        </tr>"""
    ssl = hdata.get("ssl", {})
    ssl_status = "VALID" if ssl.get("valid") else ssl.get("error", "INVALID")
    ssl_col    = "#00ff88" if ssl.get("valid") else "#ff3355"
    header_rows += f"""
        <tr>
          <td style="color:{ssl_col}">🔒 SSL/TLS</td>
          <td style="color:#c9d1d9">SSL Certificate</td>
          <td style="color:{ssl_col}">{'OK' if ssl.get('valid') else 'FAIL'}</td>
          <td style="color:{ssl_col}">{ssl_status}</td>
        </tr>"""

    # ── SQLi rows ─────────────────────────────────────────────────
    sqli_rows = ""
    for item in r.get("sqli", []):
        st  = item.get("status","")
        col = "#ff3355" if "VULN" in st else "#00ff88"
        sqli_rows += f"""
        <tr>
          <td style="color:{col}">{he(st)}</td>
          <td style="color:#c9d1d9">{he(str(item.get('parameter','-')))}</td>
          <td style="color:#00d4ff">{he(str(item.get('method','GET')))}</td>
          <td style="color:#8b949e;word-break:break-all">{he(str(item.get('detail','')))}</td>
        </tr>"""

    # ── XSS rows ──────────────────────────────────────────────────
    xss_rows = ""
    for item in r.get("xss", []):
        st  = item.get("status","")
        col = "#ff3355" if "VULN" in st else "#00ff88"
        xss_rows += f"""
        <tr>
          <td style="color:{col}">{he(st)}</td>
          <td style="color:#c9d1d9">{he(str(item.get('parameter','-')))}</td>
          <td style="color:#00d4ff">{he(str(item.get('method','GET')))}</td>
          <td style="color:#8b949e;word-break:break-all">{he(str(item.get('detail','')))}</td>
        </tr>"""

    # ── Directory rows ────────────────────────────────────────────
    dir_rows = ""
    ddata = r.get("directories", {})
    for p in ddata.get("paths", []):
        col        = "#ff3355" if p["risk"] == "HIGH" else "#ffcc00"
        status_col = "#00ff88" if p["status"] == 200 else "#8b949e"
        dir_rows += f"""
        <tr>
          <td style="color:#00d4ff">{he(str(p['path']))}</td>
          <td style="color:{status_col}">{he(str(p['status']))}</td>
          <td style="color:{col}">{he(str(p['risk']))}</td>
          <td style="color:#8b949e">{he(str(p.get('size',0)))} bytes</td>
        </tr>"""
    if not dir_rows:
        dir_rows = '<tr><td colspan="4" style="color:#8b949e">No sensitive paths found</td></tr>'

    # ── Risk breakdown ────────────────────────────────────────────
    breakdown_html = ""
    for item in risk.get("breakdown", []):
        w = min(item['points'], 30) / 30 * 100
        breakdown_html += f"""
        <div style="display:flex;align-items:center;gap:12px;margin-bottom:8px;font-family:monospace;font-size:12px">
          <span style="color:#8b949e;min-width:160px">{item['module']}</span>
          <div style="flex:1;height:4px;background:#1e2d3d;border-radius:2px">
            <div style="width:{w}%;height:100%;background:{risk_col};border-radius:2px"></div>
          </div>
          <span style="color:{risk_col};min-width:36px;text-align:right">+{item['points']}</span>
          <span style="color:#8b949e;font-size:11px">{item['reason']}</span>
        </div>"""

    # ── Subdomain rows ───────────────────────────────────────────
    sub_data  = r.get("subdomains", {})
    sub_rows  = ""
    sub_title = f"SUBDOMAIN ENUMERATION — {sub_data.get('live_count',0)} live / {sub_data.get('high_risk',0)} high-risk"
    if sub_data.get("skipped"):
        sub_rows = f'<tr><td colspan="4" style="color:#8b949e">{he(sub_data.get("reason","Skipped"))}</td></tr>'
    else:
        for s in sub_data.get("subdomains", []):
            risk_col   = "#ff3355" if s["risk"] == "HIGH" else "#00ff88"
            status_col = "#00ff88" if s["status"] == "LIVE" else "#8b949e"
            http_col   = "#00ff88" if s.get("http_code") == 200 else "#ffcc00" if s.get("http_code") else "#8b949e"
            sub_rows += f"""
        <tr>
          <td style="color:#00d4ff">{he(s['subdomain'])}</td>
          <td style="color:#8b949e">{he(str(s.get('ip','---')))}</td>
          <td style="color:{http_col}">{he(str(s.get('http_code','---')))}</td>
          <td style="color:{status_col}">{he(s['status'])} &nbsp; <span style="color:{risk_col}">{he(s['risk'])}</span></td>
        </tr>"""
        if not sub_rows:
            sub_rows = '<tr><td colspan="4" style="color:#8b949e">No live subdomains found</td></tr>'

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<title>VulnProbe Report — {host}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@400;600;700&display=swap');
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{ background:#080c10; color:#c9d1d9; font-family:'Rajdhani',sans-serif; font-size:15px; padding:0; }}

  .cover {{
    background: linear-gradient(135deg, #0d1117 0%, #080c10 100%);
    border-bottom: 2px solid #00d4ff;
    padding: 60px 80px;
    min-height: 280px;
    display: flex; align-items: center; justify-content: space-between;
    position: relative; overflow: hidden;
  }}
  .cover::before {{
    content:'';
    position:absolute; inset:0;
    background-image: linear-gradient(rgba(0,212,255,0.03) 1px,transparent 1px),
                      linear-gradient(90deg,rgba(0,212,255,0.03) 1px,transparent 1px);
    background-size: 30px 30px;
  }}
  .cover-left {{ position:relative; z-index:1; }}
  .cover-tag  {{ font-family:'Share Tech Mono',monospace; font-size:11px; color:#00d4ff; letter-spacing:4px; margin-bottom:12px; opacity:0.7; }}
  .cover-title {{ font-family:'Share Tech Mono',monospace; font-size:2.8rem; color:#00d4ff; letter-spacing:6px; text-shadow:0 0 40px rgba(0,212,255,0.4); }}
  .cover-sub  {{ font-size:14px; color:#8b949e; margin-top:8px; letter-spacing:2px; font-family:'Share Tech Mono',monospace; }}
  .cover-right {{ position:relative; z-index:1; text-align:right; }}
  .cover-score {{ font-family:'Share Tech Mono',monospace; font-size:5rem; font-weight:700; color:{risk_col}; line-height:1; text-shadow:0 0 30px {risk_col}66; }}
  .cover-label {{ font-family:'Share Tech Mono',monospace; font-size:1.2rem; color:{risk_col}; letter-spacing:4px; margin-top:4px; }}

  .meta-bar {{
    background:#0d1117; border-bottom:1px solid #1e2d3d;
    padding:16px 80px; display:flex; gap:40px; flex-wrap:wrap;
  }}
  .meta-item {{ display:flex; flex-direction:column; gap:2px; }}
  .meta-key  {{ font-family:'Share Tech Mono',monospace; font-size:9px; color:#4a5568; letter-spacing:2px; }}
  .meta-val  {{ font-family:'Share Tech Mono',monospace; font-size:12px; color:#c9d1d9; }}

  .content {{ padding: 40px 80px; }}

  .section {{ margin-bottom:40px; }}
  .section-title {{
    font-family:'Share Tech Mono',monospace; font-size:11px; color:#00d4ff;
    letter-spacing:4px; margin-bottom:16px; padding-bottom:8px;
    border-bottom:1px solid #1e2d3d; display:flex; align-items:center; gap:10px;
  }}
  .section-title::before {{ content:'//'; opacity:0.5; }}

  table {{ width:100%; border-collapse:collapse; font-family:'Share Tech Mono',monospace; font-size:12px; }}
  th {{ text-align:left; color:#4a5568; font-size:10px; letter-spacing:2px; padding:0 12px 10px; }}
  td {{ padding:8px 12px; border-top:1px solid #1e2d3d; vertical-align:top; }}
  tr:hover td {{ background:#0d1117; }}

  .badge {{
    display:inline-block; font-family:'Share Tech Mono',monospace;
    font-size:10px; letter-spacing:1px; padding:3px 10px; border-radius:2px;
  }}

  .breakdown-section {{
    background:#0d1117; border:1px solid #1e2d3d; border-radius:4px; padding:24px;
    margin-bottom:40px;
  }}

  .footer {{
    border-top:1px solid #1e2d3d; padding:20px 80px;
    display:flex; justify-content:space-between; align-items:center;
    font-family:'Share Tech Mono',monospace; font-size:10px; color:#4a5568;
  }}

  @media print {{
    body {{ -webkit-print-color-adjust:exact; print-color-adjust:exact; }}
    .no-print {{ display:none; }}
  }}
</style>
</head>
<body>

<!-- COVER -->
<div class="cover">
  <div class="cover-left">
    <div class="cover-tag">SECURITY ASSESSMENT REPORT</div>
    <div class="cover-title">VULNPROBE</div>
    <div class="cover-sub">Web Vulnerability Scanner — Automated VAPT Report</div>
  </div>
  <div class="cover-right">
    <div class="cover-score">{score}</div>
    <div class="cover-label">{risk.get('emoji','')} {label}</div>
  </div>
</div>

<!-- META BAR -->
<div class="meta-bar">
  <div class="meta-item"><span class="meta-key">TARGET</span><span class="meta-val">{he(target)}</span></div>
  <div class="meta-item"><span class="meta-key">HOST</span><span class="meta-val">{he(host)}</span></div>
  <div class="meta-item"><span class="meta-key">SCAN DATE</span><span class="meta-val">{scanned}</span></div>
  <div class="meta-item"><span class="meta-key">OPEN PORTS</span><span class="meta-val">{ports_data.get('total_open',0)}</span></div>
  <div class="meta-item"><span class="meta-key">PATHS FOUND</span><span class="meta-val">{ddata.get('total_found',0)}</span></div>
  <div class="meta-item"><span class="meta-key">REPORT BY</span><span class="meta-val">Mihir Rathod — VulnProbe v2.0</span></div>
</div>

<div class="content">

  <!-- RISK BREAKDOWN -->
  <div class="section-title">RISK SCORE BREAKDOWN</div>
  <div class="breakdown-section">
    <div style="display:flex;align-items:center;gap:20px;margin-bottom:20px">
      <div style="font-family:'Share Tech Mono',monospace;font-size:3rem;color:{risk_col};text-shadow:0 0 20px {risk_col}66">{score}</div>
      <div>
        <div style="font-family:'Share Tech Mono',monospace;font-size:1.1rem;color:{risk_col};letter-spacing:3px">{risk.get('emoji','')} {label}</div>
        <div style="font-family:'Share Tech Mono',monospace;font-size:11px;color:#8b949e;margin-top:4px">Aggregate vulnerability score out of 100</div>
      </div>
    </div>
    {breakdown_html if breakdown_html else '<div style="color:#8b949e;font-family:monospace;font-size:12px">No vulnerabilities detected</div>'}
  </div>

  <!-- PORT SCAN -->
  <div class="section">
    <div class="section-title">PORT SCAN — {ports_data.get('total_open',0)} open / {ports_data.get('high_risk_count',0)} high-risk</div>
    <table>
      <tr><th>PORT</th><th>SERVICE</th><th>RISK</th><th>STATUS</th></tr>
      {port_rows}
    </table>
  </div>

  <!-- SECURITY HEADERS -->
  <div class="section">
    <div class="section-title">SECURITY HEADERS — {len(hdata.get('missing',[]))} missing / {len(hdata.get('dangerous',[]))} info leak</div>
    <table>
      <tr><th>STATUS</th><th>HEADER</th><th>SEVERITY</th><th>DESCRIPTION</th></tr>
      {header_rows}
    </table>
  </div>

  <!-- SQL INJECTION -->
  <div class="section">
    <div class="section-title">SQL INJECTION RESULTS</div>
    <table>
      <tr><th>STATUS</th><th>PARAMETER</th><th>METHOD</th><th>DETAIL</th></tr>
      {sqli_rows if sqli_rows else '<tr><td colspan="4" style="color:#8b949e">No results</td></tr>'}
    </table>
  </div>

  <!-- XSS -->
  <div class="section">
    <div class="section-title">CROSS-SITE SCRIPTING RESULTS</div>
    <table>
      <tr><th>STATUS</th><th>PARAMETER</th><th>METHOD</th><th>DETAIL</th></tr>
      {xss_rows if xss_rows else '<tr><td colspan="4" style="color:#8b949e">No results</td></tr>'}
    </table>
  </div>

  <!-- DIRECTORY ENUM -->
  <div class="section">
    <div class="section-title">DIRECTORY ENUMERATION — {ddata.get('total_found',0)} found / {ddata.get('high_risk_count',0)} high-risk</div>
    <table>
      <tr><th>PATH</th><th>STATUS</th><th>RISK</th><th>SIZE</th></tr>
      {dir_rows}
    </table>
  </div>

  <!-- SUBDOMAINS -->
  <div class="section">
    <div class="section-title">{{sub_title}}</div>
    <table>
      <tr><th>SUBDOMAIN</th><th>IP ADDRESS</th><th>HTTP</th><th>STATUS / RISK</th></tr>
      {{sub_rows}}
    </table>
  </div>

  <!-- DISCLAIMER -->
  <div style="background:#0d1117;border:1px solid #1e2d3d;border-radius:4px;padding:20px;margin-top:20px">
    <div style="font-family:'Share Tech Mono',monospace;font-size:10px;color:#4a5568;letter-spacing:2px;margin-bottom:8px">// LEGAL DISCLAIMER</div>
    <div style="font-family:'Share Tech Mono',monospace;font-size:11px;color:#8b949e;line-height:1.8">
      This report was generated by VulnProbe for authorized security testing purposes only.
      Unauthorized use of this tool against systems you do not own or have explicit permission to test
      is illegal under the IT Act 2000 (India) and Computer Fraud and Abuse Act (CFAA).
      All findings should be reported to the system owner immediately.
    </div>
  </div>

</div>

<!-- FOOTER -->
<div class="footer">
  <span>VulnProbe v2.0 — Built by Mihir Rathod</span>
  <span>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</span>
  <span>CONFIDENTIAL — Authorized Use Only</span>
</div>

</body>
</html>"""

    return html