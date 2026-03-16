# VulnProbe — Web Vulnerability Scanner

> Automated Web Vulnerability Assessment & Penetration Testing Platform
> Built by **Mihir Rathod** | M.Tech Cyber Security, Indus University

![Python](https://img.shields.io/badge/Python-3.x-blue)
![Flask](https://img.shields.io/badge/Flask-3.0-green)
![License](https://img.shields.io/badge/License-MIT-yellow)
![Author](https://img.shields.io/badge/Author-Mihir%20Rathod-red)

---

## 🔥 Features

| Module | What it detects |
|--------|----------------|
| 🔍 Port Scanner | Open ports, risky services — MySQL, Redis, MongoDB, SMB |
| 💉 SQL Injection | Error-based + Blind + Time-based + POST forms |
| 🎯 XSS Scanner | Reflected + POST forms + DOM-based hints |
| 🛡️ Security Headers | Missing CSP, HSTS, X-Frame-Options + SSL/TLS check |
| 📁 Directory Enum | Exposed /admin, /.env, /.git, /backup — 40+ paths |
| 🌐 Subdomain Enum | Live subdomains via DNS brute force — 100+ wordlist |
| ⚡ CVE Intelligence | Real CVE database — matches services to known exploits |
| 📊 Risk Score | Aggregated 0–100 threat score with full breakdown |
| 🔐 Auth System | Auto-login + Manual cookie for protected pages |
| 📄 PDF Reports | Professional dark-theme pentest reports |

---

## 🚀 Setup

```bash
git clone https://github.com/Mihirrathod07/VulnProbe
cd VulnProbe
pip install -r requirements.txt
python app.py
```

Open browser: `http://localhost:5000`

---

## 📖 Usage

1. Enter target URL — `https://target.com` or `http://site.com/page?id=1`
2. Optional — Add auth credentials for login protected pages
3. Click **INITIATE SCAN**
4. Watch live progress across all 8 modules
5. Review findings with CRITICAL/HIGH/MEDIUM/LOW ratings
6. Export as PDF / HTML / JSON / TXT report

---

## 🧪 Test Targets (Legal & Safe)

```
http://testfire.net                          ← XSS + Headers
http://demo.testfire.net                     ← Subdomains
http://zero.webappsecurity.com               ← Headers
http://localhost/dvwa/vuln/sqli/?id=1        ← SQLi (local DVWA)
```

---

## 📁 Project Structure

```
VulnProbe/
├── app.py                        ← Flask backend + API routes
├── Procfile                      ← Render deployment
├── requirements.txt              ← Dependencies
├── scanner/
│   ├── port_scanner.py           ← TCP + HackerTarget API
│   ├── sqli_scanner.py           ← SQL injection tester
│   ├── xss_scanner.py            ← XSS payload injector
│   ├── header_checker.py         ← Security headers + SSL
│   ├── dir_scanner.py            ← Directory enumeration
│   ├── subdomain_scanner.py      ← DNS brute force
│   ├── cve_scanner.py            ← CVE intelligence
│   ├── risk_score.py             ← Risk calculator
│   └── report_gen.py             ← PDF/HTML report generator
├── static/
│   └── favicon.svg
└── templates/
    └── index.html                ← Cyber Warfare Console UI
```

---

## ⚙️ Tech Stack

`Python 3.x` · `Flask` · `Requests` · `BeautifulSoup4` · `Socket` · `Threading` · `Gunicorn`

---

## ⚠️ Legal Disclaimer

> This tool is for **authorized security testing and educational purposes only.**
> Only test systems you own or have **explicit written permission** to test.
> Unauthorized use is illegal under the **IT Act 2000 (India)** and **CFAA (USA)**.
> The author is not responsible for any misuse of this tool.

---

## 👨‍💻 Author

**Mihir Rathod**
M.Tech Cyber Security — Indus University
- 🌐 Portfolio: [mihirrathod.onrender.com](https://mihirrathod.onrender.com)
- 💻 GitHub: [github.com/Mihirrathod07](https://github.com/Mihirrathod07)
- 📧 Email: mihir8716@gmail.com

---

© 2026 Mihir Rathod — All Rights Reserved

*Made with passion for cybersecurity research 🔐*