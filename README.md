# VulnProbe — Web Vulnerability Scanner

> Automated Web Vulnerability Assessment Toolkit  
> Built by **Mihir Rathod** | M.Tech Cyber Security, Indus University

---

## Features

| Module | What it detects |
|--------|----------------|
| Port Scanner | Open ports, risky services (MySQL, Redis, MongoDB exposed) |
| SQL Injection | Error-based SQLi via parameter fuzzing |
| XSS Scanner | Reflected XSS via payload injection |
| Security Headers | Missing CSP, HSTS, X-Frame-Options, etc. |
| Directory Enum | Exposed /admin, /.env, /backup, /.git, etc. |
| Risk Score | Aggregated 0–100 threat score with breakdown |

---

## Setup

```bash
git clone https://github.com/Mihirrathod07/VulnProbe
cd VulnProbe
pip install -r requirements.txt
python app.py
```

Open browser: `http://localhost:5000`

---

## Usage

1. Enter target URL: `https://testsite.com` or `http://testsite.com/page?id=1`
2. Click **INITIATE SCAN**
3. Watch live progress across all modules
4. Review findings with severity ratings
5. Export as JSON or TXT report

---

## Project Structure

```
VulnProbe/
├── app.py                    ← Flask backend + API routes
├── scanner/
│   ├── port_scanner.py       ← TCP port scanner (threaded)
│   ├── sqli_scanner.py       ← SQL injection tester
│   ├── xss_scanner.py        ← XSS payload injector
│   ├── header_checker.py     ← Security headers + SSL check
│   ├── dir_scanner.py        ← Directory enumeration
│   └── risk_score.py         ← Aggregate risk calculator
├── templates/
│   └── index.html            ← Dark terminal UI
└── requirements.txt
```

---

## Legal Disclaimer

> This tool is for **authorized security testing and educational purposes only**.  
> Only test systems you own or have **explicit written permission** to test.  
> Unauthorized use is illegal under the Computer Fraud and Abuse Act (CFAA) and IT Act 2000 (India).

---

## Tech Stack

`Python 3.x` · `Flask` · `Requests` · `BeautifulSoup4` · `Socket` · `Threading`

---

*Made with passion for cybersecurity research 🔐*
