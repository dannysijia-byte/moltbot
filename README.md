# VulnChecker

A modular website vulnerability checking tool written in Python. It scans websites for common security issues and generates detailed reports.

**Only scan websites you own or have explicit written authorization to test.**

## Features

| Module | What it checks |
|---|---|
| **SSL/TLS** | Certificate expiry, hostname mismatch, HTTPS enforcement |
| **Security Headers** | HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| **Cookies** | Secure, HttpOnly, SameSite flags |
| **CORS** | Wildcard origins, origin reflection, null origin acceptance |
| **XSS** | Reflected XSS in URL parameters and HTML forms (harmless canary probes) |
| **SQL Injection** | Error-based SQLi detection in URL parameters |
| **Info Disclosure** | Exposed .env, .git, backup files, config files, debug pages |
| **Open Redirects** | Unvalidated redirect parameters |

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Basic scan
python scan.py https://example.com

# Verbose output showing module progress
python scan.py https://example.com --verbose

# Save JSON report to file
python scan.py https://example.com -o report.json

# Custom timeout (default 10s)
python scan.py https://example.com --timeout 15

# Custom User-Agent
python scan.py https://example.com --user-agent "MyScanner/1.0"
```

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Scan completed, no critical/high findings |
| `1` | Scan interrupted or error |
| `2` | Critical or high severity findings detected |

## Project Structure

```
moltbot/
├── scan.py                          # CLI entry point
├── requirements.txt                 # Python dependencies
├── vulnchecker/
│   ├── __init__.py
│   ├── scanner.py                   # Core scanner engine
│   ├── report.py                    # Console & JSON report generation
│   └── modules/
│       ├── __init__.py
│       ├── ssl_checks.py            # SSL/TLS checks
│       ├── header_checks.py         # Security header checks
│       ├── cookie_checks.py         # Cookie flag checks
│       ├── cors_checks.py           # CORS misconfiguration checks
│       ├── xss_checks.py            # Reflected XSS detection
│       ├── sqli_checks.py           # SQL injection detection
│       ├── info_disclosure.py       # Sensitive file exposure
│       └── redirect_checks.py       # Open redirect detection
```

## Disclaimer

This tool is for **authorized security testing only**. Unauthorized scanning of websites is illegal and unethical. Always obtain proper permission before testing.
