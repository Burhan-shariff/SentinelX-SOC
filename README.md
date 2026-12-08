# SentinelX — Security Operations & Threat Intelligence Platform

A local-first SOC-style learning project using Python, Flask, SQLite, HTML, CSS and JavaScript.

## Features
- CSRF protection on every form, login lockout (5 failures / 5 min), security headers and a Content-Security-Policy.
- Threshold-based detection: 5+ failed logins from one source within 10 minutes raise a single High alert.
- Windows imports keep the original event time and skip events that were already imported.
- First-run administrator setup; no hard-coded default credentials.
- Password hashing and role-based access: admin, analyst, viewer.
- Read-only Windows System Event Log import through PowerShell.
- Safe synthetic event scenarios (no real attacks or network scanning).
- Explainable starter detection rules, alerts and incident workflow.
- Dashboard metrics, event explorer, audit log table and JSON summary endpoint.

## Requirements
Windows 10/11 for Windows event collection; Python 3.10+; Git optional.

## Run on Windows PowerShell
```powershell
cd path\to\SentinelX-SOC
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000. On first run create your administrator account at `/setup`.

If activation is blocked, use Command Prompt:
```cmd
.venv\Scripts\activate.bat
```

## Tests
```powershell
pip install -r requirements-dev.txt
python -m pytest -q
```

## Roadmap
- Disable/delete users and password change
- Alert status updates and incident notes
- Export reports to CSV/PDF
- More detection rules (rule file instead of code)

## Roles
- Admin: all pages, account creation, log import, simulation and incident workflow.
- Analyst: read/investigate events, import logs, simulate events and manage incidents.
- Viewer: read-only dashboards, events, alerts, incidents and reports.

## Real logs and simulations
The collector reads the local Windows **System** event log. It does not modify logs, inspect other computers or capture packet contents. Access may vary by Windows permissions. Simulator entries are synthetic and use reserved documentation/test IP ranges.

## Safety
This is an educational local development application, not a production SIEM. The Flask server binds to 127.0.0.1 only. Do not expose it publicly. A random session key is generated into `.secret_key` on first run (git-ignored); set `SENTINELX_SECRET` to override it. Login throttling is in-memory and resets on restart. Add HTTPS, persistent rate limiting, backups and a security review before any production use.

## GitHub
```powershell
git init
git add .
git commit -m "Initial SentinelX SOC platform"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/SentinelX-SOC.git
git push -u origin main
```
Do not commit credentials, `.env`, database files or sensitive real logs.
