# AutoPwn: Automated Vulnerability Assessment and Remediation Platform

AutoPwn is a single-organization, white-hat security platform. An authorized user submits a target; the platform verifies authorization, assesses the target, matches findings against a vulnerability database, scores the risk, and applies or queues remediation under role-based approval. A built-in Security Operations Center (SOC) module monitors activity, raises alerts, and can respond automatically.

> **Authorized use only.** The platform enforces target authorization (DNS ownership verification, administrator approval, and a whitelist), blocks the machine it runs on, and provides an emergency kill switch. Use it only against systems you own or have written permission to test.

## Key Features

- **Assessment pipeline:** Nmap service discovery, WhatWeb fingerprinting, Nikto web checks, enum4linux enumeration, SSL/TLS review, and web vulnerability checks.
- **Vulnerability matching and risk scoring:** curated CVE lookup, decision engine with trust scoring, attack path graph, and compliance mapping.
- **Remediation engine:** approval, rejection, and rollback workflow, with retries, timeouts, and a dry-run mode.
- **Role-based access control:** five roles with a senior/junior supervision model.
- **Authorization controls:** target request, DNS ownership verification, administrator approval, whitelist, blocklist, host guard, and kill switch.
- **SOC module:** detection engine, alert workflow with notes, response playbooks (monitor or active mode), background scheduler, and JSON/CSV reports.
- **AI-assisted SOC (Module 10):** AI triage of alerts (mock, Claude or Ollama provider), action proposals that an authorised analyst must approve (high-risk actions need the password again, and a two-factor code when enabled), rollback, a hash-chained AI audit trail, a daily budget, and respect for the kill switch.
- **Account security:** e-mail verification, password reset by e-mail, login throttling, idle session timeout, and optional TOTP two-factor authentication with recovery codes for administrators.
- **Reporting:** PDF reports (ReportLab) and a single-page web dashboard.

## Architecture

```mermaid
flowchart TD
    UI[Web Dashboard] --> API[Flask API with RBAC]
    API --> AUTH[Authorization: DNS verification, approval, whitelist, host guard, kill switch]
    AUTH --> SCAN[Assessment pipeline: Nmap, WhatWeb, Nikto, enum4linux, SSL, web checks]
    SCAN --> MATCH[Vulnerability matching]
    MATCH --> RISK[Risk scoring, attack path, compliance mapping]
    RISK --> REM[Remediation engine: approve, reject, rollback]
    REM --> DB[(SQLite database)]
    RISK --> DB
    DB --> SOC[SOC: detection, alerts, playbooks, scheduler]
    SOC --> MAIL[E-mail notifications]
    DB --> REP[Reports: PDF, JSON, CSV]
```

## Technology Stack

| Layer | Technology |
|---|---|
| Backend | Python 3.14, Flask |
| Database | SQLite |
| Scanning tools | Nmap, Nikto, WhatWeb, enum4linux |
| Remediation transport | SSH (Paramiko) |
| Authentication | Werkzeug password hashing, PyOTP (TOTP) |
| Reporting | ReportLab, Matplotlib |
| Frontend | HTML, CSS, vanilla JavaScript (single page) |

## Project Structure

| Path | Purpose |
|---|---|
| `app.py` | Application entry point and core routes |
| `auth_system.py`, `two_factor.py`, `rbac.py` | Login, password flows, two-factor authentication, role checks |
| `authorization_requests.py`, `whitelist_service.py`, `host_guard.py` | Target authorization workflow and safeguards |
| `admin_panel.py`, `dashboard_api.py` | Administration and dashboard endpoints |
| `scanner/` | Scanning modules and the recon pipeline |
| `risk_engine.py`, `decision_engine.py`, `attack_path_engine.py`, `compliance_mapping.py`, `anomaly_engine.py` | Risk scoring and analysis |
| `remediation_engine.py`, `fix_library.py` | Remediation logic and fix catalogue |
| `soc_engine.py`, `soc_api.py`, `soc_response.py`, `soc_scheduler.py` | SOC detection, alerts, playbooks, scheduler |
| `ai_*.py` | AI-assisted SOC: settings, providers, triage, approved actions, audit chain and API |
| `notifier.py` | E-mail notifications with console fallback |
| `report_generator.py` | PDF report generation |
| `security_config.py`, `config.py`, `log_mask.py`, `rate_limiter.py` | Security settings, configuration, log masking, rate limiting |
| `templates/index.html` | Single-page dashboard |
| `database/`, `instance/` | Database and generated secret key (never share these) |
| `report_charts.py`, `chart_data.py` | Chart rendering and chart data for the executive and technical PDF reports (severity, remediation, trend, web findings and roadmap charts) |
| `test_*.py`, `run_tests.sh`, `audit_routes.py` | Regression suites and route audit |
| `setup.py`, `schema.sql` | First-run setup: database schema and first administrator account |
| `api_catalog.py` | Builds the endpoint catalogue served at `/api/docs` |
| `reset_admin_password.py`, `reset_two_factor.py` | Administrator recovery tools |

## Installation

Prerequisites: Linux (developed on Kali Linux), Python 3.10 or newer (tested on 3.14), and the external tools Nmap, Nikto, WhatWeb, and enum4linux.

```bash
sudo apt install nmap nikto whatweb enum4linux
pip3 install -r requirements.txt --break-system-packages
```

## First Run

```bash
python3 setup.py     # creates the database and the first administrator account
python3 app.py       # starts the server
```

Open `http://127.0.0.1:5000/dashboard` and sign in with the administrator account. A session secret key is generated automatically at `instance/secret_key` on first start; keep that file private.

## Configuration

All settings are environment variables. Defaults are safe for a local laboratory.

| Variable | Default | Purpose |
|---|---|---|
| `AUTOPWN_SECRET_KEY` | generated file | Session signing key (minimum 32 characters) |
| `AUTOPWN_HOST` | `127.0.0.1` | Bind address (port 5000) |
| `AUTOPWN_DEBUG` | `0` | Flask debug mode; keep off outside development |
| `AUTOPWN_COOKIE_SECURE` | `0` | Set to `1` when served over HTTPS |
| `AUTOPWN_IDLE_TIMEOUT` | `1800` | Idle session timeout in seconds |
| `AUTOPWN_CORS_ORIGINS` | empty | Comma-separated trusted origins; CORS is off when empty |
| `AUTOPWN_BASE_URL` | unset | Public base URL used in e-mailed links |
| `AUTOPWN_LOGIN_FAIL_MAX` / `AUTOPWN_LOGIN_FAIL_WINDOW` | `10` / `900` | Failed-login throttle (attempts / seconds) |
| `AUTOPWN_RESET_RATE_MAX` / `AUTOPWN_RESET_RATE_WINDOW` | `5` / `3600` | Password-reset request limit |
| `AUTOPWN_API_KEY` | unset | Key for programmatic API access; unset or default values are rejected |
| `AUTOPWN_TARGET_SSH_USER` / `AUTOPWN_TARGET_SSH_PASS` | `msfadmin` / `msfadmin` | Laboratory defaults for the target; always override outside a lab |
| `AUTOPWN_FIX_TIMEOUT` / `AUTOPWN_FIX_RETRIES` | `300` / `2` | Remediation timeout (seconds) and retry count |
| `AUTOPWN_DRY_RUN` | `0` | Set to `1` to simulate remediation without changing the target |
| `AUTOPWN_APPROVAL_WEBHOOK` | unset | Optional approval webhook used by the remediation engine |
| `AUTOPWN_WEBHOOK_URL` / `AUTOPWN_EMAIL_TO` | empty | Optional alert webhook and recipient used by reporting modules |
| `AUTOPWN_PROXY` | empty | Optional proxy for Nikto scans |
| `AUTOPWN_ALLOW_SELF_TARGET` | unset | Set to `1` only for a deliberate self-test; disables the host guard |
| `AUTOPWN_SOC_SCHEDULER` | `1` | Set to `0` to switch off the background SOC loop |
| `AUTOPWN_SOC_INTERVAL_SECONDS` | `300` | SOC scan interval (allowed range 30 to 86400) |
| `AUTOPWN_ANTHROPIC_API_KEY` | (empty) | API key for the Claude provider of the AI-assisted SOC. Read from the environment only, never stored in the database |
| `AUTOPWN_DB_PATH` | project database | Optional database path override for the remediation engine |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS` | empty, `587` | Mail server; without `SMTP_HOST`, messages are printed to the console |
| `AUTOPWN_MAIL_FROM` / `AUTOPWN_SMTP_STARTTLS` | `SMTP_USER` / `1` | Sender address and STARTTLS switch (port 465 uses implicit TLS) |

## Roles and Permissions

| Role | Description |
|---|---|
| `admin` | Full control: users, approvals, kill switch, audit log, two-factor settings |
| `senior_offensive` | Senior assessment role; supervises junior offensive accounts |
| `junior_offensive` | Runs assessments under a senior offensive supervisor |
| `senior_defensive` | Senior remediation and SOC role; decides SOC alerts and supervises junior defensive accounts |
| `junior_defensive` | Remediation and monitoring work under a senior defensive supervisor |

Junior accounts must have a supervisor of the matching team; senior accounts cannot have one.

## Authorization Workflow

1. A user submits a target authorization request.
2. Ownership is proven through DNS verification.
3. An administrator approves or rejects the request.
4. Approved targets are whitelisted; blocklisted domains can never be authorized.
5. The host guard refuses the platform's own address, and the kill switch can halt activity at any time.

## Usage

1. Sign in at `/dashboard` (administrators complete the two-factor step when enabled).
2. Request authorization for a target and wait for approval.
3. Start a scan on the authorized target and follow the pipeline status.
4. Review findings, risk scores, and the attack path graph.
5. Approve, reject, or roll back remediation actions. Use `AUTOPWN_DRY_RUN=1` for the first trial.
6. Use the SOC tab for alerts, response mode, and exportable reports.

## API Reference

All routes require authentication except the public ones (login, verification, and password reset). A live catalogue of all endpoints is served at `/api/docs`.

| Area | Endpoints |
|---|---|
| Authentication | `POST /api/login`, `POST /api/login/2fa`, `POST /api/logout`, `GET /api/me`, `POST /api/forgot-password`, `GET and POST /api/reset-password/<token>`, `POST /api/change-password`, `GET /api/verify-email/<token>` |
| Two-factor (admin) | `GET /api/admin/2fa/status`, `POST /api/admin/2fa/setup`, `/enable`, `/disable`, `/recovery-codes` |
| Targets and authorization | `POST /api/targets/request`, `GET /api/targets`, `GET /api/targets/<id>`, `GET /api/targets/<id>/verify-dns`, `GET and POST /api/whitelist`, `DELETE /api/whitelist/<id>` |
| Scans and pipeline | `POST /api/scan`, `POST /api/pipeline/start`, `GET /api/pipeline/status/<job_id>`, `GET /api/scans`, `GET and DELETE /api/scans/<id>` |
| Remediation | `POST /api/remediate`, `POST /api/remediation/approve/<id>`, `/reject/<id>`, `/rollback/<id>`, `GET /api/remediation/summary/<scan_id>`, `GET /api/remediation/log` |
| Risk and reports | `GET /api/risk/<scan_id>`, `GET /api/attack-path/<scan_id>`, `GET /api/report/<scan_id>` |
| SOC | `GET /api/soc/alerts`, `GET and PATCH /api/soc/alerts/<id>`, `POST /api/soc/alerts/<id>/notes`, `GET /api/soc/summary`, `GET and POST /api/soc/response`, `GET /api/soc/report`, `GET /api/soc/report.csv` |
| AI | `GET /api/ai/status`, `GET /api/ai/actions`, `GET /api/ai/actions/<id>`, `POST /api/ai/actions/<id>/approve`, `POST /api/ai/actions/<id>/reject`, `POST /api/ai/actions/<id>/rollback`, `POST /api/ai/analyze/<alert_id>`, `GET /api/ai/alerts/<alert_id>`, `GET /api/ai/verdicts`, `GET /api/ai/audit`, `GET and POST /api/ai/config` |
| Administration | `GET /api/admin/users`, `POST /api/admin/create-user`, user suspend, ban, and reactivate actions, authorization queue approve and reject, `POST /api/admin/killswitch/activate`, `/deactivate`, `GET /api/admin/killswitch/status`, `GET /api/admin/audit-log` |
| Health | `GET /api/health`, `GET /api/metrics` |

## Web Vulnerability Scanner Coverage (OWASP Top 10:2025)

The web vulnerability scanner (`scanner/webvuln_scan.py`) maps every finding to a CWE identifier, an OWASP Top 10:2025 category and a MITRE ATT&CK technique.

| OWASP 2025 category | Checks |
|---|---|
| A01 Broken Access Control | IDOR/BOLA, broken function-level authorization, mass assignment, HTTP verb tampering, SSRF, open redirect, path traversal |
| A02 Security Misconfiguration | Security headers, CORS, cookie flags, debug interfaces, directory listing, HTTP TRACE, permissive cross-domain policy, default server pages |
| A03 Software Supply Chain Failures | Outdated JavaScript libraries and server software, exposed dependency manifests, CMS and PHP version fingerprinting |
| A04 Cryptographic Failures | TLS certificate and protocol checks, HSTS, mixed content, session token strength, exposed key material |
| A05 Injection | SQL, NoSQL, command, template, LDAP, XPath, XXE, CRLF and host header injection, reflected XSS |
| A07 Authentication Failures | Weak JWT signing secrets, default credentials, user enumeration, missing brute-force protection, session fixation |
| A08 Software or Data Integrity Failures | Missing Subresource Integrity, serialized objects in cookies and form fields, unsigned client-side privilege data, exposed CI/CD pipeline files |
| A10 Mishandling of Exceptional Conditions | Verbose error disclosure, framework debug mode, unhandled exceptions |

Documented scope limits:

- **A06 Insecure Design and A09 Security Logging and Alerting Failures** are not covered. Both describe design and operational properties that cannot be established reliably from outside the application, and a heuristic would produce false positives.
- Findings in the deserialization and client-side trust checks report the signature that was observed. The scanner does not send an exploit, so these are indicators and not confirmed vulnerabilities.
- Blind (out-of-band) SSRF requires an internet-reachable collaborator server, which the scanner does not operate.

## Testing

```bash
bash run_tests.sh
```

The script runs a route audit (every non-public route must reject anonymous access) and 86 regression suites with 3250 checks covering access control, risk scoring, the SOC module, notifications, password reset, log masking, two-factor authentication, and the web vulnerability scanner checks mapped to OWASP Top 10:2025.


The platform was verified end-to-end against a live OWASP Juice Shop target (scan #7782): 37 raw web findings across 12 distinct finding types were detected, and the executive and technical PDF reports were regenerated with charts reflecting the merged CVE and web-finding data.

## Administrator Recovery

```bash
python3 reset_admin_password.py          # prompts for a new password (12+ characters, letters and digits)
python3 reset_two_factor.py <e-mail>     # switches off two-factor authentication for one account
```

## Security Notes

- Secrets are read from the environment or a private file; none are stored in source code.
- Run behind an HTTPS reverse proxy for any real deployment and set `AUTOPWN_COOKIE_SECURE=1`.
- Run the platform as a single process, because the SOC scheduler must not be duplicated.
- Never share `instance/` or `database/`; they contain the session key and user data.

## Disclaimer

This project was developed for educational and research purposes and tested only in an isolated laboratory against Metasploitable2. Do not use it against systems without explicit written authorization.

## License

Released under the [MIT License](LICENSE).
