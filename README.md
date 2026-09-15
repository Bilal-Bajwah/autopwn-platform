# 🛡️ AutoPwn Risk Platform

An automated penetration-testing and risk-reporting platform for **authorized lab environments**. It chains reconnaissance, CVE matching, exploitation (via Metasploit RPC), and dual-audience PDF reporting behind a single web dashboard.

> ⚠️ **For authorized testing only.** This tool enforces IP whitelisting and explicit authorization confirmation before running any scan or exploit. Use only against systems you own or have explicit written permission to test.

---

## Features

- 🔍 **Automated Recon** — Nmap-based port/service/version discovery
- 🧩 **CVE Matching** — maps discovered services against a curated vulnerability lookup table
- 💥 **Automated Exploitation** — drives Metasploit via RPC to attempt matched exploits and capture proof of access
- 📄 **Dual Reporting** — generates a Technical PDF (raw findings, CVEs, proof output) and an Executive PDF (plain-language risk summary with color-coded severity)
- 🌐 **Live Web Dashboard** — single-page UI with real-time pipeline progress and one-click report downloads
- 🔒 **Authorization & Scope Control** — nothing runs unless the target IP is whitelisted and the user explicitly confirms authorization

---

## Architecture

```mermaid
flowchart TD
    A[Web Dashboard] -->|POST /api/pipeline/start| B[Authorization Check]
    B -->|Rejected| Z[403 Error]
    B -->|Approved| C[Background Thread]
    C --> D[Recon Engine - Nmap]
    D --> E[Vulnerability Matching - CVE Lookup]
    E --> F[Exploitation Engine - Metasploit RPC]
    F --> G[(SQLite Database)]
    G --> H[Report Generator - ReportLab]
    H --> I[Technical PDF]
    H --> J[Executive PDF]
    A -->|GET /api/pipeline/status| C
    A -->|GET /api/report/scan_id| H
```

---

## Tech Stack

| Layer | Technology |
|---|---|
| Backend | Python, Flask |
| Exploitation | Metasploit Framework (RPC via pymetasploit3) |
| Recon | Nmap |
| Database | SQLite |
| Reporting | ReportLab (PDF generation) |
| Frontend | HTML, CSS, vanilla JavaScript |

---

## Project Structure
---

## Setup & Installation

### Prerequisites
- Kali Linux (or any Linux distro with Metasploit Framework installed)
- Python 3.10+
- Nmap
- PostgreSQL (required by Metasploit)

### Steps

```bash
# 1. Clone the repository
git clone https://github.com/<your-username>/autopwn-platform.git
cd autopwn-platform

# 2. Install Python dependencies
pip3 install -r requirements.txt --break-system-packages

# 3. Start Metasploit's RPC service
sudo systemctl start postgresql
sudo msfdb start
msfrpcd -P autopwn123 -S -a 127.0.0.1

# 4. Run the app
python3 app.py
```

Open your browser at: `http://127.0.0.1:5000/dashboard`

### Whitelisting a target

Before scanning, add your lab's IP range to the whitelist:

```bash
sqlite3 database/autopwn.db
INSERT INTO whitelisted_targets (ip_or_cidr, added_at, note)
VALUES ('192.168.X.0/24', datetime('now'), 'My lab range');
.quit
```

---

## Usage

1. Open `/dashboard`
2. Enter the target IP
3. Confirm authorization (required — the platform refuses to run without it)
4. Watch live pipeline progress (Recon → Exploitation → Complete)
5. Download the Technical or Executive PDF report

---

## Disclaimer

This project was built for educational purposes as part of a cybersecurity learning path, tested exclusively against **Metasploitable2** in an isolated lab environment. It is not intended for use against systems without explicit authorization.

---

## License

Licensed under the [MIT License](LICENSE).
