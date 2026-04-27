# LeakRadar — Sensitive File Scanner

Scans websites for accidentally exposed credentials, backups, config files, and secrets left in public directories.

## Run

```bash
cd leakradar
python -m uvicorn main:app --reload --port 8000
```

Open **http://localhost:8000**

## Install dependencies (first time only)

```bash
pip install -r requirements.txt
```

## What it checks

| Category | Examples |
|---|---|
| Credentials & Secrets | `.env`, `claves.txt`, `passwords.txt`, `tokens.txt` |
| Configuration Files | `wp-config.php.bak`, `config.yml`, `database.yml` |
| Backup & Archives | `backup.zip`, `public_html.zip`, `respaldo.zip` |
| Database Exports | `dump.sql`, `database.sql`, `db.sqlite` |
| Version Control | `.git/HEAD`, `.git/config`, `.svn/entries` |
| Private Keys | `id_rsa`, `server.key`, `private.pem` |
| Log Files | `error.log`, `debug.log`, `laravel.log` |
| Dev & DevOps | `phpinfo.php`, `docker-compose.yml`, `.bash_history` |

**125 paths total** across 8 categories, including Spanish-language variants.

## Features

- Real-time results via SSE (files appear as found)
- False positive detection via server fingerprinting
- Severity badges: Critical / High / Medium / Low
- Expandable rows with content preview
- Export to JSON and CSV

## Stack

Python 3.10+ · FastAPI · httpx · Alpine.js · Tailwind CSS
