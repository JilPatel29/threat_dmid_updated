# Threat Intelligence Platform

Enterprise-grade threat intelligence platform with real-time API integration, risk scoring, MITRE ATT&CK mapping, and automated alerting.

## Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Configure Environment
```bash
cp .env.example .env
# Edit .env and fill in your API keys and settings
```

### 3. Generate Security Keys
```bash
# Generate FLASK_SECRET_KEY
python -c "import secrets; print(secrets.token_hex(32))"

# Generate API_KEY (used to authenticate /api/* requests)
python -c "import secrets; print(secrets.token_urlsafe(32))"
```
Paste these values into your `.env` file.

### 4. Run the Application
```bash
python app.py
```

### 5. Access Dashboard
```
http://127.0.0.1:5000
```

---

## Configuration (`.env`)

| Variable | Description | Required |
|---|---|---|
| `VIRUSTOTAL_API_KEY` | VirusTotal API key | Yes |
| `ABUSEIPDB_API_KEY` | AbuseIPDB API key | Yes |
| `ALIENVAULT_OTX_KEY` | AlienVault OTX key | Yes |
| `FLASK_SECRET_KEY` | Random secret for Flask sessions | Yes |
| `API_KEY` | Key for authenticating `/api/*` endpoints | Recommended |
| `FLASK_HOST` | Bind address (default: `127.0.0.1`) | No |
| `FLASK_PORT` | Port (default: `5000`) | No |
| `FLASK_DEBUG` | Enable debug mode (default: `false`) | No |
| `GMAIL_SENDER_EMAIL` | Gmail address for email alerts | Optional |
| `GMAIL_APP_PASSWORD` | Gmail App Password (16 chars) | Optional |
| `ALERT_RECIPIENT_EMAIL` | Where to send email alerts | Optional |
| `DVWA_USERNAME` | DVWA login username | Optional |
| `DVWA_PASSWORD` | DVWA login password | Optional |

---

## API Authentication

When `API_KEY` is set in `.env`, all `/api/*` endpoints require the header:

```
X-API-Key: your_api_key_here
```

Example:
```bash
curl -H "X-API-Key: your_key" http://127.0.0.1:5000/api/stats
```

If `API_KEY` is empty, authentication is disabled (development only).

---

## API Endpoints

All endpoints require the `X-API-Key` header when `API_KEY` is configured.

### Statistics
| Method | Path | Description |
|---|---|---|
| GET | `/api/stats` | Overall stats |
| GET | `/api/risk-distribution` | Risk level distribution |
| GET | `/api/type-distribution` | Indicator type breakdown |

### Threat Indicators (paginated)
| Method | Path | Description |
|---|---|---|
| GET | `/api/indicators/all?page=1&size=100` | All indicators |
| GET | `/api/indicators/high-risk?page=1&size=100` | High-risk only |

### MITRE ATT&CK
| Method | Path | Description |
|---|---|---|
| GET | `/api/mitre/techniques` | Detected techniques |

### Log Correlations
| Method | Path | Description |
|---|---|---|
| GET | `/api/log-matches?page=1&size=100` | Correlated log entries |
| POST | `/api/upload-logs` | Upload log content |

### Reports
| Method | Path | Description |
|---|---|---|
| GET | `/api/reports/summary` | Executive summary |
| GET | `/api/generate-pdf-report` | Download PDF report |

### Ingest
| Method | Path | Body |
|---|---|---|
| POST | `/api/ingest/ip` | `{"ip_addresses": ["1.2.3.4"]}` |
| POST | `/api/ingest/domain` | `{"domains": ["evil.com"]}` |
| POST | `/api/ingest/hash` | `{"hashes": ["abc123..."]}` |
| POST | `/api/ingest/url` | `{"urls": ["http://bad.com"]}` |

### Alerts
| Method | Path | Description |
|---|---|---|
| GET | `/api/alerts` | List all alerts |
| GET | `/api/alerts/stats` | Alert statistics |
| POST | `/api/alerts/acknowledge/<id>` | Acknowledge one alert |
| POST | `/api/alerts/acknowledge-all` | Acknowledge all alerts |

### Continuous Ingestion
| Method | Path | Description |
|---|---|---|
| POST | `/api/ingestion/start` | Start auto-scan loop |
| POST | `/api/ingestion/stop` | Stop auto-scan loop |
| GET | `/api/ingestion/status` | Check loop status |

### Utility
| Method | Path | Description |
|---|---|---|
| GET | `/api/health` | Health check (no auth) |
| POST | `/api/refresh` | Re-correlate logs |

---

## Running Automation Separately

```bash
python run_automation.py
```

This runs scheduled tasks in a background process:
- DVWA scan every 4 hours
- Alert check every 15 minutes
- Daily PDF report at 08:00

---

## Verify API Keys

```bash
python test_api_keys.py
```

---

## DVWA Integration (Optional)

Start the DVWA container:
```bash
docker-compose up -d
```
Then configure `DVWA_URL`, `DVWA_USERNAME`, and `DVWA_PASSWORD` in `.env`.

---

## Reset Database

```bash
rm data/threat_intel.db
python app.py
```

---

## Security Notes

- Never commit `.env` to version control — it is in `.gitignore`
- Set `FLASK_DEBUG=false` in production
- Set `FLASK_HOST=127.0.0.1` unless you need external access (and add a proper reverse proxy)
- Rotate your `API_KEY` regularly
- Gmail App Passwords should be created per-application in Google Account settings
