# PhishGuard Backend

Express + Node.js (`node:sqlite`) API for **PhishGuard** — an explainable phishing URL detection & threat intelligence platform. It warns users with weighted heuristic indicators and never opens or renders submitted URLs.

## Stack
- Node.js ESM + Express 4 (`cors`, `helmet` CSP, `cookie-parser`, `express-rate-limit`)
- SQLite (`node:sqlite`, WAL mode + `busy_timeout=5000`)
- Optional Redis (`ioredis`) with automatic in-memory TTL fallback
- Python 3 stdlib scripts (`import_csv.py`, `evaluate.py`) for synthetic reference data

## Security & Privacy Highlights
- **Verified-email-only OAuth linking:** Google requires `email_verified === true`; GitHub only links accounts with a verified email (never unverified `emails[0]`).
- **Sensitive URL masking:** `src/security/privacy.js` redacts `user:pass@`, email addresses, and sensitive query parameters (`token`, `password`, `api_key`, `secret`, `auth`, `session`, etc.) before saving, caching, reporting, or sending to external services.
- **SSRF & DNS rebinding protection:** `src/security/ssrf.js` blocks private, loopback, metadata, non-canonical IPv4, and hex IPv4-mapped IPv6 hosts. `inspectRedirectSafely()` pins outgoing `http`/`https` HEAD sockets strictly to the already-validated public IP (with `Host` header + TLS SNI).
- **No `bcryptjs` dependency:** Password auth was replaced by passwordless Google & GitHub OAuth 2.0.

## Setup
```bash
cp .env.example .env
npm install
```

### Environment Variables (`backend/.env`)
| Variable | Purpose |
|---|---|
| `PORT` | API port (default `3001`) |
| `BACKEND_URL` | Public/local backend URL for OAuth callbacks |
| `FRONTEND_URL` | Allowed CORS/CSRF origin (default `http://localhost:4173`) |
| `REDIS_URL` | Optional Redis connection URL (leave empty for in-memory fallback) |
| `REDIS_NAMESPACE` | Optional cache key prefix (default `phishguard`) |
| `DB_PATH` | Optional SQLite path override (used for isolated tests) |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | Google OAuth 2.0 credentials |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | GitHub OAuth 2.0 credentials |
| `VIRUSTOTAL_API_KEY` / `ABUSEIPDB_API_KEY` / `SAFE_BROWSING_API_KEY` / `IPINFO_TOKEN` | Optional external threat intel keys |

## Run & Test
```bash
npm start   # starts API on http://localhost:3001
npm run dev # watch mode
npm test    # runs 26/26 unit, regression & API integration tests
```

## API Endpoints
- `GET /api/health` — service health, Redis & reference DB flags
- `GET /api/auth/providers`, `/google`, `/google/callback`, `/github`, `/github/callback`, `/me`, `POST /api/auth/logout`
- `POST /api/scan` — lexical + SSRF-safe DNS/IP/intel scan with masking (rate limited: 30 req/min)
- `GET /api/scans?limit=&page=` & `GET /api/scans/:id` — paginated user-scoped scan history
- `GET /api/dashboard`, `/api/ip-intel`, `/api/timeline`, `/api/timeline/:domain`, `/api/activity`, `/api/events` (SSE)
- `GET /api/reference` — read-only synthetic reference examples
- `GET /api/settings`, `PUT /api/settings` — API keys & timeout settings

## Dataset Source (Synthetic)
Place `synthetic_phishing_url_dataset_900.csv` (900 synthetic rows: reserved test domains and documentation IPs) in `python/data/`, then run:
```bash
python python/import_csv.py
python python/evaluate.py --seed 42
```
Reference rows are never counted in user statistics and never used as a blocklist.

## Limitations
- Risk score is a heuristic assessment (0–100 across `Safe`, `Low`, `Medium`, `High`, `Critical`), not a guaranteed verdict.
- Without external API keys, threat intelligence feeds report `"not checked"` with confidence `"Not applicable"`, never `"clean"`.
- Suspicious URLs are never rendered or opened in a browser.
