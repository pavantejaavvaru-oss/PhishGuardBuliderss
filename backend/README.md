# PhishGuard Backend

Express + Node.js (`node:sqlite`) API for PhishGuard — Cybersecurity Threat Intelligence & Explainable Phishing Detection Platform.

## Structure
- `src/index.js` — Express server, CORS, cookie sessions, rate limiting, SSE (`/api/events`), API routes
- `src/db/database.js` — Main SQLite database (`data/phishguard.db`: `users`, `sessions`, `scans`, `scan_indicators`, `domain_observations`, `settings`)
- `src/db/user.repository.js` — User and session queries
- `src/db/reference.db.js` — Read-only SQLite reader for `data/reference.sqlite`
- `src/middleware/auth.middleware.js` — HttpOnly `pg_session` cookie authentication
- `src/routes/auth.routes.js` — `/api/auth/register`, `/login`, `/logout`, `/me`
- `src/routes/reference.routes.js` — `/api/reference` (search, filter, paginate synthetic examples)
- `src/security/ssrf.js` — SSRF & private/reserved IP protection
- `src/services/` — DNS lookup, IP intel, threat intel feeds, 5-band lexical + explainable detector, relationship graph, timeline, cache (Redis with in-memory fallback), reference matcher
- `python/import_csv.py` — Validates and idempotently imports CSV into `data/reference.sqlite`
- `python/evaluate.py` — Offline evaluation of reference URLs against the Node scorer
- `python/data/` — Place `synthetic_phishing_url_dataset_900.csv` here
- `temp/` — Temporary and generated files (ignored by git, `.gitkeep` kept)
- `tests/scanner.test.js` — `node:test` unit test suite

## Setup
```bash
cp .env.example .env
npm install
```

## Optional: Reference Dataset Import & Evaluation
```bash
python python/import_csv.py
python python/evaluate.py
```

## Run
```bash
npm start
# or with watch mode:
npm run dev
```

## Test
```bash
npm test
```
