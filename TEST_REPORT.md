# PhishGuard QA & Security Test Report

Date: 2026-12-26  
Scope: Stages 1–7 tested against an isolated SQLite test database (`DB_PATH`) and isolated cache namespace (`REDIS_NAMESPACE`). Production data (`backend/data/phishguard.db`) was not modified.

---

## Summary Table

| Stage | Test | Result | Bug Found | Severity | Fix |
|---|---|---|---|---|---|
| 1. Baseline | Frontend TypeScript check (`tsc --noEmit`) | PASS | None | — | — |
| 1. Baseline | Frontend Vite production build | PASS | Chunk size warning (>500 kB, non-blocking) | Low | Noted as open optimization |
| 1. Baseline | `npm audit` (frontend) | PASS | `dompurify <=3.4.18` (High) & `jspdf <=4.2.0` (Critical) | Critical | Upgraded `jspdf` to `4.2.1`; `0 vulnerabilities` |
| 1. Baseline | `npm audit` (backend) | PASS | None (`0 vulnerabilities`) | — | — |
| 2. Functional & API | All protected endpoints require auth (`401`) | PASS | None | — | Verified on 7 endpoints |
| 2. Functional & API | Expired session cookie rejected (`401`) | PASS | None | — | Verified via live harness |
| 2. Functional & API | Malformed JSON / wrong input types / unknown `/api/*` | PASS | Express default error handler could return HTML/stack traces; `PUT /api/settings` lacked timeout validation | Medium | Added JSON error/404 handlers (no stack traces), `POST /api/scan` & `PUT /api/settings` strict validation |
| 2. Functional & API | Double-click scan guard & frontend load error banner | PASS | `loadAllUserData()` swallowed errors silently | Low | Added `dataError` banner & `if (scanning) return;` guard |
| 2. Functional & API | Redis stopped fallback & DB `busy_timeout` | PASS | Missing `PRAGMA busy_timeout` could cause `SQLITE_BUSY` under load | Medium | Added `PRAGMA busy_timeout = 5000;` & `REDIS_NAMESPACE` |
| 3. Scoring Accuracy | `http://192.0.2.45/verify/account.php` (>= 60, `networkSkipped`) | PASS | None | — | Scored `62/high`, `networkSkipped=true` |
| 3. Scoring Accuracy | `https://example.test/redirect?url=http://127.0.0.1:8080/fake` (>= 40) | PASS | None | — | Scored `50/medium` |
| 3. Scoring Accuracy | `https://www.example.com/sample/page-0` (Safe 0–19) | PASS | None | — | Scored `0/safe` |
| 3. Scoring Accuracy | Dashboard counts exact beyond 500 scans | PASS | `/api/dashboard` previously capped `listScans({ limit: 500 })` | High | Replaced with SQL `COUNT(*)` / `GROUP BY` aggregations (`getDashboardAggregations`) |
| 3. Scoring Accuracy | CSV import (900 rows, idempotent) & `evaluate.py` | NOT RUN | `synthetic_phishing_url_dataset_900.csv` not present in workspace & `python` not on PATH | — | Idempotency was verified earlier on a synthetic 3-row test CSV; re-run once CSV + Python are available |
| 4. Security | SSRF: decimal, octal, hex, short IPv4 & hex IPv4-mapped IPv6 | PASS | Non-canonical IPv4 & hex `::ffff:7f00:1` forms were not explicitly parsed | High | Added `normalizeIPv4Candidate()` and hex IPv4-mapped IPv6 parsing in `ssrf.js` + regression tests |
| 4. Security | SQL injection parameterized queries | PASS | None | — | Added regression test (`' OR '1'='1`) |
| 4. Security | Cross-user access control (User B → User A scan ID) | PASS | None | — | Returns `404` |
| 4. Security | CSRF origin check on state-changing routes | PASS | No `Origin` verification on `POST`/`PUT`/`DELETE`/`PATCH` | High | Added `Origin` vs `FRONTEND_URL` check (`403`) in `auth.middleware.js` |
| 4. Security | Security headers (`helmet` CSP) & CORS | PASS | `contentSecurityPolicy` was `false` | Medium | Enabled strict API CSP (`default-src 'none'; frame-ancestors 'none'`) |
| 4. Security | Rate limit headers (`POST /api/scan`) | PASS | None | — | Verified `ratelimit-limit` present |
| 4. Security | Git history secret scan (`backend/` & `frontend/`) | PASS | None (`0` secrets, `0` tracked `.env`/`.db`/`.sqlite`) | — | — |
| 4. Security | `pip-audit` | NOT RUN | `python` / `pip-audit` not installed on PATH | — | `backend/python/` uses only Python stdlib (no third-party pip packages) |
| 5. Mobile & UI | CSS tokens, reduced motion, 44px tap targets, no horizontal scroll | PASS | Missing `overflow-x: hidden` and mobile `min-height: 44px` tap target rules | Low | Updated `frontend/app/theme.css` + added `frontend/tests/frontend.test.mjs` (`3/3` pass) |
| 5. Mobile & UI | Visual browser screenshots (360/390/768/1366px) & Lighthouse | NOT RUN | Chrome DevTools remote debugging & Playwright are not installed/enabled in this environment | — | Run locally in Chrome DevTools / Lighthouse after starting the servers |
| 6. Performance | 2,000 test scans + 20 concurrent users (`/api/dashboard`, `/api/scans`) | PASS | Missing composite indexes & no pagination on `/api/scans` | Medium | Added `idx_scans_user_level`, `idx_scan_indicators_user_det`, `page`/`offset` pagination; 20 concurrent requests completed in **102.4 ms** |

---

## Open Issues & Manual Follow-Ups
1. **Duplicate `*- Copy` files in `frontend/`** (not created by me, left untouched per rules):
   - `frontend/dist - Copy/`, `frontend/node_modules - Copy/`, `frontend/package - Copy.json`, `frontend/package-lock - Copy.json`, `frontend/types - Copy.ts`.
   - You can safely delete those once you confirm you no longer need them.
2. **OAuth Secret Rotation:** Because real Google and GitHub OAuth secrets were shared in chat earlier, consider rotating them in Google Cloud Console and GitHub Developer Settings if this chat transcript is ever shared or exported. They are **not** committed to Git (`backend/.env` is gitignored).
3. **Reference CSV Evaluation:** Place `synthetic_phishing_url_dataset_900.csv` in `backend/python/data/` and run `import_csv.py` + `evaluate.py` once Python is on your PATH.
4. **Global Settings:** `PUT /api/settings` currently updates server-wide API keys/timeouts rather than per-user settings.
5. **Frontend Bundle Size:** Vite reports a single >500 kB chunk warning due to `jspdf`/`html2canvas` bundled inline. Consider dynamic import if initial load size matters.
6. **Live Browser / Lighthouse Audit:** Open `http://localhost:4173` in Chrome DevTools (Device Toolbar at 360px, 390px, 768px, 1366px) and run Lighthouse Mobile to visually verify all pages.

---

## Commands to Run the App & Tests

```powershell
# Backend (Terminal 1)
cd backend
npm.cmd install
npm.cmd test       # 10/10 passing
npm.cmd start      # http://localhost:3001

# Frontend (Terminal 2)
cd frontend
npm.cmd install
npm.cmd run build
node --test tests/frontend.test.mjs   # 3/3 passing
npm.cmd run preview                   # http://localhost:4173
```
