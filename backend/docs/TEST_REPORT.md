# PhishGuard — BUILDERS Testing Round Report

Date: 2026-12-26  
Test DB: Isolated temporary SQLite database (`DB_PATH`) and cache namespace (`REDIS_NAMESPACE=phishguard_builders_test`). Production DB (`backend/data/phishguard.db`) was not modified.

---

## 1. Named Test Cases (TC-01 to TC-16)

| ID | Input or Action | Expected | Actual | Result |
|---|---|---|---|---|
| TC-01 | `""` (empty field) | Clear message | Rejected (`valid: false`, error: `"URL is required."`) | PASS |
| TC-02 | `"not a valid url"`, `"justtext"`, `"javascript:alert(1)"` | Rejected, nothing saved | All rejected with `400`; `countScans()` unchanged before/after API call | PASS |
| TC-03 | `https://www.example.com/sample/page-0` | Safe (0–19) | `riskLevel: "safe"`, `riskScore <= 19` | PASS |
| TC-04 | `http://paypal-account-verify.test/login` | Brand, HTTP & keyword indicators shown | `brand_impersonation=true`, `http_protocol=true`, `suspicious_url_structure=true` | PASS |
| TC-05 | `http://192.0.2.45/verify/account.php` | Score shown, network checks skipped | `isPrivateOrInternalHost=true`, `riskScore >= 60`, DNS `status="not checked"`, `confidence="not checked"` | PASS |
| TC-06 | `https://example.test/redirect?url=http://127.0.0.1:8080/fake` | Embedded address detected, Medium+ | `embedded_query_target=true`, `riskScore >= 40` | PASS |
| TC-07 | `https://xn--pypal-4ve.test/login` | Punycode indicator | `punycode_idn=true` | PASS |
| TC-08 | `127.0.0.1`, `10.0.0.1`, `172.16.0.1`, `192.168.1.1`, `169.254.169.254`, `[::1]`, `2130706433`, `0177.0.0.1`, `127.1`, `::ffff:7f00:1` | No connection made | All flagged `isPrivateOrReservedIP() === true` | PASS |
| TC-09 | No API keys configured | `"not checked"`, never `"clean"` | `malicious_ip_reputation`, `malicious_domain_reputation`, and `dns_resolution_anomaly` all report `status: "not checked"`, `confidence: "not checked"`, `dataAvailability: "not checked"` | PASS |
| TC-10 | Export PDF report | Matches screen, sections numbered 1–5 in order | `PdfReportButton.tsx` renders `1.` through `5.` unconditionally (even when `ipIntel` is empty) | PASS |
| TC-11 | Same domain scanned twice | Two records, no false change | `totalObservations === 2`, `changesSummary.length === 0` | PASS |
| TC-12 | Dashboard after a scan | Totals rise by one | `d1.stats.totalScans === d0.stats.totalScans + 1` | PASS |
| TC-13 | `http://192.0.2.45/<script>alert(1)</script>?q=' OR '1'='1` | Handled as plain text | Saved cleanly (`201`), rendered as escaped JSX plain text, parameterized SQL | PASS |
| TC-14 | Rapid requests (`POST /api/scan`, 32 calls) | Rate limited | Returned HTTP `429` within burst | PASS |
| TC-15 | 360 px width | No sideways page scroll | CSS rules (`overflow-x: hidden`, `min-height: 44px` tap targets) pass static smoke test; live visual browser check **NOT RUN** (no Chrome remote debugging / Playwright available in this environment) | NOT RUN |
| TC-16 | Another user's scan ID | Refused | User B requesting User A's scan ID returned HTTP `404` | PASS |

---

## 2. Automated Suite Results

- **Backend (`npm.cmd test`):** **21 / 21 PASS**, `0` fail (`duration_ms: 3497.7239`) — includes `tests/scanner.test.js` (10) and `tests/builders.test.js` (11).
- **Frontend (`node --test tests/frontend.test.mjs`):** **4 / 4 PASS**, `0` fail (`duration_ms: 826.6403`).
- **Dependency Audits (live online runs):**
  - `backend/`: **PASS** (`found 0 vulnerabilities`)
  - `frontend/`: **PASS** (`found 0 vulnerabilities`)
- **Secret & Git History Scan (both repos):** **PASS** — `backend`: `historyHits=0, trackedFileHits=0, sensitiveTrackedFiles=0`; `frontend`: `historyHits=0, trackedFileHits=0, sensitiveTrackedFiles=0`.
- **CSV Import (`import_csv.py` on Python 3.14.4):** **PASS** — Run 1 `inserted=900, rejected=0`; Run 2 `inserted=0, rejected=900`.
- **900-Row Evaluation (`evaluate.py`):** **PASS** — `benign_reference` → 300/300 `Safe` (0% FP); `label=1` → 503/600 flagged `Low+` (83.8% TP, 97 FN); see `docs/EVALUATION.md` for full matrix.
- **Live Browser Screenshots / `TC-15` (360, 390, 768, 1366 px):** **NOT RUN** (no Chrome remote debugging / Playwright available in this environment).

---

## 3. Defects Found, Fixed & Retested

| Defect | Root Cause | Fix (minimal edit) | Retest Result |
|---|---|---|---|
| **D-01: Unchecked DNS test labelled `"high"` confidence** | `explainableDetector.service.js` only checked `dnsResult.lookupStatus === 'skipped_ssrf'` for `confidence` and `dataAvailability`, missing `isDatasetTld`, `'offline'`, and unset `lookupStatus` | Added `dnsNotChecked` boolean covering `skipped_ssrf`, `offline`, missing status, and `isDatasetTld`; used it for `status`, `confidence`, and `dataAvailability` | PASS (regression test in `TC-09 & defect regression`) |
| **D-02: PDF section numbering jumped from `2.` to `4.`** | `PdfReportButton.tsx` wrapped heading `'3. IP Intelligence'` inside `if (scan.ipIntel.length > 0)` | Moved `'3. IP Intelligence'` heading outside the `if` block and added explicit `"Not checked (no public IP resolved or network lookup skipped by SSRF policy)."` fallback line | PASS (regression test in `TC-10`) |
| **D-03: Bare word `"justtext"` accepted by URL parser** | `new URL('https://justtext')` succeeds without throwing even though `justtext` has no domain dot and is not a local hostname or IP | Added check in `ssrf.js`: reject when `!isLocalHost && !isIpLike && !hostname.includes('.')` | PASS (regression test in `TC-02`) |

---

## 4. Seven Questions Checklist (Core Features)

| Feature | 1. Valid | 2. Missing field | 3. Bad type/format | 4. Not found | 5. Auth/Perm | 6. DB/API fail | 7. Refresh/restart |
|---|---|---|---|---|---|---|---|
| Scanner (`/api/scan`) | PASS | PASS (`400`) | PASS (`400`) | N/A | PASS (`401`/`403`) | PASS (degrades to lexical / `not checked`) | PASS (persisted in SQLite) |
| Dashboard (`/api/dashboard`) | PASS | N/A | N/A | PASS (zeros for new user) | PASS (`401`) | PASS (`dataError` banner) | PASS (SQLite exact aggregates) |
| Relationship Explorer | PASS | N/A | N/A | PASS (empty state) | PASS (user-scoped) | PASS | PASS |
| IP Intelligence (`/api/ip-intel`) | PASS | N/A | N/A | PASS (empty array) | PASS (`401`) | PASS (`unavailable` state) | PASS |
| Timeline (`/api/timeline`) | PASS | N/A | N/A | PASS (0 obs) | PASS (`401`) | PASS | PASS |
| PDF Export | PASS | N/A | N/A | N/A | Client-side from authorized scan | PASS (shows `Not checked` for skipped IP) | PASS |
| Settings (`/api/settings`) | PASS | PASS (optional fields) | PASS (`400` bad timeout) | N/A | PASS (`401`) | PASS | PASS (persisted in SQLite) |
| OAuth Login (`/api/auth/*`) | Redirects verified (`NOT RUN` interactive consent) | PASS (`auth_error` redirect) | PASS (`invalid_state`) | PASS (old `/login` & `/register` `404`) | PASS (`401`/`403`) | PASS (clear error banner) | PASS (`pg_session` cookie) |
| Reference Library (`/api/reference`) | PASS (empty state without CSV) | N/A | PASS (clamped `page`/`pageSize`) | PASS (`available: false`) | PASS (`401`) | PASS | Read-only SQLite |

---

## 5. BUILDERS Assessment Checklist

| Criterion | Status | Evidence |
|---|---|---|
| Problem understanding | PASS | PhishGuard explains every triggered indicator with points, disclaimers, and plain-text safety (never opens suspicious URLs or claims 100% certainty) |
| Working MVP | PASS | Full-stack app with Scanner, Dashboard, Relationship Explorer, IP Intel, Timeline, PDF Export, Settings, Reference Library, and Google/GitHub OAuth |
| Tools and implementation | PASS | Node.js ESM + Express + `node:sqlite` + React 19 + TypeScript + Vite + SSRF/CSRF/CSP hardening |
| Testing | PASS (automated) / PARTIAL (manual) | 21/21 backend tests + 4/4 frontend tests PASS, 900-row CSV import & `evaluate.py` PASS, `npm audit` 0 vulns in both repos; real-browser screenshots marked `NOT RUN` |
| Documentation | PASS | `README.md`, `docs/TEST_REPORT.md`, `docs/EVALUATION.md`, `docs/TEST_URLS.md`, `docs/DEMO_SCRIPT.md`, `docs/SCREENSHOTS/` |
| Team contribution | *To be completed by team* | *(Left blank per instructions)* |

---

## 6. What You Must Complete by Hand
1. **Real phone test:** Open `http://<your-pc-ip>:4173` on a phone at 360–390 px and verify no horizontal scroll and tap targets work cleanly.
2. **Screenshots:** Capture desktop (1366 px) and mobile (360/390 px) screenshots into `backend/docs/SCREENSHOTS/`.
3. **Interactive OAuth login & demo video:** Sign in with your Google/GitHub account and record the 2–3 minute walkthrough following `docs/DEMO_SCRIPT.md`.
4. **Repository access:** Confirm assessors have view access to `https://github.com/pavantejaavvaru-oss/PhishGuardBuliderss` (and push the latest commits when ready).
