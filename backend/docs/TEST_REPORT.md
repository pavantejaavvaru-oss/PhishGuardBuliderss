# PhishGuard — BUILDERS Phase 2 Test Report

Date: 2026-12-26  
Test DB: Isolated temporary SQLite database (`DB_PATH`) and cache namespace (`REDIS_NAMESPACE`). Production DB (`backend/data/phishguard.db`) was not modified.

---

## 1. Named Test Cases (TC-01 to TC-16)

| ID | Test Case | Expected | Actual | Result |
|---|---|---|---|---|
| TC-01 | Empty input (`""`) | Clear message | Rejected (`valid: false`, `"URL is required."`) | PASS |
| TC-02 | Malformed input (`"not a valid url"`, `"justtext"`, `"javascript:alert(1)"`) | Rejected, nothing saved | `400`; `countScans()` unchanged | PASS |
| TC-03 | `https://www.example.com/sample/page-0` | Safe (0–19) | `riskLevel: "safe"`, `riskScore <= 19` | PASS |
| TC-04 | `http://paypal-account-verify.test/login` | Brand, HTTP, keyword indicators | `brand_impersonation`, `http_protocol`, `suspicious_url_structure`, `brand_combo_bonus` all triggered | PASS |
| TC-05 | `http://192.0.2.45/verify/account.php` | Score shown, network skipped | `isPrivateOrInternalHost=true`, `riskScore >= 60`, DNS `"not checked"` / `"Not applicable"` | PASS |
| TC-06 | `https://example.test/redirect?url=http://127.0.0.1:8080/fake` | Embedded address, Medium+ | `embedded_query_target=true`, `riskScore >= 40` | PASS |
| TC-07 | `https://xn--pypal-4ve.test/login` | Punycode indicator | `punycode_idn=true` | PASS |
| TC-08 | Private/loopback hosts (canonical + decimal/octal/hex/short + IPv6) | Never contacted | All flagged `isPrivateOrReservedIP() === true`; outgoing redirect probe pinned to validated public IP | PASS |
| TC-09 | Missing API keys | `"not checked"`, never `"clean"` | Feeds & unchecked DNS show `status: "not checked"`, `confidence: "Not applicable"` | PASS |
| TC-10 | Export PDF | Sections 1–5 in order, matches screen | Sequential 1–5 heading test + matching `RISK_BAND_ADVICE` + `[...triggered, ...notChecked, ...clear]` ordering | PASS |
| TC-11 | Repeat scan of same domain | Two records, no false change | `totalObservations === 2`, `changesSummary.length === 0` | PASS |
| TC-12 | Dashboard after scan | Total rises by 1 | `d1.stats.totalScans === d0.stats.totalScans + 1` | PASS |
| TC-13 | SQL & script input | Treated as plain text | Stored safely (`201`), parameterized SQL, rendered as escaped JSX text | PASS |
| TC-14 | Rapid requests (`POST /api/scan`) | Rate limited | HTTP `429` returned within burst | PASS |
| TC-15 | 360 px width (live browser) | No sideways scroll | Static CSS (`overflow-x: hidden`, `min-height: 44px` tap targets) passes; live browser check **Not run** (Chrome remote debugging / Playwright unavailable here) | Not run |
| TC-16 | User A cannot read User B's scan | Refused | HTTP `404` on cross-user scan ID | PASS |

---

## 2. Final Automated Test Results

- **Backend (`npm.cmd test` on isolated DB):** **26 / 26 PASS** (`duration_ms: 5887.4646`), `0` fail, `0` skipped.
- **Backend `npm audit` (after removing `bcryptjs`):** **PASS** (`found 0 vulnerabilities`).
- **Frontend (`tsc --noEmit`):** **PASS** (`0` errors).
- **Frontend (`vite build`):** **PASS** (`1856 modules transformed`, `17.99s`; non-blocking >500 kB chunk warning).
- **Frontend (`node --test tests/frontend.test.mjs`):** **5 / 5 PASS** (`duration_ms: 1323.3949`), `0` fail.
- **Frontend `npm audit`:** **PASS** (`found 0 vulnerabilities`).
- **900-Row Stratified Dataset Eval (`python/evaluate.py --seed 42`):** **PASS** — see `docs/EVALUATION.md` (`FN`: `97 → 0`, `FP`: `0 → 0`, Exact 5-band: `465/900 → 501/900`).
- **Secret & Git History Scan:** **PASS** (`0` secrets, `0` tracked `.env`/`.db`/`.sqlite` files).

---

## 3. Summary of Phase 1–4 Fixes
1. **OAuth email-verification guard** (`user.repository.js`, `auth.routes.js`): refuses linking existing accounts by unverified email (`EMAIL_NOT_VERIFIED`).
2. **Sensitive URL masking** (`security/privacy.js`, `scan.service.js`): scores original URL in memory, masks `user:pass@`, emails, tokens, passwords, keys, and session IDs before persisting, caching, reporting, or calling Safe Browsing.
3. **DNS-rebinding IP pinning** (`scan.service.js`): replaced `fetch()` in `inspectRedirectSafely()` with `node:http`/`node:https` using a custom `lookup` returning only the already-validated public IP (with `Host` header + TLS SNI).
4. **Removed unused `bcryptjs`** (`backend/package.json`, `tests/scanner.test.js`).
5. **Detection tuning & combo bonus** (`explainableDetector.service.js`, `evaluate.py`): stratified 70/30 split (`seed=42`), general recovery keywords + non-official host check, visible `brand_combo_bonus` (`+15` pts, capped at `100`), and `"Not applicable"` confidence on unchecked indicators.
6. **UX & PDF parity** (`ExplainablePanel.tsx`, `PdfReportButton.tsx`): clear advice line per risk band, triggered indicators first, `"not checked"` always visible, clear indicators collapsed in `<details>`, PDF matches screen ordering and sections `1–5`.
7. **Responsive CSS audit**: verified `theme.css` breakpoints (`1120px`, `820px`), `overflow-x: hidden`, `overflow-wrap: anywhere`, and `min-height: 44px` mobile tap targets statically. Live rendering at `360`, `390`, `768`, and `1366 px` is marked **Not run**.
