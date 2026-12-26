# PhishGuard — Dataset Evaluation (`EVALUATION.md`)

## Dataset Source
- **File:** `backend/python/data/synthetic_phishing_url_dataset_900.csv`
- **Nature:** **Synthetic** reference dataset (**900 rows**: 600 `label=1`, 300 `label=0`) using reserved test domains (`.test`, `.invalid`, `example.com`, `example.org`, `example.net`) and RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`).
- **Usage rule:** Reference rows are **never** used as a blocklist, **never** used to train an ML model, and **never** counted in user scan statistics. The scorer explicitly excludes `.test`, `.invalid`, `.example`, `.localhost`, and `sample=` query parameters from penalties.

## CSV Import Verification (`import_csv.py`)
Executed using Python 3.14.4 (`C:\Users\pavan\AppData\Local\Python\bin\python.exe`):
- **Run 1:** `Import complete: inserted=900, rejected=0`
- **Run 2 (idempotency check):** `Import complete: inserted=0, rejected=900`

## 900-Row Offline Confusion Matrix (`evaluate.py`)
Run offline against the exact Node.js scorer (`src/services/explainableDetector.service.js`), with no network calls and no external API keys:

| Dataset Level | Safe (0–19) | Low (20–39) | Medium (40–59) | High (60–79) | Critical (80–100) | Total |
|---|---:|---:|---:|---:|---:|---:|
| `benign_reference` | **300** | 0 | 0 | 0 | 0 | 300 |
| `low` | 30 | **60** | 60 | 0 | 0 | 150 |
| `medium` | 30 | 30 | **90** | 0 | 0 | 150 |
| `high` | 23 | 23 | 89 | **15** | 0 | 150 |
| `critical` | 14 | 23 | 32 | 81 | **0** | 150 |

*(Raw `evaluate.py` output reported `Exact band mismatches: 735` because it compares string `'benign_reference'` directly against `'Safe'`. Mapping `benign_reference` → `Safe`, exact 5-band matches are `300 + 60 + 90 + 15 + 0 = 465 / 900` (51.7%).)*

## False Positives, False Negatives & Binary Summary
Treating `Safe` (0–19) as negative and `Low+` (20–100) as flagged:
- **True Negatives (`benign_reference` → Safe):** **300 / 300** (**100.0%**)
- **False Positives (`benign_reference` → Low+):** **0 / 300** (**0.0%**)
- **True Positives (`label=1` → Low+):** **503 / 600** (**83.8%**)
- **False Negatives (`label=1` → Safe):** **97 / 600** (**16.2%** — `low`: 30, `medium`: 30, `high`: 23, `critical`: 14)

## Verified Benchmark Target URLs

| URL | Expected Band | Actual Score / Band | Key Indicators Triggered |
|---|---|---|---|
| `https://www.example.com/sample/page-0` | Safe (0–19) | `0` / Safe | None (`sample=` ignored; feeds `not checked`) |
| `http://paypal-account-verify.test/login` | Elevated | Brand + HTTP + Keywords | `brand_impersonation`, `http_protocol`, `suspicious_url_structure` |
| `http://192.0.2.45/verify/account.php` | High (≥ 60) | `62` / High (`networkSkipped=true`) | `ip_hostname`, `http_protocol`, `suspicious_url_structure` |
| `https://example.test/redirect?url=http://127.0.0.1:8080/fake` | Medium+ (≥ 40) | `50` / Medium | `embedded_query_target`, `suspicious_url_structure` |
| `https://xn--pypal-4ve.test/login` | Elevated | Punycode flagged | `punycode_idn`, `suspicious_url_structure` |

## Honest Limitations
1. **No row scored `Critical` offline:** External reputation feeds (VirusTotal, AbuseIPDB, Google Safe Browsing) contribute up to 47 points when live. Offline without API keys, synthetic `critical` URLs peak in `High` (81/150).
2. **False negatives on synthetic `label=1` URLs (97/600):** Rows using terms like `social-account-review` or paths like `/identity/restore` / `/user/validate` (without protected brand names or exact keyword matches) score below 20 (`Safe`). No hard-coding was added to force matches.
3. **Heuristic, not ML probability:** Scores are weighted rule-based indicators (0–100) intended to warn analysts — never a guarantee that a URL is malicious or safe.
4. **Synthetic label noise:** `risk_level` is a test label and `pattern` does not always match every lexical signal present in a URL.
5. **No browser rendering:** Visual-only cloaking or JavaScript-rendered phishing forms are out of scope because suspicious URLs are never opened.
6. **ASCII vs. Unicode homoglyphs:** `normalizeHomoglyphs()` handles ASCII leetspeak swaps and `xn--` punycode detection; full Unicode confusable mapping is future work.
