# PhishGuard — Dataset Evaluation (`EVALUATION.md`)

## Dataset Source
- **File:** `backend/python/data/synthetic_phishing_url_dataset_900.csv`
- **Nature:** **Synthetic** reference dataset (**900 rows**: 600 `label=1`, 300 `label=0`) using reserved test domains (`.test`, `.invalid`, `example.com`, `example.org`, `example.net`) and RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`).
- **Usage rule:** Reference rows are **never** used as a blocklist, **never** used to train an ML model, and **never** counted in user scan statistics. `.test`, `.invalid`, `.example`, `.localhost`, and `sample=` are explicitly excluded from penalties.

## CSV Import Verification (`import_csv.py`)
Executed using Python 3.14.4:
- **Run 1:** `Import complete: inserted=900, rejected=0`
- **Run 2 (idempotency):** `Import complete: inserted=0, rejected=900`

## Stratified Split Before vs. After (fixed `--seed 42`, offline lexical only)

| Set | Stage | Exact 5-Band Match | TN (Benign→Safe) | FP | TP (label=1→Low+) | FN | Critical Caught |
|---|---|---:|---:|---:|---:|---:|---:|
| **Tuning (70%, n=630)** | Before | 319 / 630 (50.6%) | 210 / 210 | 0 | 352 / 420 | 68 | 0 / 105 |
| **Tuning (70%, n=630)** | **After** | **353 / 630 (56.0%)** | **210 / 210** | **0** | **420 / 420** | **0** | **32 / 105** |
| **Held-Out (30%, n=270)** | Before | 146 / 270 (54.1%) | 90 / 90 | 0 | 151 / 180 | 29 | 0 / 45 |
| **Held-Out (30%, n=270)** | **After** | **148 / 270 (54.8%)** | **90 / 90** | **0** | **180 / 180** | **0** | **12 / 45** |
| **Full (100%, n=900)** | Before | 465 / 900 (51.7%) | 300 / 300 | 0 | 503 / 600 | 97 | 0 / 150 |
| **Full (100%, n=900)** | **After** | **501 / 900 (55.7%)** | **300 / 300** | **0** | **600 / 600** | **0** | **44 / 150** |

## Tuning-Set False Negatives Analysed (BEFORE, all scored `12`)
1. `http://restore-wallet-notice.test/identity/restore`
2. `http://secure-wallet-restore.test/identity/restore?token=TEST123`
3. `http://social-account.security-check.invalid/user/validate?step=2`
4. `http://wallet-restore-account.test/identity/restore?token=TEST123`
5. `http://wallet.security-check.invalid/identity/restore?token=TEST123`

**General rule changes applied (no hard-coded dataset URLs or labels):**
1. Expanded `CREDENTIAL_AND_URGENCY_TOKENS` with general recovery words (`security`, `restore`, `validate`, `identity`, `reset`).
2. Checked non-official hostnames for `2+` combined lure words (preventing false positives on benign single-word pages).
3. Added visible `brand_combo_bonus` indicator (`+15` pts) for brand impersonation/lookalike combined with credential words or plain `http:`, capped at `100`.
4. Set `confidence` to `"Not applicable"` for all unchecked indicators (`status: "not checked"`).

## After-Change Confusion Matrix (Full 900 Rows)

| Dataset Level | Safe | Low | Medium | High | Critical | Total |
|---|---:|---:|---:|---:|---:|---:|
| `benign_reference` | **300** | 0 | 0 | 0 | 0 | 300 |
| `low` | 0 | **30** | 30 | 90 | 0 | 150 |
| `medium` | 0 | 30 | **30** | 90 | 0 | 150 |
| `high` | 0 | 23 | 30 | **97** | 0 | 150 |
| `critical` | 0 | 37 | 32 | 37 | **44** | 150 |

## Benign Look-Alike Regression Checks
- `https://www.example.com/sample/page-0` → **Safe (0)**
- `https://docs.example.org/help` → **Safe (0)**
- `https://accounts.google.com/signin` → **Safe** (official brand domain excluded from impersonation/host penalties)

## Honest Limitations
1. Some synthetic `low`/`medium` URLs shifted into `High` because combined lexical signals triggered higher heuristic weights than the synthetic test label. No hard-coding was added to force exact matches.
2. Without external API keys (VirusTotal, AbuseIPDB, Safe Browsing), reputation checks report `"not checked"` with confidence `"Not applicable"`.
3. Heuristic scores warn analysts — they are never a guaranteed verdict.
4. Visual-only cloaking / JS-rendered pages are out of scope because suspicious URLs are never opened.
