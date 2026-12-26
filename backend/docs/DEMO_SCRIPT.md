# PhishGuard — 2–3 Minute Demo Script (`DEMO_SCRIPT.md`)

1. **Problem & Safety Promise (0:00–0:25)**
   - Introduce PhishGuard: explains *why* a URL looks suspicious using weighted indicators, instead of blindly labelling it "safe" or "malicious".
   - Emphasize safety: suspicious URLs are never opened or rendered, and SSRF protection blocks private/loopback/metadata hosts.

2. **Sign In & Isolated Workspace (0:25–0:50)**
   - Open `http://localhost:4173`. Show the glowing red-shield login screen with **Google OAuth** and **GitHub OAuth** (no passwords stored).
   - Sign in; highlight that a new account starts at `0` live scans (zero demo data).

3. **Run Three Core Scans (0:50–1:40)**
   - Scan `https://www.example.com/sample/page-0` → **Safe (0)**; point out external feeds say **`not checked`**, never `"clean"`.
   - Scan `http://192.0.2.45/verify/account.php` → **High (62)** with **"Network checks skipped"** banner showing SSRF protection worked while still delivering a lexical score.
   - Scan `https://example.test/redirect?url=http://127.0.0.1:8080/fake` → **Medium (50)** flagging the embedded loopback URL in query parameters.

4. **PDF Export, Timeline & Dashboard (1:40–2:20)**
   - Click **Export PDF Report** and show sections **1 through 5 numbered sequentially** matching the screen.
   - Switch to **Dashboard** → show live counts rose without reload (SSE + React state).
   - Briefly show **Relationship Explorer**, **IP Intelligence**, **Threat Timeline**, and **Reference Library** (labeled *"Synthetic training examples"*, plain text only).

5. **Close with Tests & Limitations (2:20–2:45)**
   - Mention **21/21 backend tests** and **4/4 frontend tests** passing, `0` secrets in Git, and honest limitations (heuristic score, offline feeds report `not checked`, and mobile/desktop visual screenshots must still be captured manually).
