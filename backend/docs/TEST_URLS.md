# PhishGuard — Benign & Defanged Test URLs (`TEST_URLS.md`)

All URLs below use reserved documentation domains (`.test`, `example.com`) or RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`). None are live phishing sites. Never open suspicious URLs in a browser.

| Case | Defanged / Reserved Input | Purpose |
|---|---|---|
| TC-01 | *(empty string)* | Verify required-field validation message |
| TC-02 | `not a valid url` / `justtext` / `javascript:alert(1)` | Verify malformed text and unsafe schemes are rejected and not saved |
| TC-03 | `hxxps://www[.]example[.]com/sample/page-0` (`https://www.example.com/sample/page-0`) | Verify benign baseline scores Safe (0–19) |
| TC-04 | `hxxp://paypal-account-verify[.]test/login` (`http://paypal-account-verify.test/login`) | Verify brand, HTTP, and credential-keyword indicators trigger |
| TC-05 | `hxxp://192[.]0[.]2[.]45/verify/account.php` (`http://192.0.2.45/verify/account.php`) | Verify IP literal scores ≥ 60 while skipping network probes |
| TC-06 | `hxxps://example[.]test/redirect?url=http://127.0.0.1:8080/fake` | Verify embedded redirect/loopback IP detection (≥ 40) |
| TC-07 | `hxxps://xn--pypal-4ve[.]test/login` (`https://xn--pypal-4ve.test/login`) | Verify punycode (`xn--`) IDN detection |
| TC-08 | `127.0.0.1`, `10.0.0.1`, `172.16.0.1`, `192.168.1.1`, `169.254.169.254`, `[::1]`, `2130706433`, `0177.0.0.1`, `127.1`, `::ffff:7f00:1` | Verify SSRF blocking across canonical & non-canonical representations |
| TC-09 | `hxxps://www[.]example[.]test/sample/page-0` (no API keys) | Verify unchecked feeds and DNS show `"not checked"`, never `"clean"` |
| TC-13 | `hxxp://192[.]0[.]2[.]45/<script>alert(1)</script>?q=' OR '1'='1` | Verify XSS/SQLi payloads remain inert plain text |
