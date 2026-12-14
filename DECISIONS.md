# 📑 Security Architecture Decisions & Triage Log (`payflow-insecure-api`)

**Author(s):** Chady LABIB & maXONYAR  
**Target Length:** 1 page maximum — concise, factual, and technical.

---

## 1. Secret Management — Gitleaks, TruffleHog & Revocation
* **Secrets purged via `git-filter-repo`:** the `.env` file introduced by `feat: add staging environment config for payment gateway` was removed from every commit (`--path .env --invert-paths`). Historical values of `JWT_SIGNING_KEY` and `STRIPE_WEBHOOK_SECRET` in `app/config.py`, plus the `.env` AWS/Stripe/Anthropic/database values, were replaced with `***REMOVED***` (`--replace-text`). `git log --all -- .env` is empty; the old keys are not reachable in history. `app/config.py` now reads `os.getenv("JWT_SIGNING_KEY")` / `os.getenv("STRIPE_WEBHOOK_SECRET")`.
* **TruffleHog active verification proof (temporary live secret + revocation):** a temporary classic GitHub PAT was committed to a throwaway local repository outside this project. `trufflehog git file:///repo --only-verified` reported `DetectorName: Github`, `Verified: true`. The PAT was revoked immediately through the GitHub credential revocation API (`POST https://api.github.com/credentials/revoke`, HTTP 202); a subsequent `GET /user` returned 401, and re-running TruffleHog on the same repository produced 0 verified secrets. The throwaway repository was deleted and the token was never committed here. Revocation takes priority over history rewriting because a pushed secret must be treated as compromised immediately; rewriting Git history does not un-leak it.
* **`.gitleaks.toml` allowlist rationale:** the allowlist is a regex anchored on the exact fake fixture `sk_test_51PayFlowUnitTestMockKey0+` used only by `tests/test_api.py` — not a `paths` allowlist. Any other real secret added to that file would still be detected. After the purge, `gitleaks detect --source .` scans all history and reports 0 leaks; only the deliberate test fixture is tolerated.

---

## 2. SAST — False Positive Requalification (`app/main.py`)
* **Endpoint & Semgrep Rule ID:** `GET /invoices/{invoice_id}/etag` — `python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5`.
* **Source → Sink Analysis & Business Rationale:** `invoice_id` (path) is bound with a parameterized SQL query; `amount` and `currency` come from the invoice row, form `raw_cache_key`, and reach `hashlib.md5`. MD5 is used as a public HTTP cache ETag, not for passwords or cryptographic integrity. The contract test `test_invoice_cache_etag_format` asserts the exact 32-char MD5 value and the downstream CDN expects it; replacing it with SHA-256 would break the business contract. The `# nosemgrep: <rule-id>` directive is scoped to that rule only. The three real Source→Sink flaws were fixed: SQL injection (parameterized query), command injection (subprocess removed), and unsafe YAML deserialization (`yaml.safe_load`).

---

## 3. SCA — Direct vs. Transitive Dependencies & Reachability
* **Concrete example from this repository:** `fastapi==0.109.0` pulls `starlette==0.35.1` as a transitive dependency (absent from `requirements.txt`). That version is affected by CVE-2024-47874 (multipart DoS, fixed in 0.40.0). Trivy FS on `requirements.txt` only sees the direct pins (urllib3 1.26.16: 7 HIGH; python-multipart 0.0.6: 5 HIGH); it does not resolve the transitive graph. `urllib3` is both a direct pin and a transitive dependency of `requests`, so it is visible.
* **Reachability assessment methodology:** confirm the dependency edge with `pip show starlette` / `pipdeptree`, then search the code for the vulnerable entry point (multipart/form-data handlers). The app only exposes JSON and query endpoints, so the vulnerable Starlette multipart parser is not reachable today. I upgraded `fastapi` anyway (to 0.168.0, pulling Starlette 1.10.0) because a fix exists; no `.trivyignore` exception is needed.

---

## 4. Container Hardening — Before vs. After
| Metric | Initial `Dockerfile` (Vulnerable) | Hardened `Dockerfile` (Multi-Stage / Non-Root) |
| :--- | :---: | :---: |
| **Image Size (MB)** | *(fill in)* | *(fill in)* |
| **Runtime User (`UID`)** | `root (0)` | *(fill in)* |
| **Shell / `curl` / `nc` Present** | Yes | *(fill in)* |
| **Trivy `HIGH` / `CRITICAL` CVEs** | *(fill in)* | *(fill in)* |

---

## 5. Automated Risk Triage — Real Trivy Export vs. Enriched Mock Dataset
* **Raw Trivy output vs. P0–P4 Risk Matrix:** *(explain what metadata a raw SCA scanner lacks — asset exposure, CISA KEV status, code reachability — and why a CVSS 9.8/10.0 `UNREACHABLE` CVE drops to `P4` while an actively exploited CVE escalates to `P0`)*
