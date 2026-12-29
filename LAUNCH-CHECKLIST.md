# AstraGate — Road to Paying Customers

Status of the four items needed to move from "working pilot product" to "sell as secure."

| # | Item | Status | Where |
|---|------|--------|-------|
| 1 | Independent security review | **Prepared** — brief ready to send to a firm. The test itself needs an outside firm (and a budget). | `PENTEST-BRIEF.md` |
| 2 | Code-signing certificate | **Prepared** — step-by-step guide + one-command signing script. Buying the certificate needs your company's identity + payment. | `SIGNING.md`, `deploy/sign-windows.ps1` |
| 3 | Code review + monthly dependency checks | **DONE** — internal review written; dependency scan passed (no known vulnerabilities); monthly auto-check set up. | `CODE-REVIEW.md`, `.github/workflows/security.yml`, `deploy/check-deps.*` |
| 4 | Tested backup / restore | **DONE** — scripts written and the full round-trip tested (create → back up → wipe → restore → verify log intact). | `BACKUP.md`, `deploy/backup.py`, `deploy/restore.py` |

## What is left for you (the two that need you personally)
1. **Pick a security firm** and send them `PENTEST-BRIEF.md`. Fix what they find, get their re-test letter.
2. **Buy a code-signing certificate** (follow `SIGNING.md`), then run the signing script once.

Everything a computer or I could do is done. These last two are the steps tied to your company's
identity and budget — nobody else can do them for you.
