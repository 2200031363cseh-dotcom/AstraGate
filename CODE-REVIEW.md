# AstraGate — Internal Code Review

**Date:** December 2026 · **Version reviewed:** 1.3 · **Reviewer:** internal (automated + manual pass)

> **Honest note:** This is an *internal* review. It raises confidence, but it does **not**
> replace an independent, third-party security assessment (see `PENTEST-BRIEF.md`).
> A review by someone other than the code's author is still required before selling to clients.

## 1. What was checked
- Secret handling and encryption (`crypto.py`)
- The tamper-evident activity log (`audit.py`)
- Outgoing-request / server-side-request-forgery defence (`net.py`)
- The rules decision engine (`policy.py`)
- Settings and data-folder protection (`config.py`, `db.py`)
- Dependencies, for known public vulnerabilities (`pip-audit`)

## 2. Dependency scan — PASSED
`pip-audit` against the pinned `requirements.txt`: **No known vulnerabilities found.**
Now automated to re-run on the 1st of every month (`.github/workflows/security.yml`)
and on demand (`deploy/check-deps.sh` / `deploy/check-deps.bat`).

## 3. Strengths confirmed
- **Credentials:** encrypted with AES-256-GCM; each value is bound to its own database row
  (a "context"), so a stolen ciphertext cannot be moved to another row. Keys are derived
  separately for encryption, the log, and lookups (HKDF). The master key is kept outside the database.
- **Passwords:** stored with scrypt and compared in constant time. A dummy hash is checked on
  unknown users to avoid leaking who exists. Weak and reused-looking passwords are rejected.
- **Two-step sign-in:** time-based codes with a one-use-per-step rule, so a code cannot be replayed.
- **Activity log:** every entry is chained and signed to the one before it; the database refuses
  edits; an external checkpoint reveals a rollback. Verified by live backup/restore test.
- **Server-side-request-forgery defence:** the real address is resolved and **every** resulting
  Internet-protocol address is checked at the moment of connecting, which defeats name-swap
  ("DNS rebinding") tricks. Cloud metadata addresses, private, link-local, and reserved ranges
  are refused; redirects, cookies, and system proxies are all off.
- **Rules engine:** pattern matching runs in constant time regardless of the pattern, so a crafted
  pattern cannot hang the server. Restrictive rules also catch letter-case and trailing-slash
  variants, and treat HEAD like GET. Anything no rule allows is blocked.

## 4. Observations and recommendations (no new defects found)
1. **Password strength settings** are sensible (scrypt, 12-character minimum). Consider making the
   work factor a setting so it can be raised as hardware improves.
2. **Detection of sensitive data** is pattern-based by design. Keep strict *allow* rules as the main
   defence and treat hiding/detection as a second layer (already stated in `SECURITY.md`).
3. **Log forgery** is possible only to someone holding *both* the database and the master key —
   which is why streaming a copy to a separate system (`ASTRAGATE_AUDIT_STREAM`) should be switched
   on for any serious deployment.
4. **Operational:** confirm backups run on a schedule and that the master key is stored apart from
   the database (tooling now provided — see `BACKUP.md`).

## 5. Verdict
The core security design is sound and consistent with its documented claims. No new defects were
found in this pass. The remaining gate to "ready to sell as secure" is the **independent external
assessment**, not a code change.
