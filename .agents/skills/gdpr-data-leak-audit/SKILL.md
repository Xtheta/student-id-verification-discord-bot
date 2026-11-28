---
name: gdpr-data-leak-audit
description: >-
  Audits the codebase for GDPR compliance (Articles 5, 17, 25, 32) and PII data
  leakage vectors, including in-memory document handling, dataclass repr
  redaction, log/traceback sanitization, SQLite pseudonymisation and file
  permissions, and VCS/Docker build-context exclusions.
---

# GDPR & Data-Leakage Security Audit Skill

Use this skill whenever the user asks to check for data leaks, verify GDPR compliance, audit privacy guarantees, or validate that personal data from Gov.gr Academic ID PDFs cannot leak to disk, logs, databases, or containers.

## Quick Run

Run the automated static and runtime GDPR audit script from the repository root:

```bash
uv run python .agents/skills/gdpr-data-leak-audit/scripts/audit_gdpr.py
```

All checks must report `PASS` (exit code `0`).

---

## GDPR & Data-Leakage Audit Checklist

### 1. Purpose & Storage Minimization (GDPR Art. 5(1)(c) & Art. 25)
- **No Disk Writes of Uploaded PDFs:**
  - `bot.py` must read attachments strictly into memory (`await attachment.read()`) and never call `Attachment.save()`.
  - `app/verify.py` must invoke `pdftotext` using `stdin` (`-`) and `stdout` (`-`) with `subprocess.run(..., input=data, capture_output=True)` and never use `tempfile` or file paths.
  - Buffers (`data`, `layout_text`, `raw_text`) must be explicitly dropped with `del` inside `finally:` blocks.

### 2. Log, Traceback & `repr()` Redaction (GDPR Art. 5(1)(f) & Art. 32)
- **Dataclass Field Redaction:**
  - Every dataclass field holding document-derived or sensitive values (`Result.am`, `Result.replay_key`, `SignatureTimes.signature_sha256`, `Fields.am`, `Fields.doc_code`, `Fields.expiry`, `Fields.admission_year`) **must** set `repr=False` so that `repr()` in logs or pytest/exception tracebacks cannot print personal data.
- **Reason-Code-Only Logging:**
  - `bot.py` must only log `type(e).__name__` or HTTP status codes on unexpected exceptions—never `str(e)`, which could include parser text or library error payloads.
  - `pyhanko` and `pyhanko_certvalidator` loggers must be clamped to `logging.CRITICAL` so certificate/signature errors never dump internal state to stderr.

### 3. Pseudonymisation & Unlinkability (GDPR Art. 4(5), Art. 5(1)(e) & Art. 32)
- **Keyed HMAC with >= 256-bit Secret Pepper:**
  - Student numbers (`AM`) and signature replay hashes must be hashed via `HMAC-SHA256` with a `>= 32`-byte secret `PEPPER`, using domain separation (`doc:` prefix for replay keys).
- **No Account Correlation in SQLite:**
  - The `students` table in `app/store.py` must store **only** `(am_hmac TEXT PRIMARY KEY, year INTEGER NOT NULL)`—never Discord user IDs, usernames, or timestamps.
- **File Permissions & Retention:**
  - SQLite database files created by `Registry` must enforce `0o600` (`rw-------`) owner-only permissions.
  - `Registry.purge_before(min_year)` must be available to purge records from prior academic years.

### 4. VCS, Container & Network Leak Prevention
- **`.gitignore` and `.dockerignore`:**
  - Both files must exclude `*.pdf`, `.env`, `.env.*`, `*.sqlite3`, `*.db`, and `data/`.
- **Container Hardening (`compose.yaml`):**
  - Must enforce `read_only: true`, disable swap (`mem_limit == memswap_limit`) so RAM buffers containing PDF bytes cannot be paged to disk swap, and drop all Linux capabilities (`cap_drop: [ALL]`).
- **Outbound Network Calls:**
  - Outbound network traffic during `/verify` is limited strictly to Discord's API and CA OCSP/CRL responders (which carry only the Ministry's and APED's public certificate serial numbers, never student data).
