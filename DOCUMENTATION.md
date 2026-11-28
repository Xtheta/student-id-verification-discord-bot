# Technical Documentation: CEID Student Verification Bot

This document provides an architectural and line-by-line technical reference for the **CEID Student Verification Bot**, citing the cryptographic standards, public-key infrastructure (PKI) sources, and library specifications that govern its implementation.

---

## Table of Contents

1. [System Overview & Architecture](#1-system-overview--architecture)
2. [Cryptographic Trust Model & Pinned PKI (`app/config.py`)](#2-cryptographic-trust-model--pinned-pki-appconfigpy)
3. [3-Stage PDF Signature & Timestamp Verification (`app/verify.py`)](#3-3-stage-pdf-signature--timestamp-verification-appverifypy)
4. [Dual-Mode PDF Text Extraction & Table Geometry Parser (`app/fields.py`)](#4-dual-mode-pdf-text-extraction--table-geometry-parser-appfieldspy)
5. [Privacy-Preserving Storage & Replay Defense (`app/store.py`)](#5-privacy-preserving-storage--replay-defense-appstorepy)
6. [Discord Bot Lifecycle, Concurrency & Rollback (`bot.py`)](#6-discord-bot-lifecycle-concurrency--rollback-botpy)
7. [Container & OS Hardening (`Dockerfile`, `compose.yaml`)](#7-container--os-hardening-dockerfile-composeyaml)
8. [Testing & Privacy-Safe Diagnostics (`tests/`, `scripts/`)](#8-testing--privacy-safe-diagnostics-tests-scripts)
9. [External Sources & Standards Cited](#9-external-sources--standards-cited)

---

## 1. System Overview & Architecture

The bot exposes a single Discord slash command, `/verify <pdf>`, that verifies a Greek **Gov.gr Wallet Academic ID** PDF in memory and grants the server's undergraduate student role for the **Department of Computer Engineering and Informatics (CEID), University of Patras**.

```mermaid
flowchart TD
    A["User runs /verify &lt;pdf&gt;"] --> B["bot.handle_verify() — Pre-checks (role, size &lt;= 1 MB, MIME)"]
    B --> C["verify.check_signature() — Step 1: Offline PAdES, Chain &amp; Pin Checks"]
    C --> D["verify.check_times() — Step 2: Freshness (&lt;= 1h) &amp; Clock-Skew (&lt;= 2m)"]
    D --> E["verify._check_revocation() — Step 3: Live OCSP/CRL Hard-Fail Check"]
    E --> F["verify.extract_text() — Subprocess pdftotext via stdin/stdout"]
    F --> G["fields.parse() — Dual-View (-layout &amp; raw) Table/Stream Verification"]
    G --> H["store.UsedCodes.claim() &amp; store.Registry.register()"]
    H --> I["member.add_roles() (with automatic DB/Replay rollback on HTTP failure)"]
```

### Key Security Invariants

1. **Zero Disk Persistence of Documents:** PDF bytes are read into RAM via `await attachment.read()` ([bot.py:114](bot.py#L114)), piped to `pdftotext` over `stdin`/`stdout` ([app/verify.py:225-234](app/verify.py#L225-L234)), and explicitly deleted via `del data` ([bot.py:122](bot.py#L122)).
2. **Signature-Before-Parser Gate:** Untrusted PDF bytes never reach `pdftotext` unless the document's cryptographic seal from the Ministry of Digital Governance and its qualified timestamp from APED have already passed verification ([app/verify.py:250-261](app/verify.py#L250-L261)).
3. **Data Minimization:** Logs contain only `<status>` and `<reason>` codes ([bot.py:63-64](bot.py#L63-L64)). Sensitive fields (`am`, `replay_key`) use `repr=False` on dataclasses so they cannot leak into stack traces or logs ([app/verify.py:40-48](app/verify.py#L40-L48)).

---

## 2. Cryptographic Trust Model & Pinned PKI (`app/config.py`)

A Gov.gr Wallet Academic ID PDF carries a **PAdES (PDF Advanced Electronic Signatures)** qualified electronic seal (**QSeal** under eIDAS Regulation (EU) No 910/2014 [1] and ETSI EN 319 142-1 [2]) issued to the **Ministry of Digital Governance**, together with an embedded **RFC 3161 Qualified Electronic Time Stamp** [3] issued by the **Hellenic Public Administration Certification Authority (APED)**.

### 2.1 Certificate Pinning & Separate Validation Contexts

Rather than trusting the host operating system's CA bundle, [app/config.py:14-23](app/config.py#L14-L23) pins four exact DER SHA-256 certificate fingerprints verified against the **Greek EU Trusted List (EETT TSL)** (`https://www.eett.gr/tsl/tl-el.xml`) [4]:

```python
# --- Pinned Certificate Fingerprints (SHA-256 of DER bytes) ---
# Checked at load time; a mismatch refuses to start.
HARICA_ROOT_SHA256 = "DC73BCAA133E4AC2E72A3971A35DA701A30794F91A439110AE377CC097AA9EC5"
APED_ROOT_SHA256 = "10B5F9C23B5A8DA99E73B663147DA71E4DB1751272068833DAF312CE686AC32F"

# Issuing CAs that the signer and timestamp chains must pass through.
# Both are listed as "granted" in the Greek EU Trusted List (eett.gr/tsl/tl-el.xml).
# Kept as intermediates (not trust anchors) so they are revocation-checked too.
HARICA_ESEAL_CA_SHA256 = "7EF2A00ACB1D00F93C099799D19D32BCB2E268D481FA485612BAEB449D5AD21C"
APED_TSA_CA_SHA256 = "617DF207C51979D14EB35E05AFE7530C3002909CF1FD333F70FFC189DF1BC662"
```

When loading the PEM files from `certs/`, [app/config.py:42-50](app/config.py#L42-L50) unarmors the PEM into DER bytes and verifies the SHA-256 digest before parsing the X.509 structure via `asn1crypto` [5]:

```python
def load_cert(path: Path, expected_sha256: str) -> x509.Certificate:
    """Load a certificate from disk and verify its SHA-256 fingerprint."""
    data = path.read_bytes()
    if pem.detect(data):
        _, _, data = pem.unarmor(data)
    actual = hashlib.sha256(data).hexdigest().upper()
    if actual != expected_sha256.upper():
        raise RuntimeError(f"pinned certificate fingerprint mismatch: {path.name}")
    return x509.Certificate.load(data)
```

[app/config.py:53-88](app/config.py#L53-L88) isolates the **HARICA** root (`signer_roots`) from the **APED** root (`tsa_roots`) inside `TrustConfig`. As a result, HARICA cannot issue trusted timestamps and APED cannot issue trusted document seals:

```python
@functools.lru_cache(maxsize=1)
def default_trust() -> TrustConfig:
    return TrustConfig(
        signer_roots=(
            load_cert(CERT_DIR / "harica_qualified_rsa_root_2021.pem", HARICA_ROOT_SHA256),
        ),
        signer_intermediates=(
            load_cert(CERT_DIR / "harica_qualified_eseals_rsa_2.pem", HARICA_ESEAL_CA_SHA256),
        ),
        signer_required_ca=HARICA_ESEAL_CA_SHA256,
        tsa_roots=(
            load_cert(CERT_DIR / "aped_global_root_ca.pem", APED_ROOT_SHA256),
        ),
        tsa_intermediates=(
            load_cert(
                CERT_DIR / "aped_qualified_timestamping_issuing_ca.pem",
                APED_TSA_CA_SHA256,
            ),
        ),
        tsa_required_ca=APED_TSA_CA_SHA256,
    )
```

---

## 3. 3-Stage PDF Signature & Timestamp Verification (`app/verify.py`)

Cryptographic validation is implemented in [app/verify.py](app/verify.py) using **PyHanko** (`pyhanko` and `pyhanko-certvalidator`) [6].

### 3.1 Separate Validation Contexts & Retroactive Revocation Info

In [app/verify.py:83-106](app/verify.py#L83-L106), `_validate_sig()` constructs two independent `ValidationContext` objects (one for the document signer and one for the Time Stamping Authority):

```python
def _validate_sig(sig, trust: config.TrustConfig, now: datetime, *, mode: str, fetch: bool):
    """Run PyHanko signature + timestamp validation under separate trust roots."""
    # retroactive_revinfo allows an OCSP/CRL response issued now to validate a
    # signature made minutes ago ("not revoked now" implies "not revoked then").
    common = dict(
        allow_fetching=fetch,
        revocation_mode=mode,
        retroactive_revinfo=True,
        moment=now,
        crls=list(trust.crls),
    )
    return validate_pdf_signature(
        sig,
        signer_validation_context=ValidationContext(
            trust_roots=list(trust.signer_roots),
            other_certs=list(trust.signer_intermediates),
            **common,
        ),
        ts_validation_context=ValidationContext(
            trust_roots=list(trust.tsa_roots),
            other_certs=list(trust.tsa_intermediates),
            **common,
        ),
    )
```

- **`retroactive_revinfo=True`:** Under RFC 5280 [7] and RFC 6960 [8], certificate revocation (other than `certificateHold`) is permanent and monotonic. Setting `retroactive_revinfo=True` allows an OCSP response or CRL with `thisUpdate` slightly after the PDF's signing time (i.e., fetched at `moment=now`) to prove the certificate was unrevoked when the signature was created minutes earlier.

### 3.2 Stage 1: Fast Offline Integrity, Coverage, Pin & Identity Verification

Before making any network requests, [app/verify.py:109-142](app/verify.py#L109-L142) verifies all local cryptographic properties:

```python
def _check_local_status(st, trust: config.TrustConfig) -> None:
    """Verify cryptographic integrity, chains, pins, coverage, and signer identity."""
    if not (st.intact and st.valid):
        raise _Reject("signature_broken")
    if st.revocation_details is not None:
        raise _Reject("revoked")
    if not st.trusted:
        raise _Reject("untrusted_chain")
    if not _path_contains_ca(st.validation_path, trust.signer_required_ca):
        raise _Reject("wrong_issuing_ca")
    if st.coverage != SignatureCoverageLevel.ENTIRE_FILE:
        raise _Reject("not_whole_file")

    cert = st.signing_cert
    if (
        _subject_values(cert, OID_ORG_ID) != [trust.signer_org_id]
        or _subject_values(cert, OID_CN) != [trust.signer_cn]
    ):
        raise _Reject("wrong_signer")

    ts = st.timestamp_validity
    if ts is None:
        raise _Reject("timestamp_missing")
    if not (ts.intact and ts.valid):
        raise _Reject("timestamp_untrusted")
    if ts.revocation_details is not None:
        raise _Reject("timestamp_revoked")
    if not ts.trusted:
        raise _Reject("timestamp_untrusted")
    if not _path_contains_ca(ts.validation_path, trust.tsa_required_ca):
        raise _Reject("timestamp_wrong_issuing_ca")
    if st.signer_reported_dt is None:
        raise _Reject("signing_time_missing")
```

- **Whole-File Coverage (`SignatureCoverageLevel.ENTIRE_FILE`):** Rejects PDFs that have incremental updates or extra bytes appended after the signature's `/ByteRange` ([app/verify.py:119-120](app/verify.py#L119-L120)), preventing shadow-attack modifications [6, 9].
- **ETSI Subject Attributes (`OID_ORG_ID = "2.5.4.97"`, `OID_CN = "2.5.4.3"`):** Checks X.509 Subject Relative Distinguished Names (RDNs) per ITU-T X.520 / RFC 5280 [7] and ETSI EN 319 412-1 [10], requiring `organizationIdentifier = VATEL-997001671` and `commonName = Ministry of Digital Governance` ([app/verify.py:36-37](app/verify.py#L36-L37), [app/verify.py:122-127](app/verify.py#L122-L127)).
- **Issuing CA Path Pinning:** `_path_contains_ca()` ([app/verify.py:62-71](app/verify.py#L62-L71)) walks the validated X.509 path (`path.iter_certs(include_root=True)`) to ensure the chain passes through the exact EETT-listed issuing CA (`HARICA_ESEAL_CA_SHA256` for the seal and `APED_TSA_CA_SHA256` for the timestamp).

### 3.3 Stage 2: Freshness & Clock-Skew Enforcement

In [app/verify.py:144-152](app/verify.py#L144-L152), `check_times()` validates both the signer's claimed time (`st.signer_reported_dt`) and the TSA's trusted timestamp (`ts.timestamp`):

```python
def check_times(t: SignatureTimes, now: datetime) -> None:
    """Enforce freshness, future clock-drift tolerance, and signer/TSA agreement."""
    for dt in (t.signer, t.timestamp):
        if dt - now > config.FUTURE_TOLERANCE:
            raise _Reject("time_in_future")
        if now - dt > config.MAX_AGE:
            raise _Reject("stale")
    if abs(t.signer - t.timestamp) > config.MAX_SKEW:
        raise _Reject("time_mismatch")
```

Running `check_times()` at [app/verify.py:205](app/verify.py#L205) *before* `_check_revocation()` ensures that stale PDFs are rejected locally without generating OCSP/CRL traffic to HARICA or APED.

### 3.4 Stage 3: Hard-Fail OCSP/CRL Revocation Check

Once local and freshness checks succeed, [app/verify.py:155-173](app/verify.py#L155-L173) performs `hard-fail` revocation validation over OCSP (RFC 6960 [8]) and CRL (RFC 5280 [7]):

```python
def _check_revocation(sig, trust: config.TrustConfig, now: datetime) -> bool:
    """Check OCSP/CRL revocation status (hard-fail).

    Raises _Reject if either certificate is revoked.
    Returns True if revocation status could not be obtained (revocation_unknown).
    """
    try:
        st = _validate_sig(sig, trust, now, mode="hard-fail", fetch=trust.fetch_revocation)
    except Exception:
        return True

    if st.revocation_details is not None:
        raise _Reject("revoked")
    ts = st.timestamp_validity
    if ts is not None and ts.revocation_details is not None:
        raise _Reject("timestamp_revoked")

    both_trusted = bool(st.trusted and ts is not None and ts.trusted)
    return not both_trusted
```

If a certificate is revoked, `_check_revocation` raises `_Reject("revoked")` or `_Reject("timestamp_revoked")`. If the CA's OCSP/CRL responders are unreachable, `revocation_unknown` is `True`, routing an otherwise valid PDF to manual moderator review (`revocation_unavailable` at [app/verify.py:282-283](app/verify.py#L282-L283)).

### 3.5 X.509 Certificate Revocation vs. Gov.gr Document Code Superseding

When a student re-issues their Academic ID in Gov.gr Wallet, Gov.gr generates a new `Κωδικός ψηφιακού εγγράφου` (`DOC_CODE`) and marks the older document code as superseded in the Ministry's internal database. However, because the Ministry signs **every** citizen's Academic ID PDF with the same shared institutional eSeal certificate (`VATEL-997001671`), re-issuing a document does **not** revoke the Ministry's X.509 certificate in HARICA's OCSP/CRL.

Because the Ministry's verification web service (`Έλεγχος Ακαδημαϊκής Ιδιότητας`) is only accessible to public-sector bodies through the Government Interoperability Centre (ΚΕΔ) and the PDF contains no public `dilosi.services.gov.gr/show/<code>` URL (verified via [scripts/probe_show_link.py:62-84](scripts/probe_show_link.py#L62-L84)), the bot prevents abuse of superseded PDFs through two complementary controls:

1. **Freshness Window (`MAX_AGE = 1 hour`, [app/verify.py:149-150](app/verify.py#L149-L150)):** Any PDF downloaded more than 60 minutes ago is rejected offline as `rejected:stale` (note that [tests/test_real_pdf.py:30-33](tests/test_real_pdf.py#L30-L33) and [scripts/diagnose_real_pdf.py:18-19](scripts/diagnose_real_pdf.py#L18-L19) deliberately rewind `now` to 1 minute after the PDF's timestamp to test historical validity).
2. **Student Number Uniqueness (`HMAC(pepper, am)`, [app/store.py:72-82](app/store.py#L72-L82)):** Even if a student generates two PDFs minutes apart (so both are within the 1-hour freshness window and carry different `DOC_CODE` and signature values), both PDFs contain the **same student number (`AM`)**. Once either PDF is used, submitting the other triggers `review:already_registered` ([bot.py:143-147](bot.py#L143-L147)).

---

## 4. Dual-Mode PDF Text Extraction & Table Geometry Parser (`app/fields.py`)

### 4.1 In-Memory Subprocess Extraction (`pdftotext`)

Once `check_signature()` passes, [app/verify.py:225-234](app/verify.py#L225-L234) invokes Poppler's `pdftotext` [11] using `-` for both input (`stdin`) and output (`stdout`), avoiding temporary files on disk:

```python
def extract_text(data: bytes, layout: bool = True) -> str:
    """Run pdftotext from stdin to stdout without creating temporary files."""
    args = [_pdftotext_bin(), "-q", "-enc", "UTF-8"]
    if layout:
        args.append("-layout")
    args.extend(["-", "-"])
    proc = subprocess.run(args, input=data, capture_output=True, timeout=20, check=False)
    if proc.returncode != 0:
        raise RuntimeError("pdftotext_failed")
    return proc.stdout.decode("utf-8", errors="replace")
```

### 4.2 Dual-View Verification (`-layout` and Reading-Order)

`verify_pdf()` extracts both the physical 2D column layout (`layout=True`) and the raw reading-order stream (`layout=False`) ([app/verify.py:256-261](app/verify.py#L256-L261)), and [app/fields.py:268-291](app/fields.py#L268-L291) requires both views to agree on the student's role and institution:

```python
    role_ok = (
        cell_after(text, ROLE) in config.ALLOWED_ROLES
        and cell_after(raw_text, ROLE) in config.ALLOWED_ROLES
    )

    inst_layout = cell_block_after(text, INSTITUTION) or ""
    inst_raw = cell_block_after(raw_text, INSTITUTION) or ""
    institution_ok = all(
        norm(part) in inst_layout and norm(part) in inst_raw
        for part in config.REQUIRED_INSTITUTION_PARTS
    )
```

### 4.3 Unicode Normalization & Accent Folding

Greek text normalization in [app/fields.py:54-63](app/fields.py#L54-L63) uses Unicode Canonical Decomposition (`NFD`, Unicode Standard Annex #15 [12]) to strip combining diacritical marks (`unicodedata.category(c) != "Mn"`, such as Greek *tonos* and *dialytika*) before upper-casing:

```python
def _fold(s: str) -> str:
    """Upper-case and strip Greek accents while preserving horizontal spacing."""
    decomposed = unicodedata.normalize("NFD", s)
    stripped = "".join(c for c in decomposed if unicodedata.category(c) != "Mn")
    return stripped.upper().replace("\u00a0", " ")
```

### 4.4 2D Vertically-Centred Table Row Band & 1D Stream Extraction

On the Gov.gr Academic ID PDF, the label `Τμήμα/Ινστιτούτο και Ίδρυμα/Φορέας` is vertically centred in the left column while its multi-line value wraps onto lines **above** and **below** the label in the right column.

1. **Row Band Discovery ([app/fields.py:133-163](app/fields.py#L133-L163)):** `_find_row_band()` scans up to `MAX_ROW_WRAP = 3` lines above and below the label line, stopping at blank lines or lines that have text in the label column (`cs[0][0] <= label_col + LABEL_COL_SLACK`):

```python
def _find_row_band(lines: list[str], label_idx: int, label_col: int) -> range:
    def has_text_in_label_col(line: str) -> bool:
        cs = _cells(line)
        return bool(cs) and cs[0][0] <= label_col + LABEL_COL_SLACK

    top = label_idx
    while (
        top - 1 >= 0
        and label_idx - top < MAX_ROW_WRAP
        and lines[top - 1].strip()
        and not has_text_in_label_col(lines[top - 1])
    ):
        top -= 1

    bottom = label_idx
    while (
        bottom + 1 < len(lines)
        and bottom - label_idx < MAX_ROW_WRAP
        and lines[bottom + 1].strip()
        and not has_text_in_label_col(lines[bottom + 1])
    ):
        bottom += 1

    return range(top, bottom + 1)
```

2. **Aligned Value Column Extraction ([app/fields.py:166-199](app/fields.py#L166-L199)):** `_extract_table_column()` identifies the leftmost column `val_col` to the right of the label and collects only cells aligned within `[val_col - VALUE_COL_LEFT_SLACK, val_col + VALUE_COL_RIGHT_SLACK]`, preventing text in unrelated columns further to the right from being included:

```python
def _extract_table_column(
    lines: list[str], band: range, label_idx: int, label_end: int
) -> list[str]:
    """Extract the aligned value column immediately to the right of the label across `band`."""
    row_cells: list[list[tuple[int, str]]] = []
    for j in band:
        if j == label_idx:
            cs = [
                (m.start(), m.group().lstrip(": "))
                for m in _CELL_RE.finditer(lines[j], label_end)
            ]
            cs = [(col, txt) for col, txt in cs if txt]
        else:
            cs = _cells(lines[j])
        row_cells.append(cs)

    candidate_cols = [col for cs in row_cells for col, _ in cs]
    if not candidate_cols:
        return []

    val_col = min(candidate_cols)
    min_col = val_col - VALUE_COL_LEFT_SLACK
    max_col = val_col + VALUE_COL_RIGHT_SLACK

    parts: list[str] = []
    for cs in row_cells:
        aligned = [
            txt
            for col, txt in cs
            if min_col <= col <= max_col and not _starts_with_known_label(txt)
        ]
        if aligned:
            parts.append(aligned[0])
    return parts
```

3. **Reading-Order Fallback & Continuation ([app/fields.py:218-239](app/fields.py#L218-L239)):** `cell_block_after()` combines the 2D table extractor with `_extract_stacked_lines()` for 1D reading-order streams:

```python
def cell_block_after(text: str, label: str) -> str | None:
    lines = [_fold(line) for line in text.splitlines()]
    hit = _find_label_line(lines, label)
    if hit is None:
        return None
    line_idx, match = hit

    band = _find_row_band(lines, line_idx, match.start())
    parts = _extract_table_column(lines, band, line_idx, match.end())
    if not parts:
        parts = _extract_stacked_lines(lines, line_idx + 1)
    elif len(band) == 1:
        # Reading-order edge case: first line follows the label on the same line,
        # and wrapped lines continue at column 0 on subsequent lines.
        parts.extend(_extract_stacked_lines(lines, line_idx + 1))
    return norm(" ".join(parts))
```

---

## 5. Privacy-Preserving Storage & Replay Defense (`app/store.py`)

### 5.1 Keyed Hashing (HMAC-SHA256)

To prevent database leaks from exposing student numbers (AM), [app/store.py:17-19](app/store.py#L17-L19) hashes every identifier with **HMAC-SHA256** (RFC 2104 [13]) using a secret $\ge 256$-bit (`32`-byte) server `PEPPER`:

```python
def hmac_hex(pepper: bytes, value: str) -> str:
    """Compute a keyed SHA-256 digest of `value`."""
    return hmac.new(pepper, value.encode("utf-8"), hashlib.sha256).hexdigest()
```

### 5.2 Unlinked SQLite Registry, Owner-Only Permissions & Storage Limitation

`Registry` ([app/store.py:27-117](app/store.py#L27-L117)) stores only `(am_hmac, year)` in SQLite—deliberately omitting the Discord user ID so that database rows cannot be correlated back to Discord accounts. It also enforces `0o600` (`rw-------`) owner-only file permissions ([app/store.py:34-39](app/store.py#L34-L39)) and provides `purge_before(min_year)` ([app/store.py:92-96](app/store.py#L92-L96)) for **GDPR Article 5(1)(e) storage limitation** [15]:

```python
class Registry:
    """SQLite registry of verified student number HMACs."""

    def __init__(self, path: str, pepper: bytes):
        if len(pepper) < 32:
            raise ValueError("PEPPER must be at least 32 bytes")
        self._pepper = pepper
        self._db = sqlite3.connect(path)
        if path != ":memory:" and os.path.exists(path):
            os.chmod(path, 0o600)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS students ("
            "  am_hmac TEXT PRIMARY KEY,"
            "  year INTEGER NOT NULL"
            ")"
        )
        self._db.commit()
...
    def purge_before(self, min_year: int) -> int:
        """Delete registrations older than `min_year` (GDPR Art. 5(1)(e) storage limitation)."""
        with self._db:
            cur = self._db.execute("DELETE FROM students WHERE year < ?", (min_year,))
            return cur.rowcount
```

### 5.3 Dataclass `repr=False` PII Redaction (GDPR Art. 5(1)(f) & Art. 32)

All dataclasses carrying extracted document values or signature hashes set `repr=False` so that `repr()` in logs, debugger output, or exception tracebacks can never expose personal data ([app/verify.py:40-55](app/verify.py#L40-L55), [app/fields.py:244-252](app/fields.py#L244-L252)):

```python
@dataclass(frozen=True)
class Fields:
    role_ok: bool
    institution_ok: bool
    # Extracted document values are excluded from repr() to prevent PII leaks in logs/tracebacks.
    expiry: date | None = field(default=None, repr=False)
    am: str | None = field(default=None, repr=False)
    doc_code: str | None = field(default=None, repr=False)
    admission_year: int | None = field(default=None, repr=False)
```

### 5.4 In-Memory One-Time Replay Cache (`UsedCodes`)

Each PDF download from Gov.gr Wallet generates a fresh digital signature. [app/verify.py:197-202](app/verify.py#L197-L202) hashes the raw PKCS#7 signature bytes (`hashlib.sha256(sig_bytes).hexdigest()`), and [app/store.py:119-157](app/store.py#L119-L157) stores `HMAC(pepper, "doc:" + code)` in memory with a monotonic TTL of `MAX_AGE + 30 minutes` ([app/config.py:113-115](app/config.py#L113-L115)):

```python
    def claim(self, code: str) -> bool:
        """Mark `code` as used. Returns False if it was already used within the TTL."""
        now = self._clock()
        self._purge_expired(now)
        key = self._digest(code)
        if key in self._seen:
            return False
        self._seen[key] = now + self._ttl
        return True
```

Domain separation (`"doc:" + code` vs raw `am`) guarantees that replay digests and student number digests never collide even though they share the same `pepper`.

---

## 6. Discord Bot Lifecycle, Concurrency & Rollback (`bot.py`)

### 6.1 Least-Privilege Discord Intents

In [bot.py:194-198](bot.py#L194-L198), `VerifyBot` disables all privileged and message-related intents (`Intents.none()`), enabling only `intents.guilds = True` so the bot can resolve the student role and moderator channel from its guild cache [14]:

```python
class VerifyBot(discord.Client):
    def __init__(self, deps: Deps, guild_id: int):
        intents = discord.Intents.none()
        intents.guilds = True  # role and channel cache only; no message content or member list
        super().__init__(intents=intents)
```

### 6.2 Serialized Verification & Atomic Role-Assignment Rollback

In [bot.py:111-163](bot.py#L111-L163), `handle_verify()` acquires `deps.lock` (`asyncio.Semaphore(1)`) across the verification worker thread, replay claim, SQLite registration, and Discord role assignment. If `member.add_roles()` fails with `discord.HTTPException`, both the SQLite registration and the in-memory replay token are rolled back so the student is not locked out from retrying:

```python
        assert result.status == ACCEPTED and result.am and result.replay_key
        if not deps.used.claim(result.replay_key):
            _log(REJECTED, "replay")
            await reply(MESSAGES["replay"], ephemeral=True)
            return "rejected:replay"

        year = academic_year(datetime.now(timezone.utc).date())
        if not deps.registry.register(result.am, year):
            _log(REVIEW, "already_registered")
            await _notify_mods(interaction, deps, "already_registered")
            await reply(MESSAGES["already_registered"], ephemeral=True)
            return "review:already_registered"

        try:
            await member.add_roles(role, reason="Student verification")
        except discord.HTTPException as e:
            deps.registry.unregister(result.am)
            deps.used.release(result.replay_key)
            _log("error", f"add_role_failed_{e.status}_{getattr(e, 'code', 0)}")
            await reply(MESSAGES["error"], ephemeral=True)
            return f"error:{type(e).__name__}"
```

### 6.3 Fault-Tolerant Moderator Notifications

In [bot.py:67-79](bot.py#L67-L79), `_notify_mods()` suppresses mention pings via `AllowedMentions.none()` and catches any channel delivery errors so the user still receives their ephemeral review response:

```python
async def _notify_mods(interaction: discord.Interaction, deps: Deps, reason: str) -> None:
    """Post a manual-review alert to the moderator channel without crashing if unavailable."""
    try:
        channel = interaction.client.get_channel(deps.mod_channel_id)
        if channel is None:
            channel = await interaction.client.fetch_channel(deps.mod_channel_id)
        await channel.send(
            f"{interaction.user.mention} needs manual review: {reason}",
            allowed_mentions=discord.AllowedMentions.none(),
        )
    except Exception as e:
        _log("error", f"mod_notify_failed_{type(e).__name__}")
```

---

## 7. Container & OS Hardening (`Dockerfile`, `compose.yaml`)

For Linux deployments, [Dockerfile:1-19](Dockerfile#L1-L19) and [compose.yaml:1-17](compose.yaml#L1-L17) enforce defense-in-depth container hardening:

- **Non-Root Execution:** Runs as UID `10001` (`USER bot`, [Dockerfile:9-17](Dockerfile#L9-L17)).
- **Read-Only Root Filesystem:** `read_only: true` with only `./data:/data` writable for SQLite ([compose.yaml:8-12](compose.yaml#L8-L12)).
- **Swap Disabled:** `mem_limit: 256m` equal to `memswap_limit: 256m` prevents the Linux kernel from paging in-memory PDF bytes to disk swap ([compose.yaml:13-14](compose.yaml#L13-L14)).
- **Dropped Linux Capabilities:** `cap_drop: [ALL]` and `security_opt: ["no-new-privileges:true"]` ([compose.yaml:15-16](compose.yaml#L15-L16)).

---

## 8. Testing & Privacy-Safe Diagnostics (`tests/`, `scripts/`)

| File | Purpose & Key Lines |
|---|---|
| [tests/pki.py](tests/pki.py#L88-L136) | Generates an ephemeral 6-certificate RSA-2048 PKI (`sig_root` → `sig_inter` → `leaf` and `tsa_root` → `tsa_inter` → `tsa`) and signs synthetic PDFs in memory. |
| [tests/test_signature.py](tests/test_signature.py#L28-L236) | Tests signature tampering, incremental updates, wrong roots/CAs, wrong OIDs, clock skew, freshness expiry, and offline CRL revocation. |
| [tests/test_fields.py](tests/test_fields.py#L9-L226) | Tests `-layout` and reading-order parsing, vertically-centred multi-line institution cells, column isolation, and Greek accent folding. |
| [tests/test_store.py](tests/test_store.py#L11-L64) | Verifies raw student numbers never appear in SQLite bytes and tests `UsedCodes` replay TTL expiration. |
| [tests/test_bot.py](tests/test_bot.py#L117-L302) | Tests `/verify` handler outcomes, rollback on `add_roles` failure, mod-channel error containment, log sanitization, and `preflight()` checks. |
| [tests/test_real_pdf.py](tests/test_real_pdf.py#L40-L95) | Opt-in tests (`REAL_PDF=/path/to/file.pdf`) that assert strictly on status/reason codes without printing document values. |
| [scripts/diagnose_real_pdf.py](scripts/diagnose_real_pdf.py#L14-L33) | Prints boolean structure checks (`shape_report`) and anonymized cell classes (`layout_map`) to debug layout parsing without exposing personal data. |
| [scripts/manage_db.py](scripts/manage_db.py) | Database admin CLI (`init`, `stats`, `purge`, `check`, `unregister`). Reads `PEPPER`/`DB_PATH` from the env file, asks for student numbers with a hidden prompt and never prints them or their HMACs. The `meta` table holds only `HMAC(pepper, "pepper-check")`, so a wrong `PEPPER` is refused instead of silently missing every lookup. |
| [.agents/skills/gdpr-data-leak-audit/SKILL.md](.agents/skills/gdpr-data-leak-audit/SKILL.md) | Workspace skill defining the GDPR (Articles 4(5), 5, 17, 25, 32) [15] and PII data-leakage audit checklist. |
| [.agents/skills/gdpr-data-leak-audit/scripts/audit_gdpr.py](.agents/skills/gdpr-data-leak-audit/scripts/audit_gdpr.py#L36-L157) | Automated AST & runtime scanner verifying zero disk writes, dataclass `repr=False` redaction, SQLite `0o600` permissions & retention purge, and `.gitignore`/`.dockerignore`/`compose.yaml` hardening. |

### 8.1 Automated GDPR & Data-Leakage Audit Scanner

The project includes an automated GDPR compliance scanner in [.agents/skills/gdpr-data-leak-audit/scripts/audit_gdpr.py](.agents/skills/gdpr-data-leak-audit/scripts/audit_gdpr.py) that walks the Python Abstract Syntax Tree (AST) of all production modules ([audit_gdpr.py:36-52](.agents/skills/gdpr-data-leak-audit/scripts/audit_gdpr.py#L36-L52)) and verifies runtime redaction and database permissions ([audit_gdpr.py:55-120](.agents/skills/gdpr-data-leak-audit/scripts/audit_gdpr.py#L55-L120)):

```python
def check_no_disk_writes() -> list[str]:
    errors: list[str] = []
    for path in PROD_FILES:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func_name = None
                if isinstance(node.func, ast.Name):
                    func_name = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    func_name = node.func.attr
                if func_name in FORBIDDEN_CALLS:
                    errors.append(f"{path.name}:{node.lineno} calls forbidden {func_name}()")
                if func_name == "open":
                    errors.append(f"{path.name}:{node.lineno} calls open() directly")
    return errors
```

Run it from the project root with:

```bash
uv run python .agents/skills/gdpr-data-leak-audit/scripts/audit_gdpr.py
```

---

## 9. External Sources & Standards Cited

1. **eIDAS Regulation (EU) No 910/2014:** Regulation of the European Parliament and of the Council on electronic identification and trust services for electronic transactions in the internal market (Articles 35–42: Qualified Electronic Seals and Qualified Electronic Time Stamps). https://eur-lex.europa.eu/eli/reg/2014/910/oj
2. **ETSI EN 319 142-1:** *Electronic Signatures and Infrastructures (ESI); PAdES digital signatures; Part 1: Building blocks and PAdES baseline signatures*. https://www.etsi.org/deliver/etsi_en/319100_319199/31914201/
3. **IETF RFC 3161:** *Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP)*. https://datatracker.ietf.org/doc/html/rfc3161
4. **EETT Greek EU Trusted List (`tl-el.xml`):** Hellenic Telecommunications & Post Commission (EETT) national trusted list of qualified trust service providers under eIDAS, linked from the European Commission List of Trusted Lists (LOTL). https://www.eett.gr/tsl/tl-el.xml & https://eidas.ec.europa.eu/efda/tl-browser/
5. **HARICA & APED PKI Repositories:**
   - Hellenic Academic and Research Institutions Certification Authority (HARICA): https://www.harica.gr/
   - Hellenic Public Administration Certification Authority (APED / ΑΠΕΔ): https://www.aped.gov.gr/
6. **PyHanko Documentation:** *PAdES Signature Validation, `SignatureCoverageLevel.ENTIRE_FILE`, and `ValidationContext`*. https://pyhanko.readthedocs.io/en/latest/lib-guide/validation.html
7. **IETF RFC 5280:** *Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile*. https://datatracker.ietf.org/doc/html/rfc5280
8. **IETF RFC 6960:** *X.509 Internet Public Key Infrastructure Online Certificate Status Protocol - OCSP*. https://datatracker.ietf.org/doc/html/rfc6960
9. **Mainka et al. (NDSS 2019 / IEEE S&P 2021):** *1 Trillion Dollar Refund: How to Spoof PDF Signatures* & *Shadow Attacks: Hiding and Replacing Content in Signed PDFs* (motivates enforcing `SignatureCoverageLevel.ENTIRE_FILE` and rejecting multiple signatures). https://pdf-insecurity.org/
10. **ETSI EN 319 412-1:** *Certificate Profiles; Part 1: Overview and common data structures* (defines X.509 Subject `organizationIdentifier` attribute OID `2.5.4.97` with `VATEL-` prefix for Greek VAT identifiers). https://www.etsi.org/deliver/etsi_en/319400_319499/31941201/
11. **Poppler `pdftotext` Manual:** FreeDesktop Poppler PDF rendering library command-line text extractor (`-layout`, `-enc UTF-8`, stdin/stdout `-`). https://poppler.freedesktop.org/
12. **Unicode Standard Annex #15 (UAX #15):** *Unicode Normalization Forms* (Canonical Decomposition `NFD` and Nonspacing Mark `Mn` filtering). https://unicode.org/reports/tr15/
13. **IETF RFC 2104:** *HMAC: Keyed-Hashing for Message Authentication*. https://datatracker.ietf.org/doc/html/rfc2104
14. **Discord Developer Documentation & `discord.py` Reference:** *Gateway Intents, Application Commands (`app_commands`), Ephemeral Responses, and Role Hierarchy*. https://discord.com/developers/docs/intro & https://discordpy.readthedocs.io/
15. **GDPR — Regulation (EU) 2016/679:** *General Data Protection Regulation* (Article 4(5) Pseudonymisation; Article 5(1)(c) Data Minimisation; Article 5(1)(e) Storage Limitation; Article 5(1)(f) Integrity and Confidentiality; Article 25 Data Protection by Design and by Default; Article 32 Security of Processing). https://eur-lex.europa.eu/eli/reg/2016/679/oj
