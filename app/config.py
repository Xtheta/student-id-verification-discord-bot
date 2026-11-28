"""Pinned trust anchors and acceptance policy. Change values here, nowhere else."""
from __future__ import annotations

import functools
import hashlib
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from asn1crypto import pem, x509

CERT_DIR = Path(__file__).resolve().parent.parent / "certs"

# --- Pinned Certificate Fingerprints (SHA-256 of DER bytes) ---
# Checked at load time; a mismatch refuses to start.
HARICA_ROOT_SHA256 = "DC73BCAA133E4AC2E72A3971A35DA701A30794F91A439110AE377CC097AA9EC5"
APED_ROOT_SHA256 = "10B5F9C23B5A8DA99E73B663147DA71E4DB1751272068833DAF312CE686AC32F"

# Issuing CAs that the signer and timestamp chains must pass through.
# Both are listed as "granted" in the Greek EU Trusted List (eett.gr/tsl/tl-el.xml).
# Kept as intermediates (not trust anchors) so they are revocation-checked too.
HARICA_ESEAL_CA_SHA256 = "7EF2A00ACB1D00F93C099799D19D32BCB2E268D481FA485612BAEB449D5AD21C"
APED_TSA_CA_SHA256 = "617DF207C51979D14EB35E05AFE7530C3002909CF1FD333F70FFC189DF1BC662"

# --- Expected Signer Identity ---
SIGNER_ORG_ID = "VATEL-997001671"
SIGNER_CN = "Ministry of Digital Governance"

# --- Freshness & Size Policy ---
MAX_AGE = timedelta(hours=1)
MAX_SKEW = timedelta(minutes=2)          # max gap between signing time and timestamp
FUTURE_TOLERANCE = timedelta(minutes=2)  # allowed clock drift into the future
MAX_BYTES = 1_000_000

# --- Accepted Academic ID Field Values (defaults; override with set_eligibility) ---
ALLOWED_ROLES: tuple[str, ...] = ("ΠΡΟΠΤΥΧΙΑΚΟΣ",)  # exact "Ιδιότητα Δικαιούχου" values
REQUIRED_UNIVERSITY = "ΠΑΝΕΠΙΣΤΗΜΙΟ ΠΑΤΡΩΝ"
REQUIRED_DEPARTMENT = "ΜΗΧΑΝΙΚΩΝ ΗΛΕΚΤΡΟΝΙΚΩΝ ΥΠΟΛΟΓΙΣΤΩΝ ΚΑΙ ΠΛΗΡΟΦΟΡΙΚΗΣ"
REQUIRED_INSTITUTION_PARTS = (REQUIRED_UNIVERSITY, REQUIRED_DEPARTMENT)


def load_cert(path: Path, expected_sha256: str) -> x509.Certificate:
    """Load a certificate from disk and verify its SHA-256 fingerprint."""
    data = path.read_bytes()
    if pem.detect(data):
        _, _, data = pem.unarmor(data)
    actual = hashlib.sha256(data).hexdigest().upper()
    if actual != expected_sha256.upper():
        raise RuntimeError(f"pinned certificate fingerprint mismatch: {path.name}")
    return x509.Certificate.load(data)


@dataclass(frozen=True)
class TrustConfig:
    """Separate trust stores for the document seal (HARICA) and the timestamp (APED)."""
    signer_roots: tuple[x509.Certificate, ...]
    tsa_roots: tuple[x509.Certificate, ...]
    tsa_intermediates: tuple[x509.Certificate, ...] = field(default_factory=tuple)
    signer_intermediates: tuple[x509.Certificate, ...] = field(default_factory=tuple)
    signer_org_id: str = SIGNER_ORG_ID
    signer_cn: str = SIGNER_CN
    signer_required_ca: str | None = None
    tsa_required_ca: str | None = None
    fetch_revocation: bool = True
    crls: tuple[bytes, ...] = ()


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


def set_max_age_minutes(value: str | None) -> None:
    """Override MAX_AGE from MAX_AGE_MINUTES in the environment (called at startup)."""
    global MAX_AGE
    if not value:
        return
    try:
        minutes = int(value)
    except ValueError as e:
        raise ValueError("MAX_AGE_MINUTES must be an integer") from e
    if minutes < 1:
        raise ValueError("MAX_AGE_MINUTES must be at least 1")
    MAX_AGE = timedelta(minutes=minutes)


def max_age_text() -> str:
    minutes = int(MAX_AGE.total_seconds() // 60)
    if minutes % 60 == 0:
        hours = minutes // 60
        return "1 hour" if hours == 1 else f"{hours} hours"
    return f"{minutes} minutes"


def normalize(s: str) -> str:
    """Upper-case, strip Greek accents, collapse whitespace (same as fields.norm)."""
    decomposed = unicodedata.normalize("NFD", s.replace("\u00a0", " "))
    stripped = "".join(c for c in decomposed if unicodedata.category(c) != "Mn")
    return re.sub(r"\s+", " ", stripped.upper()).strip()


def set_eligibility(
    roles: str | None = None,
    university: str | None = None,
    department: str | None = None,
) -> None:
    """Override who is accepted, from ALLOWED_ROLES / UNIVERSITY / DEPARTMENT (called at startup).

    `roles` is comma-separated. Values are compared without accents or case.
    An unset (None) value keeps the default. DEPARTMENT may be set to an empty
    string to accept every department of the university; UNIVERSITY may not be empty.
    """
    global ALLOWED_ROLES, REQUIRED_UNIVERSITY, REQUIRED_DEPARTMENT, REQUIRED_INSTITUTION_PARTS
    if roles is not None:
        parsed = tuple(normalize(r) for r in roles.split(",") if r.strip())
        if not parsed:
            raise ValueError("ALLOWED_ROLES must list at least one role")
        ALLOWED_ROLES = parsed
    if university is not None:
        if not university.strip():
            raise ValueError("UNIVERSITY must not be empty")
        REQUIRED_UNIVERSITY = normalize(university)
    if department is not None:
        REQUIRED_DEPARTMENT = normalize(department)
    REQUIRED_INSTITUTION_PARTS = tuple(
        p for p in (REQUIRED_UNIVERSITY, REQUIRED_DEPARTMENT) if p
    )


def replay_ttl_seconds() -> float:
    """Used-file replay memory must outlive the freshness window plus a safety margin."""
    return (MAX_AGE + timedelta(minutes=30)).total_seconds()
