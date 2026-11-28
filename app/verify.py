"""Verify a Gov.gr Wallet Academic ID PDF held in memory.

Order matters:
1. Local signature, certificate chain, signer identity, whole-file coverage,
   and freshness checks run first (offline).
2. Live OCSP/CRL revocation checks run only after local and freshness checks pass.
3. Untrusted PDF bytes only reach pdftotext once the Ministry's signature is verified.

Nothing here writes to disk or logs document contents; results carry reason codes only.
"""
from __future__ import annotations

import hashlib
import logging
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from io import BytesIO
from typing import Callable

from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko.sign.validation.status import SignatureCoverageLevel
from pyhanko_certvalidator import ValidationContext

from . import config, fields

# Silence noisy internal tracebacks from pyhanko when certificates or CRLs fail validation.
logging.getLogger("pyhanko").setLevel(logging.CRITICAL)
logging.getLogger("pyhanko_certvalidator").setLevel(logging.CRITICAL)

ACCEPTED, REVIEW, REJECTED = "accepted", "review", "rejected"

OID_CN = "2.5.4.3"
OID_ORG_ID = "2.5.4.97"


@dataclass(frozen=True)
class Result:
    status: str
    reason: str
    # Sensitive values: excluded from repr so they cannot leak into logs or tracebacks.
    am: str | None = field(default=None, repr=False)
    # SHA-256 of the raw signature bytes: unique per download and tamper-evident.
    replay_key: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class SignatureTimes:
    signer: datetime
    timestamp: datetime
    signature_sha256: str = field(default="", repr=False)
    revocation_unknown: bool = False


class _Reject(Exception):
    """Internal control-flow exception carrying a short rejection reason code."""


def _path_contains_ca(path, expected_sha256: str | None) -> bool:
    if expected_sha256 is None:
        return True
    if path is None:
        return False
    target = expected_sha256.upper()
    return any(
        hashlib.sha256(cert.dump()).hexdigest().upper() == target
        for cert in path.iter_certs(include_root=True)
    )


def _subject_values(cert, oid: str) -> list[str]:
    return [
        str(ava["value"].native)
        for rdn in cert.subject.chosen
        for ava in rdn
        if ava["type"].dotted == oid
    ]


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


def check_times(t: SignatureTimes, now: datetime) -> None:
    """Enforce freshness, future clock-drift tolerance, and signer/TSA agreement."""
    for dt in (t.signer, t.timestamp):
        if dt - now > config.FUTURE_TOLERANCE:
            raise _Reject("time_in_future")
        if now - dt > config.MAX_AGE:
            raise _Reject("stale")
    if abs(t.signer - t.timestamp) > config.MAX_SKEW:
        raise _Reject("time_mismatch")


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


def check_signature(data: bytes, trust: config.TrustConfig, now: datetime) -> SignatureTimes:
    """Validate the PDF signature, timestamp, freshness, and revocation status."""
    try:
        reader = PdfFileReader(BytesIO(data))
        sigs = reader.embedded_signatures
    except Exception:
        raise _Reject("malformed")

    if len(sigs) == 0:
        raise _Reject("no_signature")
    if len(sigs) > 1:
        raise _Reject("multiple_signatures")
    sig = sigs[0]

    # Step 1: Fast offline check of signature, chains, pins, coverage, and identity.
    try:
        local_st = _validate_sig(sig, trust, now, mode="soft-fail", fetch=False)
    except Exception:
        raise _Reject("signature_unverifiable")
    _check_local_status(local_st, trust)

    sig_bytes = sig.signer_info["signature"].native
    times = SignatureTimes(
        signer=local_st.signer_reported_dt,
        timestamp=local_st.timestamp_validity.timestamp,
        signature_sha256=hashlib.sha256(sig_bytes).hexdigest(),
    )

    # Step 2: Check freshness and clock skew before making any live OCSP/CRL requests.
    check_times(times, now)

    # Step 3: Enforce hard-fail revocation (fetches OCSP/CRL only for fresh, valid PDFs).
    revocation_unknown = _check_revocation(sig, trust, now)
    return SignatureTimes(
        signer=times.signer,
        timestamp=times.timestamp,
        signature_sha256=times.signature_sha256,
        revocation_unknown=revocation_unknown,
    )


def _pdftotext_bin() -> str:
    return (
        os.environ.get("PDFTOTEXT")
        or shutil.which("pdftotext")
        or "/opt/homebrew/bin/pdftotext"
    )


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


def verify_pdf(
    data: bytes,
    trust: config.TrustConfig | None = None,
    now: datetime | None = None,
    text_extractor: Callable[[bytes], str] = extract_text,
) -> Result:
    """Full verification pipeline for an Academic ID PDF."""
    now = now or datetime.now(timezone.utc)
    if len(data) > config.MAX_BYTES:
        return Result(REJECTED, "too_large")
    if not data.startswith(b"%PDF-"):
        return Result(REJECTED, "not_pdf")

    try:
        times = check_signature(data, trust or config.default_trust(), now)
    except _Reject as r:
        return Result(REJECTED, str(r))

    try:
        layout_text = text_extractor(data)
        raw_text = (
            extract_text(data, layout=False)
            if text_extractor is extract_text
            else layout_text
        )
    except Exception:
        return Result(REVIEW, "text_unreadable")

    try:
        parsed = fields.parse(layout_text, raw_text)
    except fields.FieldError as e:
        return Result(REVIEW, str(e))
    finally:
        del layout_text, raw_text

    if not parsed.role_ok:
        return Result(REVIEW, "not_undergraduate")
    if not parsed.institution_ok:
        return Result(REVIEW, "wrong_department")
    if parsed.expiry is None:
        return Result(REVIEW, "expiry_unreadable")
    if parsed.expiry < now.date():
        return Result(REVIEW, "expired")
    if not parsed.am:
        return Result(REVIEW, "am_unreadable")
    if times.revocation_unknown:
        return Result(REVIEW, "revocation_unavailable")

    return Result(ACCEPTED, "ok", am=parsed.am, replay_key=times.signature_sha256)


def signature_times(data: bytes, trust: config.TrustConfig | None = None) -> SignatureTimes:
    """Test/diagnostic helper: read validated signing and timestamp times."""
    trust = trust or config.default_trust()
    reader = PdfFileReader(BytesIO(data))
    st = _validate_sig(
        reader.embedded_signatures[0],
        trust,
        datetime.now(timezone.utc),
        mode="soft-fail",
        fetch=False,
    )
    return SignatureTimes(
        signer=st.signer_reported_dt,
        timestamp=st.timestamp_validity.timestamp,
    )
