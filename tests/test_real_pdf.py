"""Opt-in tests against the owner's real Academic ID PDF.

    REAL_PDF=/path/to/file.pdf uv run pytest tests/test_real_pdf.py

PRIVACY: these tests read the file into memory only and assert on status/reason
codes only. They never print, log, copy or write any part of the document.
Assertions are written so that pytest's failure output cannot show content.
Revocation is checked online: the tests contact HARICA's and APED's OCSP/CRL
servers, sending only the Ministry's and APED's certificate serial numbers.
"""
import os
from datetime import timedelta
from pathlib import Path

import pytest

from app import config
from app.verify import ACCEPTED, REJECTED, extract_text, signature_times, verify_pdf

REAL = os.environ.get("REAL_PDF")
pytestmark = pytest.mark.skipif(not REAL, reason="set REAL_PDF to run")


@pytest.fixture(scope="module")
def data() -> bytes:
    return Path(REAL).read_bytes()


@pytest.fixture(scope="module")
def fresh_now(data):
    """A moment one minute after the document's trusted timestamp."""
    t = signature_times(data)
    return max(t.signer, t.timestamp) + timedelta(minutes=1)


def outcome(r) -> str:
    return f"{r.status}:{r.reason}"


def test_real_pdf_accepted_when_fresh(data, fresh_now):
    got = outcome(verify_pdf(data, now=fresh_now))
    assert got == "accepted:ok"


def test_real_pdf_replay_key_is_stable(data, fresh_now):
    a = verify_pdf(data, now=fresh_now)
    b = verify_pdf(data, now=fresh_now)
    same = a.replay_key is not None and a.replay_key == b.replay_key
    looks_like_hash = bool(a.replay_key) and len(a.replay_key) == 64
    assert same and looks_like_hash


def test_real_pdf_rejected_now_as_stale(data):
    got = outcome(verify_pdf(data))
    assert got == "rejected:stale"


def test_real_pdf_with_appended_bytes_rejected(data, fresh_now):
    r = verify_pdf(data + b"\n%%EOF\n", now=fresh_now)
    assert r.status == REJECTED, outcome(r)


def test_real_pdf_with_flipped_byte_rejected(data, fresh_now):
    from pyhanko.pdf_utils.reader import PdfFileReader
    from io import BytesIO
    br = PdfFileReader(BytesIO(data)).embedded_signatures[0].byte_range
    i = br[0] + br[1] // 2  # middle of the first signed range
    tampered = bytearray(data)
    tampered[i] ^= 0x01
    r = verify_pdf(bytes(tampered), now=fresh_now)
    assert r.status == REJECTED, outcome(r)


def test_real_pdf_with_unrelated_trust_root_rejected(data, fresh_now):
    from pki import PKI
    other = PKI()
    trust = config.TrustConfig(signer_roots=(other.sig_root.a_cert,),
                               tsa_roots=config.default_trust().tsa_roots,
                               tsa_intermediates=config.default_trust().tsa_intermediates)
    got = outcome(verify_pdf(data, trust=trust, now=fresh_now))
    assert got == "rejected:untrusted_chain"


def test_real_pdf_with_unrelated_tsa_root_rejected(data, fresh_now):
    from pki import PKI
    other = PKI()
    trust = config.TrustConfig(signer_roots=config.default_trust().signer_roots,
                               tsa_roots=(other.tsa_root.a_cert,))
    got = outcome(verify_pdf(data, trust=trust, now=fresh_now))
    assert got == "rejected:timestamp_untrusted"


def test_pdftotext_reads_from_stdin(data):
    nonempty = bool(extract_text(data).strip())
    assert nonempty
