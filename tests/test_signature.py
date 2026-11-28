"""Signature rules against a throwaway PKI (no real document involved)."""
import re
from datetime import datetime, timedelta, timezone

import pytest

from app import config
from app.verify import ACCEPTED, REJECTED, REVIEW, verify_pdf
from conftest import FAKE_TEXT
from pki import PKI, blank_pdf


@pytest.fixture(scope="module")
def pki():
    return PKI()


@pytest.fixture(scope="module")
def signed(pki):
    return pki.sign(blank_pdf())


def run(data, trust, now=None, text=FAKE_TEXT):
    return verify_pdf(data, trust=trust, now=now or datetime.now(timezone.utc),
                      text_extractor=lambda _b: text)


def test_valid_signature_with_good_fields_is_accepted(pki, signed):
    r = run(signed, pki.trust())
    assert (r.status, r.reason) == (ACCEPTED, "ok")
    assert r.am == "1099999"
    assert re.fullmatch(r"[0-9a-f]{64}", r.replay_key)


def test_result_repr_hides_sensitive_values(pki, signed):
    r = run(signed, pki.trust())
    assert "1099999" not in repr(r) and r.replay_key not in repr(r)


def test_replay_key_same_file_same_key_new_download_new_key(pki, signed):
    # Both runs see the same text (same document code); only the signature differs.
    a = run(signed, pki.trust())
    again = run(signed, pki.trust())
    fresh = run(pki.sign(blank_pdf()), pki.trust())
    assert a.status == fresh.status == ACCEPTED
    assert a.replay_key == again.replay_key
    assert a.replay_key != fresh.replay_key


def test_valid_signature_with_wrong_role_goes_to_review(pki, signed):
    r = run(signed, pki.trust(), text=FAKE_TEXT.replace("ΠΡΟΠΤΥΧΙΑΚΟΣ", "ΜΕΤΑΠΤΥΧΙΑΚΟΣ"))
    assert (r.status, r.reason) == (REVIEW, "not_undergraduate")


def test_expired_goes_to_review(pki, signed):
    r = run(signed, pki.trust(), text=FAKE_TEXT.replace("31/08/2099", "31/08/2020"))
    assert (r.status, r.reason) == (REVIEW, "expired")


def test_appended_bytes_rejected(pki, signed):
    r = run(signed + b"\n% appended\n", pki.trust())
    assert r.status == REJECTED


def test_incremental_update_after_signing_rejected(pki, signed):
    from io import BytesIO
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    w = IncrementalPdfFileWriter(BytesIO(signed))
    w.root["/Lang"] = __import__("pyhanko.pdf_utils.generic", fromlist=["x"]).TextStringObject("el")
    w.update_root()
    out = BytesIO()
    w.write(out)
    r = run(out.getvalue(), pki.trust())
    assert (r.status, r.reason) == (REJECTED, "not_whole_file")


def test_flipped_byte_rejected(pki, signed):
    i = signed.index(b"TEST DOCUMENT")
    tampered = bytearray(signed)
    tampered[i] ^= 0x01
    r = run(bytes(tampered), pki.trust())
    assert (r.status, r.reason) == (REJECTED, "signature_broken")


def test_unrelated_root_rejected(pki, signed):
    other = PKI()
    r = run(signed, pki.trust(signer_roots=(other.sig_root.a_cert,)))
    assert (r.status, r.reason) == (REJECTED, "untrusted_chain")


def test_signer_root_is_not_trusted_for_timestamps(pki, signed):
    r = run(signed, pki.trust(tsa_roots=(pki.sig_root.a_cert,), tsa_intermediates=()))
    assert (r.status, r.reason) == (REJECTED, "timestamp_untrusted")


def test_tsa_root_is_not_trusted_for_signatures(pki, signed):
    r = run(signed, pki.trust(signer_roots=(pki.tsa_root.a_cert,)))
    assert (r.status, r.reason) == (REJECTED, "untrusted_chain")


def test_wrong_org_id_rejected():
    p = PKI(org_id="VATEL-000000000")
    r = run(p.sign(blank_pdf()), p.trust())
    assert (r.status, r.reason) == (REJECTED, "wrong_signer")


def test_wrong_cn_rejected():
    p = PKI(cn="University of Patras")
    r = run(p.sign(blank_pdf()), p.trust())
    assert (r.status, r.reason) == (REJECTED, "wrong_signer")


def test_no_timestamp_rejected(pki):
    r = run(pki.sign(blank_pdf(), timestamp=False), pki.trust())
    assert (r.status, r.reason) == (REJECTED, "timestamp_missing")


def test_stale_rejected(pki, signed):
    r = run(signed, pki.trust(),
            now=datetime.now(timezone.utc) + config.MAX_AGE + timedelta(minutes=1))
    assert (r.status, r.reason) == (REJECTED, "stale")


def test_just_inside_the_window_still_fresh(pki, signed):
    r = run(signed, pki.trust(),
            now=datetime.now(timezone.utc) + config.MAX_AGE - timedelta(minutes=1))
    assert r.status == ACCEPTED


def test_future_rejected(pki, signed):
    r = run(signed, pki.trust(), now=datetime.now(timezone.utc) - timedelta(minutes=5))
    assert r.status == REJECTED and r.reason in ("time_in_future", "untrusted_chain",
                                                  "timestamp_untrusted")


def test_timestamp_far_from_signing_time_rejected(pki):
    data = pki.sign(blank_pdf(), ts_dt=datetime.now(timezone.utc) - timedelta(minutes=5))
    r = run(data, pki.trust())
    assert (r.status, r.reason) == (REJECTED, "time_mismatch")


def test_unsigned_pdf_rejected(pki):
    r = run(blank_pdf(), pki.trust())
    assert (r.status, r.reason) == (REJECTED, "no_signature")


def test_not_a_pdf_rejected(pki):
    assert run(b"hello", pki.trust()).reason == "not_pdf"


def test_too_large_rejected(pki):
    assert run(b"%PDF-" + b"0" * config.MAX_BYTES, pki.trust()).reason == "too_large"


def test_pinned_production_roots_load():
    t = config.default_trust()
    assert len(t.signer_roots) == 1 and len(t.tsa_roots) == 1


def test_production_roots_reject_test_pki(signed):
    r = verify_pdf(signed, now=datetime.now(timezone.utc), text_extractor=lambda _b: FAKE_TEXT)
    assert (r.status, r.reason) == (REJECTED, "untrusted_chain")


# --- revocation (offline: CRLs are supplied, nothing is fetched) ---

@pytest.fixture(scope="module")
def crl_pki():
    p = PKI(leaf_crl=True)
    return p, p.sign(blank_pdf())


def test_revoked_signer_rejected(crl_pki):
    p, data = crl_pki
    r = run(data, p.trust(crls=(p.crl(revoke_leaf=True),)))
    assert (r.status, r.reason) == (REJECTED, "revoked")


def test_not_revoked_signer_accepted(crl_pki):
    p, data = crl_pki
    r = run(data, p.trust(crls=(p.crl(revoke_leaf=False),)))
    assert (r.status, r.reason) == (ACCEPTED, "ok")


def test_revocation_status_unavailable_goes_to_review(crl_pki):
    p, data = crl_pki
    r = run(data, p.trust())  # leaf names a CRL, none supplied, fetching off
    assert (r.status, r.reason) == (REVIEW, "revocation_unavailable")


def test_stale_beats_revocation_unavailable(crl_pki):
    p, data = crl_pki
    r = run(data, p.trust(), now=datetime.now(timezone.utc) + config.MAX_AGE + timedelta(minutes=1))
    assert (r.status, r.reason) == (REJECTED, "stale")


# --- issuing CA pins (the services listed in the EU Trusted List) ---

def test_signer_chain_must_pass_through_pinned_issuing_ca(pki, signed):
    r = run(signed, pki.trust(signer_required_ca="00" * 32))
    assert (r.status, r.reason) == (REJECTED, "wrong_issuing_ca")


def test_timestamp_chain_must_pass_through_pinned_tsa_ca(pki, signed):
    r = run(signed, pki.trust(tsa_required_ca="00" * 32))
    assert (r.status, r.reason) == (REJECTED, "timestamp_wrong_issuing_ca")


def test_production_issuing_ca_pins_load():
    t = config.default_trust()
    assert t.signer_required_ca == config.HARICA_ESEAL_CA_SHA256
    assert t.tsa_required_ca == config.APED_TSA_CA_SHA256
    assert len(t.signer_intermediates) == 1 and t.fetch_revocation


def test_revocation_unavailable_still_reports_field_problems_first(crl_pki):
    p, data = crl_pki
    r = run(data, p.trust(), text=FAKE_TEXT.replace("ΠΡΟΠΤΥΧΙΑΚΟΣ", "ΜΕΤΑΠΤΥΧΙΑΚΟΣ"))
    assert (r.status, r.reason) == (REVIEW, "not_undergraduate")



def test_default_window_is_one_hour_and_replay_memory_outlives_it():
    from datetime import timedelta as td
    assert config.MAX_AGE == td(hours=1)
    assert config.replay_ttl_seconds() > config.MAX_AGE.total_seconds()
    assert config.max_age_text() == "1 hour"


def test_window_override(monkeypatch):
    from datetime import timedelta as td
    monkeypatch.setattr(config, "MAX_AGE", config.MAX_AGE)
    config.set_max_age_minutes("10080")
    assert config.MAX_AGE == td(days=7) and config.max_age_text() == "168 hours"
    config.set_max_age_minutes(None)
    assert config.MAX_AGE == td(days=7)
