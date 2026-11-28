"""Throwaway PKI that mimics the real chain shape (eSeal under one root, TSA under another)."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from io import BytesIO

from asn1crypto import keys as a_keys
from asn1crypto import x509 as a_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import signers
from pyhanko.sign.timestamps.dummy_client import DummyTimeStamper
from pyhanko_certvalidator.registry import SimpleCertificateStore

from app.config import TrustConfig

ORG_ID = x509.ObjectIdentifier("2.5.4.97")
NOW = datetime.now(timezone.utc)


@dataclass
class Node:
    key: rsa.RSAPrivateKey
    cert: x509.Certificate

    @property
    def a_cert(self) -> a_x509.Certificate:
        return a_x509.Certificate.load(self.cert.public_bytes(serialization.Encoding.DER))

    @property
    def a_key(self) -> a_keys.PrivateKeyInfo:
        return a_keys.PrivateKeyInfo.load(self.key.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))


def _name(cn: str, org_id: str | None = None) -> x509.Name:
    attrs = [x509.NameAttribute(NameOID.COUNTRY_NAME, "GR")]
    if org_id:
        attrs.append(x509.NameAttribute(ORG_ID, org_id))
    attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, cn))
    return x509.Name(attrs)


def make(cn: str, issuer: Node | None = None, *, ca: bool = False, org_id: str | None = None,
         tsa: bool = False, crl_url: str | None = None) -> Node:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = _name(cn, org_id)
    b = (x509.CertificateBuilder()
         .subject_name(subject)
         .issuer_name(issuer.cert.subject if issuer else subject)
         .public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(NOW - timedelta(days=1))
         .not_valid_after(NOW + timedelta(days=365))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False))
    if issuer:
        b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
            issuer.key.public_key()), critical=False)
    if crl_url:
        b = b.add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
            full_name=[x509.UniformResourceIdentifier(crl_url)], relative_name=None,
            reasons=None, crl_issuer=None)]), critical=False)
    if ca:
        b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                            critical=True)
    elif tsa:
        b = b.add_extension(x509.KeyUsage(True, True, False, False, False, False, False, False, False),
                            critical=True)
        b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
    else:
        b = b.add_extension(x509.KeyUsage(True, True, False, False, False, False, False, False, False),
                            critical=True)
    cert = b.sign((issuer or Node(key, None)).key, hashes.SHA256())  # type: ignore[arg-type]
    return Node(key, cert)


def fingerprint(node: Node) -> str:
    return hashlib.sha256(node.cert.public_bytes(serialization.Encoding.DER)).hexdigest().upper()


class PKI:
    def __init__(self, org_id: str = "VATEL-997001671", cn: str = "Ministry of Digital Governance",
                 leaf_crl: bool = False):
        self.sig_root = make("Test Seal Root", ca=True)
        self.sig_inter = make("Test Seal Intermediate", self.sig_root, ca=True)
        self.leaf = make(cn, self.sig_inter, org_id=org_id,
                         crl_url="http://crl.invalid/seal.crl" if leaf_crl else None)
        self.tsa_root = make("Test TSA Root", ca=True)
        self.tsa_inter = make("Test TSA Issuing CA", self.tsa_root, ca=True)
        self.tsa = make("Test TSU", self.tsa_inter, tsa=True)

    def trust(self, **over) -> TrustConfig:
        kw = dict(signer_roots=(self.sig_root.a_cert,), tsa_roots=(self.tsa_root.a_cert,),
                  tsa_intermediates=(self.tsa_inter.a_cert,),
                  signer_required_ca=fingerprint(self.sig_inter),
                  tsa_required_ca=fingerprint(self.tsa_inter),
                  fetch_revocation=False)
        kw.update(over)
        return TrustConfig(**kw)

    def crl(self, revoke_leaf: bool) -> bytes:
        """CRL from the seal intermediate, optionally listing the leaf as revoked."""
        b = (x509.CertificateRevocationListBuilder()
             .issuer_name(self.sig_inter.cert.subject)
             .last_update(NOW - timedelta(hours=1))
             .next_update(NOW + timedelta(days=7))
             .add_extension(x509.CRLNumber(1), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                 self.sig_inter.key.public_key()), critical=False))
        if revoke_leaf:
            b = b.add_revoked_certificate(
                x509.RevokedCertificateBuilder().serial_number(self.leaf.cert.serial_number)
                .revocation_date(NOW - timedelta(minutes=30)).build())
        return b.sign(self.sig_inter.key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    def sign(self, pdf: bytes, ts_dt: datetime | None = None, timestamp: bool = True) -> bytes:
        signer = signers.SimpleSigner(
            signing_cert=self.leaf.a_cert, signing_key=self.leaf.a_key,
            cert_registry=SimpleCertificateStore.from_certs([self.sig_inter.a_cert]))
        ts = None
        if timestamp:
            ts = DummyTimeStamper(tsa_cert=self.tsa.a_cert, tsa_key=self.tsa.a_key,
                                  certs_to_embed=SimpleCertificateStore.from_certs([]),
                                  fixed_dt=ts_dt)
        out = BytesIO()
        signers.sign_pdf(IncrementalPdfFileWriter(BytesIO(pdf)),
                         signers.PdfSignatureMetadata(field_name="Signature1", md_algorithm="sha256"),
                         signer=signer, timestamper=ts, output=out)
        return out.getvalue()


def blank_pdf() -> bytes:
    objs = [b"<</Type/Catalog/Pages 2 0 R>>", b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
            b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 300 100]/Contents 4 0 R"
            b"/Resources<</Font<</F1 5 0 R>>>>>>", None,
            b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>"]
    s = b"BT /F1 12 Tf 10 50 Td (TEST DOCUMENT) Tj ET"
    objs[3] = b"<</Length %d>>stream\n" % len(s) + s + b"\nendstream"
    out = b"%PDF-1.7\n"
    offs = []
    for i, o in enumerate(objs):
        offs.append(len(out))
        out += b"%d 0 obj\n" % (i + 1) + o + b"\nendobj\n"
    x = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offs)
    out += b"trailer<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, x)
    return out
