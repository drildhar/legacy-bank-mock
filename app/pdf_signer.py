"""
Bank Nusantara — ISO 32000-1 PDF Digital Signature & Verification Engine (Assignment 3).

Implements PDF digital signing and verification from first principles:
- Self-signed X.509 v3 certificate generation from the customer's RSA-2048 keypair
  (using `cryptography.x509`).
- Standard ISO 32000-1 PDF Incremental Update supporting both classic `xref` tables
  and PDF 1.5+ cross-reference streams (`/Type /XRef`), embedding `/FT /Sig` widget
  and `/Type /Sig` dictionary (`/Filter /Adobe.PPKLite`, `/SubFilter /adbe.pkcs7.detached`).
- Exact `/ByteRange` calculation, `SHA-256` hashing, and `RSASSA-PKCS1-v1_5` signing
  using `PyCryptodome`.
- RFC 5652 DER-encoded detached CMS/PKCS#7 `SignedData` serialization/deserialization
  using `asn1crypto` (with `signedAttrs`: `contentType`, `signingTime`, `messageDigest`).
- Custom raw-byte `/ByteRange` + `/Contents` parser and full cryptographic verifier
  detecting body tampering, post-EOF appended bytes, invalid signatures, and owner mismatch.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import os
import re
from io import BytesIO
from typing import Any, Dict, List, Optional, Tuple

import requests
from asn1crypto import algos, cms, core, tsp, x509 as asn1_x509
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pypdf import PdfReader
from pypdf.generic import (
    ArrayObject,
    DictionaryObject,
    IndirectObject,
    NameObject,
    NumberObject,
)

from app.crypto_engine import get_public_key_fingerprint


# Reserved hex placeholder length for /Contents <...> (16,384 bytes = 32,768 hex chars)
# Sized to comfortably hold CMS SignedData + full RFC 3161 TimeStampToken certificate chains.
SIGNATURE_PLACEHOLDER_BYTES = 16384
SIGNATURE_PLACEHOLDER_HEX_LEN = SIGNATURE_PLACEHOLDER_BYTES * 2
BYTERANGE_PLACEHOLDER = b"[0 0000000000 0000000000 0000000000]"
DEFAULT_TSA_URL = "http://timestamp.digicert.com"

# Process-local RFC 3161 TSA credentials (used when BN_TSA_URL=local or as offline fallback)
_LOCAL_TSA_CREDS: Optional[Tuple[bytes, bytes]] = None


# =====================================================================
# Low-Level Helpers
# =====================================================================

def _coerce_pem_bytes(pem: bytes | str) -> bytes:
    """Normalize a PEM string or bytes into stripped ASCII/UTF-8 bytes."""
    if isinstance(pem, str):
        return pem.strip().encode("utf-8")
    return bytes(pem).strip()


def _pdf_escape_string(text: str) -> bytes:
    """Escape a string for safe inclusion inside a PDF literal string `(...)`."""
    safe = (
        text.replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
        .replace("\r", "\\r")
        .replace("\n", "\\n")
    )
    return safe.encode("latin-1", errors="replace")


def _pdf_unescape_string(raw: bytes) -> str:
    """Unescape a PDF literal string extracted from a signature dictionary."""
    text = raw.decode("latin-1", errors="replace")
    text = (
        text.replace("\\n", "\n")
        .replace("\\r", "\r")
        .replace("\\(", "(")
        .replace("\\)", ")")
        .replace("\\\\", "\\")
    )
    return text


def _serialize_pdf_object(obj: Any) -> bytes:
    """Serialize a pypdf generic object (DictionaryObject, ArrayObject, etc.) to PDF bytes."""
    buf = BytesIO()
    obj.write_to_stream(buf)
    return buf.getvalue()


def _find_last_startxref(pdf_bytes: bytes) -> int:
    """Locate the byte offset pointed to by the final `startxref` in a PDF."""
    eof_idx = pdf_bytes.rfind(b"%%EOF")
    if eof_idx == -1:
        raise ValueError("Invalid PDF structure: missing %%EOF marker")
    matches = list(re.finditer(rb"startxref\s+(\d+)", pdf_bytes[:eof_idx]))
    if not matches:
        raise ValueError("Invalid PDF structure: missing startxref marker")
    return int(matches[-1].group(1))


def _open_pdf_reader(raw_pdf: bytes) -> PdfReader:
    """
    Open a PdfReader on `raw_pdf`. If a producer inserted comment lines between
    `startxref <offset>` and `%%EOF` (such as synthetic padded PDFs), creates a
    read-only view ending cleanly right after `startxref <offset>` without shifting
    any object offsets.
    """
    try:
        return PdfReader(BytesIO(raw_pdf))
    except Exception:
        eof_idx = raw_pdf.rfind(b"%%EOF")
        if eof_idx == -1:
            raise
        matches = list(re.finditer(rb"startxref\s+(\d+)", raw_pdf[:eof_idx]))
        if not matches:
            raise
        cleaned = raw_pdf[: matches[-1].end()] + b"\n%%EOF\n"
        return PdfReader(BytesIO(cleaned))


def _is_xref_stream_pdf(pdf_bytes: bytes, prev_startxref: int) -> bool:
    """Return True if the previous xref at `prev_startxref` is a PDF 1.5+ XRef stream."""
    tail = pdf_bytes[prev_startxref : prev_startxref + 32].lstrip()
    if tail.startswith(b"xref"):
        return False
    if re.match(rb"\d+\s+\d+\s+obj\b", tail) and b"/XRef" in pdf_bytes[prev_startxref : prev_startxref + 256]:
        return True
    window = pdf_bytes[prev_startxref : prev_startxref + 64]
    return b"xref\n" not in window and b"xref\r" not in window


def _normalize_xref_entries(
    obj_offsets: List[Tuple[int, int] | Tuple[int, int, int]],
) -> List[Tuple[int, int, int]]:
    """Normalize `(obj_num, offset)` or `(obj_num, offset, gen)` entries and sort by obj_num."""
    normalized: List[Tuple[int, int, int]] = []
    for entry in obj_offsets:
        if len(entry) == 2:
            normalized.append((int(entry[0]), int(entry[1]), 0))
        else:
            normalized.append((int(entry[0]), int(entry[1]), int(entry[2])))
    return sorted(normalized, key=lambda x: x[0])


def _build_classic_xref_section(
    obj_offsets: List[Tuple[int, int] | Tuple[int, int, int]],
    total_size: int,
    root_ref: Tuple[int, int],
    prev_startxref: int,
    info_ref: Optional[Tuple[int, int]] = None,
    doc_id_bytes: Optional[bytes] = None,
) -> bytes:
    """
    Build a standards-compliant ISO 32000-1 classic incremental `xref` table,
    `trailer` dictionary, `startxref`, and `%%EOF`.
    """
    sorted_entries = _normalize_xref_entries(obj_offsets)

    # Group contiguous object numbers into xref subsections
    subsections: List[List[Tuple[int, int, int]]] = []
    for entry in sorted_entries:
        if not subsections or entry[0] != subsections[-1][-1][0] + 1:
            subsections.append([entry])
        else:
            subsections[-1].append(entry)

    parts = [b"xref\n"]
    for group in subsections:
        start_num = group[0][0]
        count = len(group)
        parts.append(f"{start_num} {count}\n".encode("ascii"))
        for _, offset, gen in group:
            # ISO 32000-1 §7.5.4: each xref entry MUST be exactly 20 bytes:
            # 10-digit offset (10) + SP (1) + 5-digit gen (5) + SP (1) + 'n' (1) + CRLF (2) = 20 bytes
            entry_bytes = f"{offset:010d} {gen:05d} n\r\n".encode("ascii")
            if len(entry_bytes) != 20:
                raise ValueError(f"XRef entry must be exactly 20 bytes, got {len(entry_bytes)}")
            parts.append(entry_bytes)

    trailer_entries = [
        f"/Size {total_size}".encode("ascii"),
        f"/Root {root_ref[0]} {root_ref[1]} R".encode("ascii"),
        f"/Prev {prev_startxref}".encode("ascii"),
    ]
    if info_ref is not None:
        trailer_entries.append(f"/Info {info_ref[0]} {info_ref[1]} R".encode("ascii"))
    if doc_id_bytes is not None:
        trailer_entries.append(b"/ID " + doc_id_bytes)

    parts.append(b"trailer\n<<\n" + b"\n".join(trailer_entries) + b"\n>>\n")
    return b"".join(parts)


def _build_xref_stream_object(
    xref_obj_num: int,
    xref_offset: int,
    obj_offsets: List[Tuple[int, int] | Tuple[int, int, int]],
    total_size: int,
    root_ref: Tuple[int, int],
    prev_startxref: int,
    info_ref: Optional[Tuple[int, int]] = None,
    doc_id_bytes: Optional[bytes] = None,
) -> bytes:
    """
    Build a standards-compliant ISO 32000-1 §7.5.8 Cross-Reference Stream object
    for incremental updates on PDF 1.5+ documents whose previous xref is a stream.
    Uses uncompressed binary rows with /W [1 4 1] (type, 4-byte offset, 1-byte gen).
    """
    all_entries = _normalize_xref_entries(list(obj_offsets) + [(xref_obj_num, xref_offset, 0)])

    # Build /Index [start1 count1 start2 count2 ...] and binary stream data
    subsections: List[List[Tuple[int, int, int]]] = []
    for entry in all_entries:
        if not subsections or entry[0] != subsections[-1][-1][0] + 1:
            subsections.append([entry])
        else:
            subsections[-1].append(entry)

    index_nums: List[str] = []
    stream_rows = bytearray()
    for group in subsections:
        index_nums.append(str(group[0][0]))
        index_nums.append(str(len(group)))
        for _, offset, gen in group:
            stream_rows.append(1)  # Type 1: uncompressed in-use object
            stream_rows.extend(offset.to_bytes(4, "big"))
            stream_rows.append(gen & 0xFF)

    stream_data = bytes(stream_rows)
    dict_entries = [
        b"/Type /XRef",
        f"/Size {total_size}".encode("ascii"),
        b"/W [1 4 1]",
        f"/Index [{' '.join(index_nums)}]".encode("ascii"),
        f"/Root {root_ref[0]} {root_ref[1]} R".encode("ascii"),
        f"/Prev {prev_startxref}".encode("ascii"),
        f"/Length {len(stream_data)}".encode("ascii"),
    ]
    if info_ref is not None:
        dict_entries.append(f"/Info {info_ref[0]} {info_ref[1]} R".encode("ascii"))
    if doc_id_bytes is not None:
        dict_entries.append(b"/ID " + doc_id_bytes)

    return (
        f"{xref_obj_num} 0 obj\n<<\n".encode("ascii")
        + b"\n".join(dict_entries)
        + b"\n>>\nstream\n"
        + stream_data
        + b"\nendstream\nendobj\n"
    )


# =====================================================================
# 1. Self-Signed X.509 v3 Certificate Generation
# =====================================================================

def generate_user_x509_cert(
    private_key_pem: bytes | str,
    username: str,
    email: str,
) -> bytes:
    """
    Generate a DER-encoded self-signed X.509 v3 certificate bound to the user's
    RSA-2048 keypair with:
      - CN = username
      - O  = "Bank Nusantara Customer Vault"
      - emailAddress = email
      - KeyUsage = digitalSignature, nonRepudiation (content_commitment)

    Returns:
        DER-encoded X.509 certificate bytes.
    """
    priv_bytes = _coerce_pem_bytes(private_key_pem)
    private_key = serialization.load_pem_private_key(priv_bytes, password=None)
    public_key = private_key.public_key()

    now = datetime.datetime.now(datetime.timezone.utc)
    attrs = [
        x509.NameAttribute(NameOID.COUNTRY_NAME, "ID"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Bank Nusantara Customer Vault"),
        x509.NameAttribute(NameOID.COMMON_NAME, username),
    ]
    if email:
        attrs.append(x509.NameAttribute(NameOID.EMAIL_ADDRESS, email))

    subject = issuer = x509.Name(attrs)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=730))
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,  # RFC 5280 nonRepudiation
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(public_key),
            critical=False,
        )
    )

    if email:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.RFC822Name(email)]),
            critical=False,
        )

    cert = builder.sign(private_key=private_key, algorithm=hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


# =====================================================================
# 2. RFC 3161 Time Stamping Authority (TSA) Client, Local Issuer & Verifier
# =====================================================================

_CRYPTO_HASH_ALGS = {
    "sha256": (hashlib.sha256, hashes.SHA256),
    "sha384": (hashlib.sha384, hashes.SHA384),
    "sha512": (hashlib.sha512, hashes.SHA512),
    "sha1": (hashlib.sha1, hashes.SHA1),
}


def _get_local_tsa_credentials() -> Tuple[bytes, bytes]:
    """
    Lazily generate and cache an RSA-2048 keypair and self-signed X.509 v3
    TSA certificate with critical `id-kp-timeStamping` Extended Key Usage (RFC 3161 §2.3).
    """
    global _LOCAL_TSA_CREDS
    if _LOCAL_TSA_CREDS is not None:
        return _LOCAL_TSA_CREDS

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "ID"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Bank Nusantara Customer Vault"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Bank Nusantara Internal RFC 3161 TSA"),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=730))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .sign(private_key=private_key, algorithm=hashes.SHA256())
    )
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    _LOCAL_TSA_CREDS = (priv_pem, cert_der)
    return _LOCAL_TSA_CREDS


def issue_local_rfc3161_timestamp(ts_req_der: bytes) -> bytes:
    """
    Process a DER-encoded RFC 3161 `TimeStampReq` and return a DER-encoded
    `TimeStampResp` signed by the Bank Nusantara internal TSA keypair.
    """
    req = tsp.TimeStampReq.load(ts_req_der)
    msg_imprint = req["message_imprint"]
    nonce_val = req["nonce"].native

    priv_pem, cert_der = _get_local_tsa_credentials()
    asn1_cert = asn1_x509.Certificate.load(cert_der)
    cert_sha256 = hashlib.sha256(cert_der).digest()

    now_utc = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    serial_num = int.from_bytes(os.urandom(16), "big") >> 1

    tst_info_fields: Dict[str, Any] = {
        "version": "v1",
        "policy": "1.3.6.1.4.1.55555.1.1",
        "message_imprint": msg_imprint,
        "serial_number": serial_num,
        "gen_time": now_utc,
        "tsa": tsp.GeneralName({"directory_name": asn1_cert["tbs_certificate"]["subject"]}),
    }
    if nonce_val is not None:
        tst_info_fields["nonce"] = int(nonce_val)

    tst_info = tsp.TSTInfo(tst_info_fields)
    tst_info_der = tst_info.dump()
    tst_info_digest = hashlib.sha256(tst_info_der).digest()

    signing_cert_v2 = tsp.SigningCertificateV2({
        "certs": [
            tsp.ESSCertIDv2({
                "hash_algorithm": algos.DigestAlgorithm({
                    "algorithm": "sha256",
                    "parameters": core.Null(),
                }),
                "cert_hash": cert_sha256,
            })
        ]
    })

    tsa_signed_attrs = cms.CMSAttributes([
        cms.CMSAttribute({"type": "content_type", "values": ["tst_info"]}),
        cms.CMSAttribute({"type": "signing_time", "values": [cms.Time({"utc_time": now_utc})]}),
        cms.CMSAttribute({"type": "message_digest", "values": [tst_info_digest]}),
        cms.CMSAttribute({"type": "signing_certificate_v2", "values": [signing_cert_v2]}),
    ])

    rsa_tsa_priv = RSA.import_key(priv_pem)
    tsa_sig_bytes = pkcs1_15.new(rsa_tsa_priv).sign(SHA256.new(tsa_signed_attrs.dump()))

    tsa_signer_info = cms.SignerInfo({
        "version": "v1",
        "sid": cms.SignerIdentifier({
            "issuer_and_serial_number": cms.IssuerAndSerialNumber({
                "issuer": asn1_cert["tbs_certificate"]["issuer"],
                "serial_number": asn1_cert["tbs_certificate"]["serial_number"],
            })
        }),
        "digest_algorithm": algos.DigestAlgorithm({
            "algorithm": "sha256",
            "parameters": core.Null(),
        }),
        "signed_attrs": tsa_signed_attrs,
        "signature_algorithm": algos.SignedDigestAlgorithm({
            "algorithm": "sha256_rsa",
            "parameters": core.Null(),
        }),
        "signature": tsa_sig_bytes,
    })

    encap_content = cms.EncapsulatedContentInfo({
        "content_type": "tst_info",
        "content": tst_info,
    })

    tst_signed_data = cms.SignedData({
        "version": "v3",
        "digest_algorithms": [
            algos.DigestAlgorithm({"algorithm": "sha256", "parameters": core.Null()})
        ],
        "encap_content_info": encap_content,
        "certificates": [asn1_cert],
        "signer_infos": [tsa_signer_info],
    })

    tst_content_info = cms.ContentInfo({
        "content_type": "signed_data",
        "content": tst_signed_data,
    })

    resp = tsp.TimeStampResp({
        "status": tsp.PKIStatusInfo({"status": "granted"}),
        "time_stamp_token": tst_content_info,
    })
    return resp.dump()


def _verify_cms_signature_with_cert(
    cert: x509.Certificate,
    signed_bytes: bytes,
    signature_bytes: bytes,
    digest_alg_name: str,
    sig_alg_name: str,
) -> None:
    """Verify an RSA or ECDSA CMS signature using `cryptography`."""
    if digest_alg_name not in _CRYPTO_HASH_ALGS:
        raise ValueError(f"Unsupported TSA digest algorithm: {digest_alg_name}")
    _, hash_cls = _CRYPTO_HASH_ALGS[digest_alg_name]
    pub_key = cert.public_key()

    if isinstance(pub_key, rsa.RSAPublicKey):
        if sig_alg_name == "rsassa_pss":
            pub_key.verify(
                signature_bytes,
                signed_bytes,
                padding.PSS(mgf=padding.MGF1(hash_cls()), salt_length=padding.PSS.MAX_LENGTH),
                hash_cls(),
            )
        else:
            pub_key.verify(signature_bytes, signed_bytes, padding.PKCS1v15(), hash_cls())
    elif isinstance(pub_key, ec.EllipticCurvePublicKey):
        pub_key.verify(signature_bytes, signed_bytes, ec.ECDSA(hash_cls()))
    else:
        raise ValueError(f"Unsupported TSA public key type: {type(pub_key).__name__}")


def _verify_tsa_token_content_info(
    tst_ci: cms.ContentInfo,
    signature_bytes: bytes,
    expected_nonce: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Cryptographically verify an RFC 3161 `TimeStampToken` (`ContentInfo(SignedData)`
    encapsulating `TSTInfo`) against the parent signature's `signature_bytes`.
    """
    if tst_ci["content_type"].native != "signed_data":
        raise ValueError("TimeStampToken ContentInfo is not SignedData")

    tst_sd = tst_ci["content"]
    encap = tst_sd["encap_content_info"]
    if encap["content_type"].native != "tst_info":
        raise ValueError(f"TimeStampToken encapContentType is {encap['content_type'].native}, expected tst_info")

    tst_info_der = encap["content"].contents
    tst_info = tsp.TSTInfo.load(tst_info_der)

    # 1. Verify TSTInfo.messageImprint matches hash(signature_bytes)
    mi = tst_info["message_imprint"]
    mi_alg = mi["hash_algorithm"]["algorithm"].native
    if mi_alg not in _CRYPTO_HASH_ALGS:
        raise ValueError(f"Unsupported TSA messageImprint hash algorithm: {mi_alg}")
    hash_fn, _ = _CRYPTO_HASH_ALGS[mi_alg]
    expected_imprint = hash_fn(signature_bytes).digest()
    actual_imprint = mi["hashed_message"].native
    if not hmac.compare_digest(expected_imprint, actual_imprint):
        raise ValueError("TSA TSTInfo messageImprint does not match signature bytes")

    # 2. Verify nonce if expected
    if expected_nonce is not None:
        resp_nonce = tst_info["nonce"].native
        if resp_nonce != expected_nonce:
            raise ValueError(f"TSA nonce mismatch (expected {expected_nonce}, got {resp_nonce})")

    # 3. Locate TSA signer certificate & enforce id-kp-timeStamping EKU (RFC 3161 §2.3)
    tst_signer_infos = tst_sd["signer_infos"]
    if len(tst_signer_infos) == 0:
        raise ValueError("TimeStampToken contains no SignerInfo")
    tst_si = tst_signer_infos[0]

    certs = tst_sd["certificates"]
    if certs is None or len(certs) == 0:
        raise ValueError("TimeStampToken contains no embedded TSA certificates")

    matched_asn1_cert: Optional[asn1_x509.Certificate] = None
    sid = tst_si["sid"]
    if sid.name == "issuer_and_serial_number":
        target_issuer = sid.chosen["issuer"].dump()
        target_serial = sid.chosen["serial_number"].native
        for c_choice in certs:
            if c_choice.name == "certificate":
                cand = c_choice.chosen
                if (
                    cand["tbs_certificate"]["issuer"].dump() == target_issuer
                    and cand["tbs_certificate"]["serial_number"].native == target_serial
                ):
                    matched_asn1_cert = cand
                    break
    elif sid.name == "subject_key_identifier":
        target_ski = sid.chosen.native
        for c_choice in certs:
            if c_choice.name == "certificate":
                cand = c_choice.chosen
                if cand.key_identifier == target_ski:
                    matched_asn1_cert = cand
                    break

    if matched_asn1_cert is None:
        raise ValueError("Unable to locate TSA signing certificate in TimeStampToken")

    tsa_cert = x509.load_der_x509_certificate(matched_asn1_cert.dump())
    try:
        eku = tsa_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound as e:
        raise ValueError("TSA certificate is missing ExtendedKeyUsage extension") from e
    if ExtendedKeyUsageOID.TIME_STAMPING not in eku:
        raise ValueError("TSA certificate lacks required id-kp-timeStamping ExtendedKeyUsage")

    # 4. Verify TSA SignerInfo messageDigest over TSTInfo DER + signature over signedAttrs
    tsa_digest_alg = tst_si["digest_algorithm"]["algorithm"].native
    if tsa_digest_alg not in _CRYPTO_HASH_ALGS:
        raise ValueError(f"Unsupported TSA SignerInfo digest algorithm: {tsa_digest_alg}")
    tsa_hash_fn, _ = _CRYPTO_HASH_ALGS[tsa_digest_alg]

    tsa_signed_attrs = tst_si["signed_attrs"]
    if tsa_signed_attrs is None or len(tsa_signed_attrs) == 0:
        raise ValueError("TSA SignerInfo is missing signedAttrs")

    tsa_msg_digest: Optional[bytes] = None
    for attr in tsa_signed_attrs:
        if attr["type"].native == "message_digest":
            tsa_msg_digest = attr["values"][0].native
            break
    if tsa_msg_digest is None:
        raise ValueError("TSA signedAttrs is missing messageDigest")
    if not hmac.compare_digest(tsa_hash_fn(tst_info_der).digest(), tsa_msg_digest):
        raise ValueError("TSA signedAttrs messageDigest does not match TSTInfo")

    tsa_sig_alg = tst_si["signature_algorithm"]["algorithm"].native
    tsa_sig_bytes = tst_si["signature"].native
    try:
        _verify_cms_signature_with_cert(
            cert=tsa_cert,
            signed_bytes=tsa_signed_attrs.untag().dump(),
            signature_bytes=tsa_sig_bytes,
            digest_alg_name=tsa_digest_alg,
            sig_alg_name=tsa_sig_alg,
        )
    except InvalidSignature as e:
        raise ValueError("Cryptographic TSA signature verification failed") from e

    gen_time = tst_info["gen_time"].native
    gen_time_iso = (
        gen_time.astimezone(datetime.timezone.utc).isoformat()
        if isinstance(gen_time, datetime.datetime)
        else str(gen_time)
    )
    cn_attrs = tsa_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    org_attrs = tsa_cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    tsa_authority = cn_attrs[0].value if cn_attrs else (org_attrs[0].value if org_attrs else "Unknown TSA")

    return {
        "tsa_valid": True,
        "tsa_gen_time": gen_time_iso,
        "tsa_authority": str(tsa_authority),
        "tsa_serial": str(tst_info["serial_number"].native),
    }


def request_rfc3161_timestamp(
    signature_bytes: bytes,
    tsa_url: Optional[str] = None,
    tsa_fallback: bool = True,
    tsa_timeout: float = 5.0,
) -> Tuple[Optional[cms.ContentInfo], Dict[str, Any]]:
    """
    Request a verified RFC 3161 `TimeStampToken` for `SHA256(signature_bytes)`.

    - When `tsa_url` is None, reads `BN_TSA_URL` env var (defaults to DigiCert RFC 3161 TSA).
    - `tsa_url="local"` uses the built-in Bank Nusantara RFC 3161 TSA authority.
    - `tsa_url="none"` disables timestamping.
    - If a remote TSA request fails and `tsa_fallback=True`, falls back cleanly to local TSA.
    """
    effective_url = tsa_url if tsa_url is not None else os.environ.get("BN_TSA_URL", DEFAULT_TSA_URL)
    effective_url = (effective_url or "").strip()

    if effective_url.lower() in ("", "none", "off", "disabled"):
        return None, {
            "tsa_present": False,
            "tsa_valid": None,
            "tsa_gen_time": None,
            "tsa_authority": None,
            "tsa_serial": None,
            "tsa_source": "disabled",
        }

    nonce = int.from_bytes(os.urandom(8), "big")
    ts_imprint = hashlib.sha256(signature_bytes).digest()
    req = tsp.TimeStampReq({
        "version": "v1",
        "message_imprint": tsp.MessageImprint({
            "hash_algorithm": algos.DigestAlgorithm({"algorithm": "sha256", "parameters": core.Null()}),
            "hashed_message": ts_imprint,
        }),
        "nonce": nonce,
        "cert_req": True,
    })
    req_der = req.dump()

    source_label = effective_url
    resp_der: bytes
    if effective_url.lower() == "local":
        resp_der = issue_local_rfc3161_timestamp(req_der)
        source_label = "local-bank-tsa"
    else:
        try:
            resp = requests.post(
                effective_url,
                data=req_der,
                headers={
                    "Content-Type": "application/timestamp-query",
                    "Accept": "application/timestamp-reply",
                },
                timeout=tsa_timeout,
            )
            resp.raise_for_status()
            resp_der = resp.content
        except Exception:
            if not tsa_fallback:
                raise
            resp_der = issue_local_rfc3161_timestamp(req_der)
            source_label = "local-bank-tsa (fallback)"

    try:
        ts_resp = tsp.TimeStampResp.load(resp_der)
        pki_status = ts_resp["status"]["status"].native
        if pki_status not in ("granted", "granted_with_mods"):
            raise ValueError(f"TSA rejected timestamp request with status '{pki_status}'")
        tst_ci = ts_resp["time_stamp_token"]
        if tst_ci is None:
            raise ValueError("TSA response missing timeStampToken")
        verified_meta = _verify_tsa_token_content_info(
            tst_ci=tst_ci,
            signature_bytes=signature_bytes,
            expected_nonce=nonce,
        )
    except Exception:
        if effective_url.lower() != "local" and tsa_fallback:
            resp_der = issue_local_rfc3161_timestamp(req_der)
            ts_resp = tsp.TimeStampResp.load(resp_der)
            tst_ci = ts_resp["time_stamp_token"]
            verified_meta = _verify_tsa_token_content_info(
                tst_ci=tst_ci,
                signature_bytes=signature_bytes,
                expected_nonce=nonce,
            )
            source_label = "local-bank-tsa (fallback)"
        else:
            raise

    return tst_ci, {
        "tsa_present": True,
        "tsa_valid": True,
        "tsa_gen_time": verified_meta["tsa_gen_time"],
        "tsa_authority": verified_meta["tsa_authority"],
        "tsa_serial": verified_meta["tsa_serial"],
        "tsa_source": source_label,
    }


# =====================================================================
# 3. CMS / PKCS#7 Detached SignedData Builder (PyCryptodome + asn1crypto)
# =====================================================================

def _build_detached_cms_signed_data(
    pdf_digest: bytes,
    private_key_pem: bytes,
    cert_der: bytes,
    signing_time: datetime.datetime,
    tsa_url: Optional[str] = None,
    tsa_fallback: bool = True,
    tsa_timeout: float = 5.0,
) -> Tuple[bytes, Dict[str, Any]]:
    """
    Construct a DER-encoded RFC 5652 CMS/PKCS#7 `ContentInfo(SignedData)`
    detached signature compatible with Adobe Acrobat / Foxit (`adbe.pkcs7.detached`),
    optionally embedding an RFC 3161 `signatureTimeStampToken` in `unsignedAttrs`.

    - Computes RSASSA-PKCS1-v1_5 + SHA-256 signature using PyCryptodome over
      the canonical DER SET OF encoding (tag 0x31) of `signedAttrs`.
    """
    asn1_cert = asn1_x509.Certificate.load(cert_der)

    # RFC 5652 §5.3 signedAttrs: contentType, signingTime, messageDigest
    signed_attrs = cms.CMSAttributes([
        cms.CMSAttribute({
            "type": "content_type",
            "values": ["data"],
        }),
        cms.CMSAttribute({
            "type": "signing_time",
            "values": [cms.Time({"utc_time": signing_time})],
        }),
        cms.CMSAttribute({
            "type": "message_digest",
            "values": [pdf_digest],
        }),
    ])

    # RFC 5652 §5.4: Sign DER encoding of signedAttrs with EXPLICIT SET OF tag (0x31)
    attrs_der_set = signed_attrs.dump()
    rsa_priv_key = RSA.import_key(private_key_pem)
    attrs_hash = SHA256.new(attrs_der_set)
    signature_bytes = pkcs1_15.new(rsa_priv_key).sign(attrs_hash)

    tst_ci, tsa_meta = request_rfc3161_timestamp(
        signature_bytes=signature_bytes,
        tsa_url=tsa_url,
        tsa_fallback=tsa_fallback,
        tsa_timeout=tsa_timeout,
    )

    signer_info_fields: Dict[str, Any] = {
        "version": "v1",
        "sid": cms.SignerIdentifier({
            "issuer_and_serial_number": cms.IssuerAndSerialNumber({
                "issuer": asn1_cert["tbs_certificate"]["issuer"],
                "serial_number": asn1_cert["tbs_certificate"]["serial_number"],
            })
        }),
        "digest_algorithm": algos.DigestAlgorithm({
            "algorithm": "sha256",
            "parameters": core.Null(),
        }),
        "signed_attrs": signed_attrs,
        "signature_algorithm": algos.SignedDigestAlgorithm({
            "algorithm": "sha256_rsa",
            "parameters": core.Null(),
        }),
        "signature": signature_bytes,
    }
    if tst_ci is not None:
        signer_info_fields["unsigned_attrs"] = cms.CMSAttributes([
            cms.CMSAttribute({
                "type": "signature_time_stamp_token",
                "values": [tst_ci],
            })
        ])

    signer_info = cms.SignerInfo(signer_info_fields)

    signed_data = cms.SignedData({
        "version": "v1",
        "digest_algorithms": [
            algos.DigestAlgorithm({
                "algorithm": "sha256",
                "parameters": core.Null(),
            })
        ],
        "encap_content_info": cms.ContentInfo({
            "content_type": "data",
        }),
        "certificates": [asn1_cert],
        "signer_infos": [signer_info],
    })

    content_info = cms.ContentInfo({
        "content_type": "signed_data",
        "content": signed_data,
    })
    return content_info.dump(), tsa_meta


# =====================================================================
# 4. ISO 32000-1 PDF Incremental Update Signing Engine
# =====================================================================

def sign_pdf_bytes(
    pdf_bytes: bytes,
    private_key_pem: bytes | str,
    username: str,
    email: str,
    reason: str = "Bank Nusantara ATM Dispute Affidavit",
    tsa_url: Optional[str] = None,
    tsa_fallback: bool = True,
    tsa_timeout: float = 5.0,
) -> Dict[str, Any]:
    """
    Embeds an ISO 32000-1 detached PKCS#7/CMS digital signature (`/Adobe.PPKLite` /
    `/adbe.pkcs7.detached`) into a PDF via a clean incremental update.

    Returns:
        {
            "signed_pdf_bytes": bytes,
            "signer_fingerprint": str,
            "signed_at": str (ISO-8601 UTC),
            "byte_range": [0, a, b, c],
            "pdf_sha256": str,
        }
    """
    if not isinstance(pdf_bytes, (bytes, bytearray)) or not bytes(pdf_bytes).startswith(b"%PDF-"):
        raise ValueError("Input is not a valid PDF document (missing %PDF- header)")

    raw_pdf = bytes(pdf_bytes)
    priv_pem_bytes = _coerce_pem_bytes(private_key_pem)
    rsa_priv = RSA.import_key(priv_pem_bytes)
    if not rsa_priv.has_private():
        raise ValueError("A valid RSA private key is required to sign PDF documents")

    pub_pem_str = rsa_priv.publickey().export_key("PEM").decode("ascii")
    signer_fingerprint = get_public_key_fingerprint(pub_pem_str)

    # 1. Inspect existing PDF structure (trailer, catalog, first page, xref style)
    prev_startxref = _find_last_startxref(raw_pdf)
    uses_xref_stream = _is_xref_stream_pdf(raw_pdf, prev_startxref)

    reader = _open_pdf_reader(raw_pdf)
    if len(reader.pages) == 0:
        raise ValueError("Cannot sign a PDF with zero pages")

    root_indirect = reader.trailer.raw_get("/Root")
    if not isinstance(root_indirect, IndirectObject):
        raise ValueError("PDF trailer /Root is not an indirect reference")
    root_ref = (int(root_indirect.idnum), int(root_indirect.generation))

    info_indirect = reader.trailer.raw_get("/Info") if "/Info" in reader.trailer else None
    info_ref = (
        (int(info_indirect.idnum), int(info_indirect.generation))
        if isinstance(info_indirect, IndirectObject)
        else None
    )

    doc_id_obj = reader.trailer.raw_get("/ID") if "/ID" in reader.trailer else None
    doc_id_bytes = _serialize_pdf_object(doc_id_obj) if doc_id_obj is not None else None

    page0 = reader.pages[0]
    page0_indirect = page0.indirect_reference
    if page0_indirect is None:
        raise ValueError("Unable to resolve indirect object reference for page 1")
    page0_ref = (int(page0_indirect.idnum), int(page0_indirect.generation))

    # Determine next free object number safely across xref tables, xref streams, and ObjStms
    trailer_size = int(reader.trailer.get("/Size", 0))
    max_xref_id = 0
    for gen_map in reader.xref.values():
        if gen_map:
            max_xref_id = max(max_xref_id, max(gen_map.keys()))
    for obj_id in getattr(reader, "xref_objStm", {}).keys():
        max_xref_id = max(max_xref_id, int(obj_id))
    next_obj_num = max(trailer_size, max_xref_id + 1, root_ref[0] + 1, page0_ref[0] + 1)

    # 2. Build updated Catalog (/Root) or indirect /AcroForm with /Fields [...] and /SigFlags 3
    orig_catalog = root_indirect.get_object()
    raw_acro = orig_catalog.raw_get("/AcroForm") if "/AcroForm" in orig_catalog else None
    acro_ref: Optional[Tuple[int, int]] = (
        (int(raw_acro.idnum), int(raw_acro.generation))
        if isinstance(raw_acro, IndirectObject)
        else None
    )

    sig_val_num = next_obj_num
    sig_field_num = next_obj_num + 1
    cursor_num = next_obj_num + 2
    if acro_ref is None:
        new_acro_obj_num: Optional[int] = cursor_num
        cursor_num += 1
    else:
        new_acro_obj_num = None
    xref_stream_num = cursor_num
    new_total_size = (xref_stream_num + 1) if uses_xref_stream else cursor_num

    existing_fields: List[Any] = []
    if "/AcroForm" in orig_catalog:
        acro_obj = orig_catalog["/AcroForm"].get_object()
        new_acro = DictionaryObject()
        for k in acro_obj.keys():
            new_acro[k] = acro_obj.raw_get(k)
        if "/Fields" in acro_obj:
            fields_obj = acro_obj["/Fields"].get_object()
            existing_fields = list(fields_obj)
    else:
        new_acro = DictionaryObject()

    used_field_names = set()
    for field_ref in existing_fields:
        try:
            field_obj = field_ref.get_object()
            if "/T" in field_obj:
                used_field_names.add(str(field_obj["/T"]))
        except Exception:
            pass

    sig_field_indirect = IndirectObject(sig_field_num, 0, None)
    existing_fields.append(sig_field_indirect)
    new_acro[NameObject("/Fields")] = ArrayObject(existing_fields)
    new_acro[NameObject("/SigFlags")] = NumberObject(3)  # SignaturesExist | AppendOnly

    new_catalog = DictionaryObject()
    if acro_ref is None:
        for k in orig_catalog.keys():
            new_catalog[k] = orig_catalog.raw_get(k)
        new_catalog[NameObject("/AcroForm")] = IndirectObject(new_acro_obj_num, 0, None)

    # 3. Build updated Page 1 with invisible signature widget in /Annots
    new_page0 = DictionaryObject()
    for k in page0.keys():
        new_page0[k] = page0.raw_get(k)

    existing_annots: List[Any] = []
    if "/Annots" in page0:
        annots_obj = page0["/Annots"].get_object()
        existing_annots = list(annots_obj)
    existing_annots.append(sig_field_indirect)
    new_page0[NameObject("/Annots")] = ArrayObject(existing_annots)

    # 4. Prepare signature timestamp, unique field name, and X.509 certificate
    now_utc = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    signed_at_iso = now_utc.isoformat()
    pdf_date_str = f"D:{now_utc.strftime('%Y%m%d%H%M%SZ')}"
    name_idx = len(existing_fields)
    while f"BankNusantaraSig{name_idx}" in used_field_names:
        name_idx += 1
    sig_field_name = f"BankNusantaraSig{name_idx}"

    cert_der = generate_user_x509_cert(priv_pem_bytes, username=username, email=email)

    # 5. Assemble the incremental update with exact fixed-width /ByteRange and /Contents placeholders
    base_pdf = raw_pdf if raw_pdf.endswith((b"\n", b"\r")) else (raw_pdf + b"\n")
    buf = bytearray(base_pdf)
    obj_offsets: List[Tuple[int, int, int]] = []

    # 5a. Updated Catalog and/or indirect AcroForm object
    if acro_ref is not None:
        obj_offsets.append((acro_ref[0], len(buf), acro_ref[1]))
        buf.extend(f"{acro_ref[0]} {acro_ref[1]} obj\n".encode("ascii"))
        buf.extend(_serialize_pdf_object(new_acro))
        buf.extend(b"\nendobj\n")
    else:
        obj_offsets.append((root_ref[0], len(buf), root_ref[1]))
        buf.extend(f"{root_ref[0]} {root_ref[1]} obj\n".encode("ascii"))
        buf.extend(_serialize_pdf_object(new_catalog))
        buf.extend(b"\nendobj\n")

        obj_offsets.append((new_acro_obj_num, len(buf), 0))
        buf.extend(f"{new_acro_obj_num} 0 obj\n".encode("ascii"))
        buf.extend(_serialize_pdf_object(new_acro))
        buf.extend(b"\nendobj\n")

    # 5b. Updated Page 1 object
    obj_offsets.append((page0_ref[0], len(buf), page0_ref[1]))
    buf.extend(f"{page0_ref[0]} {page0_ref[1]} obj\n".encode("ascii"))
    buf.extend(_serialize_pdf_object(new_page0))
    buf.extend(b"\nendobj\n")

    # 5c. Signature Widget Field object (/FT /Sig, /Subtype /Widget)
    obj_offsets.append((sig_field_num, len(buf), 0))
    buf.extend(
        (
            f"{sig_field_num} 0 obj\n"
            f"<<\n"
            f"/Type /Annot\n"
            f"/Subtype /Widget\n"
            f"/FT /Sig\n"
            f"/T ("
        ).encode("ascii")
        + _pdf_escape_string(sig_field_name)
        + (
            f")\n"
            f"/V {sig_val_num} 0 R\n"
            f"/P {page0_ref[0]} {page0_ref[1]} R\n"
            f"/F 132\n"
            f"/Rect [0 0 0 0]\n"
            f">>\n"
            f"endobj\n"
        ).encode("ascii")
    )

    # 5d. Signature Value Dictionary (/Type /Sig)
    sig_val_offset = len(buf)
    obj_offsets.append((sig_val_num, sig_val_offset, 0))
    buf.extend(
        f"{sig_val_num} 0 obj\n<<\n/Type /Sig\n/Filter /Adobe.PPKLite\n/SubFilter /adbe.pkcs7.detached\n/ByteRange ".encode("ascii")
    )
    byterange_pos = len(buf)
    buf.extend(BYTERANGE_PLACEHOLDER)
    buf.extend(b"\n/Contents <")
    contents_lt_idx = len(buf) - 1  # Exact index of '<'
    buf.extend(b"0" * SIGNATURE_PLACEHOLDER_HEX_LEN)
    contents_gt_idx = len(buf)      # Exact index of '>'
    buf.extend(b">\n/Name (")
    buf.extend(_pdf_escape_string(username))
    buf.extend(b")\n/Reason (")
    buf.extend(_pdf_escape_string(reason))
    buf.extend(b")\n/Location (Bank Nusantara Customer Vault)\n/M (")
    buf.extend(pdf_date_str.encode("ascii"))
    buf.extend(b")\n>>\nendobj\n")

    # 5e. Append XRef (matching original PDF's xref format) + startxref + %%EOF
    new_xref_offset = len(buf)
    if uses_xref_stream:
        buf.extend(
            _build_xref_stream_object(
                xref_obj_num=xref_stream_num,
                xref_offset=new_xref_offset,
                obj_offsets=obj_offsets,
                total_size=new_total_size,
                root_ref=root_ref,
                prev_startxref=prev_startxref,
                info_ref=info_ref,
                doc_id_bytes=doc_id_bytes,
            )
        )
    else:
        buf.extend(
            _build_classic_xref_section(
                obj_offsets=obj_offsets,
                total_size=new_total_size,
                root_ref=root_ref,
                prev_startxref=prev_startxref,
                info_ref=info_ref,
                doc_id_bytes=doc_id_bytes,
            )
        )

    buf.extend(f"startxref\n{new_xref_offset}\n%%EOF\n".encode("ascii"))

    # 6. Patch exact /ByteRange [0 a b c] in-place without shifting any byte offsets
    total_len = len(buf)
    offset1 = 0
    length1 = contents_lt_idx
    offset2 = contents_gt_idx + 1
    length2 = total_len - offset2

    br_str = f"[{offset1} {length1} {offset2} {length2}]".encode("ascii")
    if len(br_str) > len(BYTERANGE_PLACEHOLDER):
        raise ValueError("PDF size exceeds /ByteRange placeholder width")
    br_padded = br_str + (b" " * (len(BYTERANGE_PLACEHOLDER) - len(br_str)))
    buf[byterange_pos : byterange_pos + len(BYTERANGE_PLACEHOLDER)] = br_padded

    # 7. Hash the exact /ByteRange slices with PyCryptodome SHA-256
    hasher = SHA256.new()
    hasher.update(bytes(buf[offset1 : offset1 + length1]))
    hasher.update(bytes(buf[offset2 : offset2 + length2]))
    pdf_digest = hasher.digest()

    # 8. Sign digest & construct DER CMS SignedData (with RFC 3161 TSA token)
    cms_der, tsa_meta = _build_detached_cms_signed_data(
        pdf_digest=pdf_digest,
        private_key_pem=priv_pem_bytes,
        cert_der=cert_der,
        signing_time=now_utc,
        tsa_url=tsa_url,
        tsa_fallback=tsa_fallback,
        tsa_timeout=tsa_timeout,
    )
    cms_hex = cms_der.hex().encode("ascii")
    if len(cms_hex) > SIGNATURE_PLACEHOLDER_HEX_LEN:
        raise ValueError(
            f"CMS signature ({len(cms_hex) // 2} bytes) exceeds placeholder capacity ({SIGNATURE_PLACEHOLDER_BYTES} bytes)"
        )

    padded_hex = cms_hex + (b"0" * (SIGNATURE_PLACEHOLDER_HEX_LEN - len(cms_hex)))
    buf[contents_lt_idx + 1 : contents_gt_idx] = padded_hex

    signed_pdf_bytes = bytes(buf)
    pdf_sha256 = hashlib.sha256(signed_pdf_bytes).hexdigest()

    return {
        "signed_pdf_bytes": signed_pdf_bytes,
        "signer_fingerprint": signer_fingerprint,
        "signed_at": signed_at_iso,
        "byte_range": [offset1, length1, offset2, length2],
        "pdf_sha256": pdf_sha256,
        "tsa": tsa_meta,
    }


# =====================================================================
# 4. Custom Raw-Byte PDF Digital Signature Verifier
# =====================================================================

def _extract_pdf_field_near(sig_dict_bytes: bytes, field_name: bytes) -> Optional[str]:
    """Extract a PDF literal string value `/FieldName (...)` from a signature dictionary slice."""
    pattern = field_name + rb"\s*\(((?:\\.|[^\\)])*)\)"
    match = re.search(pattern, sig_dict_bytes)
    if not match:
        return None
    return _pdf_unescape_string(match.group(1))


def _parse_pdf_date(pdf_date: Optional[str]) -> Optional[str]:
    """Convert PDF date `D:YYYYMMDDHHMMSSZ` into ISO-8601 UTC string when possible."""
    if not pdf_date:
        return None
    m = re.match(r"^D:(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})", pdf_date)
    if not m:
        return pdf_date
    dt = datetime.datetime(
        int(m.group(1)), int(m.group(2)), int(m.group(3)),
        int(m.group(4)), int(m.group(5)), int(m.group(6)),
        tzinfo=datetime.timezone.utc,
    )
    return dt.isoformat()


def _extract_cert_identity(asn1_cert: asn1_x509.Certificate) -> Tuple[Optional[str], Optional[str]]:
    """Extract Common Name (CN) and Email address from an asn1crypto X.509 Certificate."""
    subject = asn1_cert["tbs_certificate"]["subject"].native
    cn = subject.get("common_name")
    if isinstance(cn, list):
        cn = cn[0] if cn else None

    email = subject.get("email_address")
    if isinstance(email, list):
        email = email[0] if email else None

    if not email:
        san = asn1_cert.subject_alt_name_value
        if san is not None:
            for item in san:
                if item.name == "rfc822_name":
                    email = item.native
                    break

    return (str(cn) if cn else None), (str(email) if email else None)


def _extract_sig_dict_slice(
    raw_pdf: bytes, br_start: int, br_end: int
) -> Tuple[int, int, bytes, Optional[int]]:
    """
    Locate the enclosing PDF signature dictionary `<< ... >>` surrounding a `/ByteRange`
    match by tracking balanced `<<` / `>>` delimiters while skipping literal/hex strings.
    Returns `(dict_start, dict_end, dict_bytes, sig_obj_num)`.
    """
    search_floor = max(0, br_start - 65536)
    obj_matches = list(
        re.finditer(rb"(?:^|[\r\n])\s*(\d+)\s+\d+\s+obj\b", raw_pdf[search_floor:br_start])
    )
    scan_start = (search_floor + obj_matches[-1].end()) if obj_matches else max(0, br_start - 32768)
    sig_obj_num = int(obj_matches[-1].group(1)) if obj_matches else None

    pos = scan_start
    limit = min(len(raw_pdf), br_end + SIGNATURE_PLACEHOLDER_HEX_LEN + 8192)
    depth = 0
    stack: List[int] = []

    while pos < limit - 1:
        ch = raw_pdf[pos]
        if ch == 0x28:  # '(' literal string
            pos += 1
            paren_depth = 1
            while pos < limit and paren_depth > 0:
                b = raw_pdf[pos]
                if b == 0x5C:  # backslash escape
                    pos += 2
                    continue
                if b == 0x28:
                    paren_depth += 1
                elif b == 0x29:
                    paren_depth -= 1
                pos += 1
            continue
        if ch == 0x3C:  # '<' or '<<'
            if raw_pdf[pos + 1] == 0x3C:
                depth += 1
                stack.append(pos)
                pos += 2
                continue
            # Single '<': hex string
            end_hex = raw_pdf.find(b">", pos + 1, limit)
            pos = (end_hex + 1) if end_hex != -1 else (pos + 1)
            continue
        if ch == 0x3E and raw_pdf[pos + 1] == 0x3E:  # '>>'
            if stack:
                cand_start = stack.pop()
                depth = len(stack)
                cand_end = pos + 2
                if cand_start <= br_start and br_end <= cand_end:
                    return cand_start, cand_end, raw_pdf[cand_start:cand_end], sig_obj_num
            pos += 2
            continue
        pos += 1

    # Fallback if dictionary delimiters were malformed or outside window
    dict_start = raw_pdf.rfind(b"<<", max(0, br_start - 4096), br_start)
    if dict_start == -1:
        dict_start = max(0, br_start - 1024)
    dict_end = raw_pdf.find(b">>", br_end)
    if dict_end == -1:
        dict_end = min(len(raw_pdf), br_end + SIGNATURE_PLACEHOLDER_HEX_LEN + 4096)
    else:
        dict_end += 2
    return dict_start, dict_end, raw_pdf[dict_start:dict_end], sig_obj_num


def _verify_single_signature(
    raw_pdf: bytes,
    sig_index: int,
    o1: int,
    l1: int,
    o2: int,
    l2: int,
    sig_dict_slice: bytes,
    expected_public_key_pem: bytes | str | None,
    is_final: bool,
    next_sig_bounds: Optional[Tuple[int, int, int, int]] = None,
    prior_sig_obj_nums: Optional[set] = None,
) -> Dict[str, Any]:
    """Cryptographically verify a single `/ByteRange` + `/Contents` signature record."""
    byte_range = [o1, l1, o2, l2]
    total_len = len(raw_pdf)
    rep: Dict[str, Any] = {
        "index": sig_index,
        "valid": False,
        "status": "INVALID",
        "signer_cn": None,
        "signer_email": None,
        "signer_fingerprint": None,
        "signed_at": _parse_pdf_date(_extract_pdf_field_near(sig_dict_slice, b"/M")),
        "reason": _extract_pdf_field_near(sig_dict_slice, b"/Reason"),
        "byte_range": byte_range,
        "covers_whole_file": (o1 == 0 and o2 + l2 == total_len),
        "matches_expected_owner": None,
        "tsa_present": False,
        "tsa_valid": None,
        "tsa_gen_time": None,
        "tsa_authority": None,
        "tsa_serial": None,
        "error": None,
    }

    contents_match = re.search(rb"/Contents\s*<([0-9A-Fa-f\s]+)>", sig_dict_slice)
    if not contents_match:
        rep["status"] = "MALFORMED_SIGNATURE"
        rep["error"] = "Signature dictionary is missing hex-encoded /Contents"
        return rep

    contents_hex_clean = re.sub(rb"\s+", b"", contents_match.group(1))
    try:
        cms_raw_bytes = bytes.fromhex(contents_hex_clean.decode("ascii"))
    except ValueError as e:
        rep["status"] = "MALFORMED_SIGNATURE"
        rep["error"] = f"Invalid hex encoding in /Contents: {e}"
        return rep

    # Parse CMS SignedData & extract signer certificate / attributes before ByteRange
    # geometry checks so caller still receives signer metadata on tampered PDFs.
    try:
        content_info = cms.ContentInfo.load(cms_raw_bytes, strict=False)
        if content_info["content_type"].native != "signed_data":
            raise ValueError("CMS ContentInfo is not SignedData")

        cms_der_len = len(content_info.dump())
        trailing_bytes = cms_raw_bytes[cms_der_len:]
        if trailing_bytes and any(b != 0 for b in trailing_bytes):
            raise ValueError("Non-zero trailing bytes found after CMS SignedData in /Contents")

        signed_data = content_info["content"]
        signer_infos = signed_data["signer_infos"]
        if len(signer_infos) == 0:
            raise ValueError("CMS SignedData contains no SignerInfo entries")
        signer_info = signer_infos[0]

        certs = signed_data["certificates"]
        if certs is None or len(certs) == 0:
            raise ValueError("CMS SignedData contains no embedded X.509 signer certificate")

        matched_cert: Optional[asn1_x509.Certificate] = None
        sid = signer_info["sid"]
        if sid.name == "issuer_and_serial_number":
            target_issuer = sid.chosen["issuer"].dump()
            target_serial = sid.chosen["serial_number"].native
            for cert_choice in certs:
                if cert_choice.name == "certificate":
                    candidate = cert_choice.chosen
                    if (
                        candidate["tbs_certificate"]["issuer"].dump() == target_issuer
                        and candidate["tbs_certificate"]["serial_number"].native == target_serial
                    ):
                        matched_cert = candidate
                        break
        if matched_cert is None:
            for cert_choice in certs:
                if cert_choice.name == "certificate":
                    matched_cert = cert_choice.chosen
                    break
        if matched_cert is None:
            raise ValueError("Unable to locate signer X.509 certificate in CMS SignedData")

        signer_cn, signer_email = _extract_cert_identity(matched_cert)
        rep["signer_cn"] = signer_cn
        rep["signer_email"] = signer_email

        spki_der = matched_cert["tbs_certificate"]["subject_public_key_info"].dump()
        cert_pub_rsa = RSA.import_key(spki_der)
        cert_pub_pem = cert_pub_rsa.publickey().export_key("PEM").decode("ascii")
        signer_fp = get_public_key_fingerprint(cert_pub_pem)
        rep["signer_fingerprint"] = signer_fp

        if expected_public_key_pem is not None:
            expected_rsa = RSA.import_key(_coerce_pem_bytes(expected_public_key_pem)).publickey()
            expected_fp = get_public_key_fingerprint(expected_rsa.export_key("PEM").decode("ascii"))
            rep["matches_expected_owner"] = hmac.compare_digest(signer_fp, expected_fp)

        signed_attrs = signer_info["signed_attrs"]
        if signed_attrs is None or len(signed_attrs) == 0:
            raise ValueError("CMS SignerInfo is missing signedAttrs")

        cms_message_digest: Optional[bytes] = None
        for attr in signed_attrs:
            attr_type = attr["type"].native
            if attr_type == "message_digest":
                cms_message_digest = attr["values"][0].native
            elif attr_type == "signing_time":
                st_val = attr["values"][0].native
                if isinstance(st_val, datetime.datetime):
                    rep["signed_at"] = st_val.astimezone(datetime.timezone.utc).isoformat()

        if cms_message_digest is None:
            raise ValueError("CMS signedAttrs is missing messageDigest attribute")

        signature_bytes = signer_info["signature"].native
    except Exception as e:
        rep["status"] = "MALFORMED_CMS"
        rep["error"] = f"Failed to parse CMS SignedData: {e}"
        return rep

    # Validate /ByteRange geometry & revision boundary coverage
    if o1 != 0 or l1 <= 0 or o2 <= l1 or l2 <= 0:
        rep["status"] = "INVALID_BYTERANGE"
        rep["error"] = f"Invalid /ByteRange bounds: {byte_range}"
        return rep

    if o2 + l2 > total_len:
        rep["status"] = "TRUNCATED_PDF"
        rep["error"] = (
            f"PDF is truncated: /ByteRange ends at {o2 + l2}, but file length is {total_len}"
        )
        return rep

    if is_final:
        if o2 + l2 < total_len:
            extra_bytes = total_len - (o2 + l2)
            rep["status"] = "TAMPERED_APPENDED_DATA"
            rep["error"] = (
                f"Post-signing modification detected: {extra_bytes} unsigned byte(s) appended after signed range"
            )
            return rep
    else:
        rev_end = o2 + l2
        if not raw_pdf[:rev_end].rstrip(b"\r\n\t ").endswith(b"%%EOF"):
            rep["status"] = "TAMPERED_APPENDED_DATA"
            rep["error"] = (
                f"Signed revision ending at byte {rev_end} does not terminate cleanly at %%EOF"
            )
            return rep
        if next_sig_bounds is not None:
            next_o1, next_l1, next_o2, next_l2 = next_sig_bounds
            if next_o1 != 0 or next_l1 <= rev_end or (next_o2 + next_l2) <= rev_end:
                rep["status"] = "INVALID_BYTERANGE"
                rep["error"] = (
                    f"Subsequent signature /ByteRange {[next_o1, next_l1, next_o2, next_l2]} "
                    f"does not properly cover prior revision ending at {rev_end}"
                )
                return rep
            if prior_sig_obj_nums:
                inc_slice = raw_pdf[rev_end : next_o2 + next_l2]
                for obj_hdr in re.finditer(rb"(?:^|[\r\n])\s*(\d+)\s+\d+\s+obj\b", inc_slice):
                    redef_id = int(obj_hdr.group(1))
                    if redef_id in prior_sig_obj_nums:
                        rep["status"] = "TAMPERED_CONTENT"
                        rep["error"] = (
                            f"Incremental update overwrote prior signature object {redef_id}"
                        )
                        return rep

    # Ensure excluded gap [l1 : o2] is strictly the `<hex>` token in /Contents
    gap_bytes = raw_pdf[l1:o2]
    if not (gap_bytes.startswith(b"<") and gap_bytes.endswith(b">")):
        rep["status"] = "INVALID_BYTERANGE"
        rep["error"] = "/ByteRange gap does not align strictly with /Contents <...> delimiters"
        return rep
    if re.sub(rb"\s+", b"", gap_bytes[1:-1]) != contents_hex_clean:
        rep["status"] = "INVALID_BYTERANGE"
        rep["error"] = "/ByteRange excluded region does not match /Contents hex payload"
        return rep

    # Recompute SHA-256 over the two /ByteRange slices
    digest_alg = signer_info["digest_algorithm"]["algorithm"].native
    if digest_alg != "sha256":
        rep["status"] = "UNSUPPORTED_ALGORITHM"
        rep["error"] = f"Unsupported CMS digest algorithm: {digest_alg} (expected sha256)"
        return rep

    recomputed_hasher = SHA256.new()
    recomputed_hasher.update(raw_pdf[o1 : o1 + l1])
    recomputed_hasher.update(raw_pdf[o2 : o2 + l2])
    recomputed_digest = recomputed_hasher.digest()

    if not hmac.compare_digest(recomputed_digest, cms_message_digest):
        rep["status"] = "TAMPERED_CONTENT"
        rep["error"] = "Document hash mismatch: PDF bytes were modified after signing"
        return rep

    # Verify RSA-PKCS1-v1_5 SHA-256 signature over DER SET OF (0x31) signedAttrs
    attrs_der_set = signed_attrs.untag().dump()
    try:
        pkcs1_15.new(cert_pub_rsa).verify(SHA256.new(attrs_der_set), signature_bytes)
    except (ValueError, TypeError):
        rep["status"] = "INVALID_SIGNATURE"
        rep["error"] = "Cryptographic RSA signature verification failed"
        return rep

    # Verify RFC 3161 signatureTimeStampToken in unsignedAttrs when present
    unsigned_attrs = signer_info["unsigned_attrs"]
    if unsigned_attrs is not None and len(unsigned_attrs) > 0:
        for attr in unsigned_attrs:
            if attr["type"].native == "signature_time_stamp_token" and len(attr["values"]) > 0:
                rep["tsa_present"] = True
                try:
                    raw_tst = attr["values"][0]
                    tst_ci = (
                        raw_tst
                        if isinstance(raw_tst, cms.ContentInfo)
                        else cms.ContentInfo.load(raw_tst.dump(), strict=False)
                    )
                    tsa_info = _verify_tsa_token_content_info(tst_ci, signature_bytes)
                    rep["tsa_valid"] = True
                    rep["tsa_gen_time"] = tsa_info["tsa_gen_time"]
                    rep["tsa_authority"] = tsa_info["tsa_authority"]
                    rep["tsa_serial"] = tsa_info["tsa_serial"]
                except Exception as e:
                    rep["tsa_valid"] = False
                    rep["status"] = "INVALID_TIMESTAMP"
                    rep["error"] = f"RFC 3161 timestamp verification failed: {e}"
                    return rep
                break

    rep["valid"] = True
    rep["status"] = "VALID"
    rep["error"] = None
    return rep


def verify_pdf_bytes(
    pdf_bytes: bytes,
    expected_public_key_pem: bytes | str | None = None,
) -> Dict[str, Any]:
    """
    Independently parses all `/ByteRange` and `/Contents` signature dictionaries from
    raw PDF bytes and cryptographically verifies the detached CMS/PKCS#7 RSA-SHA256
    signature chain (supporting both single-signed and multi-signed incremental PDFs).

    Checks:
      1. Valid `%PDF-` document containing one or more `/ByteRange` + `/Contents` dictionaries.
      2. Each `/ByteRange` starts at 0, excludes only its `/Contents <...>`, and covers its
         revision up to `%%EOF`; the final signature must cover the entire file up to EOF
         (detecting post-signing appended bytes or truncation), while earlier signatures must
         be cleanly enclosed by subsequent incremental signature revisions.
      3. Recomputed SHA-256 over each signature's `/ByteRange` slices matches `messageDigest`
         in its CMS `signedAttrs`.
      4. RSASSA-PKCS1-v1_5 SHA-256 signature over DER SET OF `signedAttrs` is mathematically
         valid under each signer's embedded X.509 certificate public key.
      5. If `expected_public_key_pem` is supplied, verifies the latest signer's RSA public key
         matches the expected owner's public key.

    Returns:
        {
            "valid": bool,
            "has_signature": bool,
            "status": str,
            "signer_cn": str | None,
            "signer_email": str | None,
            "signer_fingerprint": str | None,
            "signed_at": str | None,
            "reason": str | None,
            "byte_range": list | None,
            "matches_expected_owner": bool | None,
            "signature_count": int,
            "signatures": list[dict],
            "error": str | None,
        }
    """
    result: Dict[str, Any] = {
        "valid": False,
        "has_signature": False,
        "status": "INVALID",
        "signer_cn": None,
        "signer_email": None,
        "signer_fingerprint": None,
        "signed_at": None,
        "reason": None,
        "byte_range": None,
        "matches_expected_owner": None,
        "tsa_present": False,
        "tsa_valid": None,
        "tsa_gen_time": None,
        "tsa_authority": None,
        "tsa_serial": None,
        "signature_count": 0,
        "signatures": [],
        "error": None,
    }

    if not isinstance(pdf_bytes, (bytes, bytearray)) or not bytes(pdf_bytes).startswith(b"%PDF-"):
        result["status"] = "INVALID_PDF"
        result["error"] = "Input is not a valid PDF document (missing %PDF- header)"
        return result

    raw_pdf = bytes(pdf_bytes)

    # 1. Locate all /ByteRange [o1 l1 o2 l2] entries in raw PDF bytes
    br_matches = list(
        re.finditer(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]", raw_pdf)
    )
    if not br_matches:
        result["status"] = "UNSIGNED"
        result["error"] = "No digital signature (/ByteRange) found in PDF"
        return result

    parsed_entries = []
    for br_match in br_matches:
        o1, l1, o2, l2 = (
            int(br_match.group(1)),
            int(br_match.group(2)),
            int(br_match.group(3)),
            int(br_match.group(4)),
        )
        dict_start, dict_end, sig_dict_slice, sig_obj_num = _extract_sig_dict_slice(
            raw_pdf, br_match.start(), br_match.end()
        )
        parsed_entries.append({
            "o1": o1,
            "l1": l1,
            "o2": o2,
            "l2": l2,
            "rev_end": o2 + l2,
            "dict_start": dict_start,
            "sig_dict_slice": sig_dict_slice,
            "sig_obj_num": sig_obj_num,
        })

    # Order signatures chronologically by signed revision end offset
    parsed_entries.sort(key=lambda e: (e["rev_end"], e["dict_start"]))

    result["has_signature"] = True
    result["signature_count"] = len(parsed_entries)

    # 2. Verify every signature in the incremental revision chain
    sig_reports: List[Dict[str, Any]] = []
    seen_sig_obj_nums: set = set()
    for idx, entry in enumerate(parsed_entries):
        is_final = idx == (len(parsed_entries) - 1)
        next_bounds = None
        if not is_final:
            nxt = parsed_entries[idx + 1]
            next_bounds = (nxt["o1"], nxt["l1"], nxt["o2"], nxt["l2"])

        if entry["sig_obj_num"] is not None:
            seen_sig_obj_nums.add(entry["sig_obj_num"])

        rep = _verify_single_signature(
            raw_pdf=raw_pdf,
            sig_index=idx + 1,
            o1=entry["o1"],
            l1=entry["l1"],
            o2=entry["o2"],
            l2=entry["l2"],
            sig_dict_slice=entry["sig_dict_slice"],
            expected_public_key_pem=expected_public_key_pem,
            is_final=is_final,
            next_sig_bounds=next_bounds,
            prior_sig_obj_nums=set(seen_sig_obj_nums) if not is_final else None,
        )
        sig_reports.append(rep)

    result["signatures"] = sig_reports

    # Populate top-level summary fields from the latest signature for API compatibility
    latest = sig_reports[-1]
    result["signer_cn"] = latest["signer_cn"]
    result["signer_email"] = latest["signer_email"]
    result["signer_fingerprint"] = latest["signer_fingerprint"]
    result["signed_at"] = latest["signed_at"]
    result["reason"] = latest["reason"]
    result["byte_range"] = latest["byte_range"]
    result["matches_expected_owner"] = latest["matches_expected_owner"]
    result["tsa_present"] = latest["tsa_present"]
    result["tsa_valid"] = latest["tsa_valid"]
    result["tsa_gen_time"] = latest["tsa_gen_time"]
    result["tsa_authority"] = latest["tsa_authority"]
    result["tsa_serial"] = latest["tsa_serial"]

    # If any signature in the chain failed verification, fail the document overall
    for rep in sig_reports:
        if not rep["valid"]:
            result["status"] = rep["status"]
            result["error"] = (
                rep["error"]
                if len(sig_reports) == 1
                else f"Signature #{rep['index']} invalid ({rep['status']}): {rep['error']}"
            )
            return result

    # Check expected owner key match on the latest signature
    if result["matches_expected_owner"] is False:
        result["status"] = "OWNER_MISMATCH"
        result["error"] = "Cryptographic signature is intact, but signer public key does not match expected owner"
        return result

    result["valid"] = True
    result["status"] = "VALID"
    result["error"] = None
    return result
