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
import re
from io import BytesIO
from typing import Any, Dict, List, Optional, Tuple

from asn1crypto import algos, cms, core, x509 as asn1_x509
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID
from pypdf import PdfReader
from pypdf.generic import (
    ArrayObject,
    DictionaryObject,
    IndirectObject,
    NameObject,
    NumberObject,
)

from app.crypto_engine import get_public_key_fingerprint


# Reserved hex placeholder length for /Contents <...> (8,192 bytes = 16,384 hex chars)
SIGNATURE_PLACEHOLDER_BYTES = 8192
SIGNATURE_PLACEHOLDER_HEX_LEN = SIGNATURE_PLACEHOLDER_BYTES * 2
BYTERANGE_PLACEHOLDER = b"[0 0000000000 0000000000 0000000000]"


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
    return not tail.startswith(b"xref")


def _build_classic_xref_section(
    obj_offsets: List[Tuple[int, int]],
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
    sorted_entries = sorted(obj_offsets, key=lambda x: x[0])

    # Group contiguous object numbers into xref subsections
    subsections: List[List[Tuple[int, int]]] = []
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
        for _, offset in group:
            # Each xref entry must be exactly 20 bytes: 10-digit offset, space, 5-digit gen, space, 'n', CRLF
            parts.append(f"{offset:010d} 00000 n \r\n".encode("ascii"))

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
    obj_offsets: List[Tuple[int, int]],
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
    all_entries = sorted(obj_offsets + [(xref_obj_num, xref_offset)], key=lambda x: x[0])

    # Build /Index [start1 count1 start2 count2 ...] and binary stream data
    subsections: List[List[Tuple[int, int]]] = []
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
        for _, offset in group:
            stream_rows.append(1)  # Type 1: uncompressed in-use object
            stream_rows.extend(offset.to_bytes(4, "big"))
            stream_rows.append(0)  # Generation 0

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
# 2. CMS / PKCS#7 Detached SignedData Builder (PyCryptodome + asn1crypto)
# =====================================================================

def _build_detached_cms_signed_data(
    pdf_digest: bytes,
    private_key_pem: bytes,
    cert_der: bytes,
    signing_time: datetime.datetime,
) -> bytes:
    """
    Construct a DER-encoded RFC 5652 CMS/PKCS#7 `ContentInfo(SignedData)`
    detached signature compatible with Adobe Acrobat (`adbe.pkcs7.detached`).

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

    signer_info = cms.SignerInfo({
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
    })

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
    return content_info.dump()


# =====================================================================
# 3. ISO 32000-1 PDF Incremental Update Signing Engine
# =====================================================================

def sign_pdf_bytes(
    pdf_bytes: bytes,
    private_key_pem: bytes | str,
    username: str,
    email: str,
    reason: str = "Bank Nusantara ATM Dispute Affidavit",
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

    # Determine next free object number safely across both xref tables and xref streams
    trailer_size = int(reader.trailer.get("/Size", 0))
    max_xref_id = 0
    for gen_map in reader.xref.values():
        if gen_map:
            max_xref_id = max(max_xref_id, max(gen_map.keys()))
    next_obj_num = max(trailer_size, max_xref_id + 1, root_ref[0] + 1, page0_ref[0] + 1)

    sig_val_num = next_obj_num
    sig_field_num = next_obj_num + 1
    xref_stream_num = next_obj_num + 2
    new_total_size = (xref_stream_num + 1) if uses_xref_stream else (sig_field_num + 1)

    # 2. Build updated Catalog (/Root) with /AcroForm << /Fields [...] /SigFlags 3 >>
    orig_catalog = root_indirect.get_object()
    new_catalog = DictionaryObject()
    for k, v in orig_catalog.items():
        new_catalog[k] = v

    existing_fields: List[Any] = []
    if "/AcroForm" in orig_catalog:
        acro_obj = orig_catalog["/AcroForm"].get_object()
        new_acro = DictionaryObject()
        for k, v in acro_obj.items():
            new_acro[k] = v
        if "/Fields" in acro_obj:
            fields_obj = acro_obj["/Fields"].get_object()
            existing_fields = list(fields_obj)
    else:
        new_acro = DictionaryObject()

    sig_field_indirect = IndirectObject(sig_field_num, 0, None)
    existing_fields.append(sig_field_indirect)
    new_acro[NameObject("/Fields")] = ArrayObject(existing_fields)
    new_acro[NameObject("/SigFlags")] = NumberObject(3)  # SignaturesExist | AppendOnly
    new_catalog[NameObject("/AcroForm")] = new_acro

    # 3. Build updated Page 1 with invisible signature widget in /Annots
    new_page0 = DictionaryObject()
    for k, v in page0.items():
        new_page0[k] = v

    existing_annots: List[Any] = []
    if "/Annots" in page0:
        annots_obj = page0["/Annots"].get_object()
        existing_annots = list(annots_obj)
    existing_annots.append(sig_field_indirect)
    new_page0[NameObject("/Annots")] = ArrayObject(existing_annots)

    # 4. Prepare signature timestamp, field name, and X.509 certificate
    now_utc = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    signed_at_iso = now_utc.isoformat()
    pdf_date_str = f"D:{now_utc.strftime('%Y%m%d%H%M%SZ')}"
    sig_field_name = f"BankNusantaraSig{len(existing_fields)}"

    cert_der = generate_user_x509_cert(priv_pem_bytes, username=username, email=email)

    # 5. Assemble the incremental update with exact fixed-width /ByteRange and /Contents placeholders
    base_pdf = raw_pdf if raw_pdf.endswith(b"\n") else (raw_pdf + b"\n")
    buf = bytearray(base_pdf)
    obj_offsets: List[Tuple[int, int]] = []

    # 5a. Updated Catalog object
    obj_offsets.append((root_ref[0], len(buf)))
    buf.extend(f"{root_ref[0]} {root_ref[1]} obj\n".encode("ascii"))
    buf.extend(_serialize_pdf_object(new_catalog))
    buf.extend(b"\nendobj\n")

    # 5b. Updated Page 1 object
    obj_offsets.append((page0_ref[0], len(buf)))
    buf.extend(f"{page0_ref[0]} {page0_ref[1]} obj\n".encode("ascii"))
    buf.extend(_serialize_pdf_object(new_page0))
    buf.extend(b"\nendobj\n")

    # 5c. Signature Widget Field object (/FT /Sig, /Subtype /Widget)
    obj_offsets.append((sig_field_num, len(buf)))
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
    obj_offsets.append((sig_val_num, sig_val_offset))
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

    # 8. Sign digest & construct DER CMS SignedData
    cms_der = _build_detached_cms_signed_data(
        pdf_digest=pdf_digest,
        private_key_pem=priv_pem_bytes,
        cert_der=cert_der,
        signing_time=now_utc,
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


def verify_pdf_bytes(
    pdf_bytes: bytes,
    expected_public_key_pem: bytes | str | None = None,
) -> Dict[str, Any]:
    """
    Independently parses `/ByteRange` and `/Contents` from raw PDF bytes and
    cryptographically verifies the embedded detached CMS/PKCS#7 RSA-SHA256 signature.

    Checks:
      1. Valid `%PDF-` document containing a `/ByteRange` + `/Contents` signature dictionary.
      2. `/ByteRange` starts at 0, excludes only `/Contents <...>`, and covers the entire
         file up to EOF (detecting post-signing appended bytes or truncation).
      3. Recomputed SHA-256 over the two `/ByteRange` slices matches `messageDigest`
         in CMS `signedAttrs`.
      4. RSASSA-PKCS1-v1_5 SHA-256 signature over the DER SET OF `signedAttrs` is
         mathematically valid under the signer's X.509 certificate public key.
      5. If `expected_public_key_pem` is supplied, verifies the signer's RSA public key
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
        "error": None,
    }

    if not isinstance(pdf_bytes, (bytes, bytearray)) or not bytes(pdf_bytes).startswith(b"%PDF-"):
        result["status"] = "INVALID_PDF"
        result["error"] = "Input is not a valid PDF document (missing %PDF- header)"
        return result

    raw_pdf = bytes(pdf_bytes)

    # 1. Locate the latest /ByteRange [o1 l1 o2 l2] in raw PDF bytes
    br_matches = list(
        re.finditer(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]", raw_pdf)
    )
    if not br_matches:
        result["status"] = "UNSIGNED"
        result["error"] = "No digital signature (/ByteRange) found in PDF"
        return result

    br_match = br_matches[-1]
    o1, l1, o2, l2 = (
        int(br_match.group(1)),
        int(br_match.group(2)),
        int(br_match.group(3)),
        int(br_match.group(4)),
    )
    byte_range = [o1, l1, o2, l2]
    result["has_signature"] = True
    result["byte_range"] = byte_range

    # Locate surrounding signature dictionary (`<< ... >>`) to extract /Contents, /Reason, /M
    dict_start = raw_pdf.rfind(b"<<", max(0, br_match.start() - 4096), br_match.start())
    if dict_start == -1:
        dict_start = max(0, br_match.start() - 1024)
    dict_end = raw_pdf.find(b">>", br_match.end())
    if dict_end == -1:
        dict_end = min(len(raw_pdf), br_match.end() + SIGNATURE_PLACEHOLDER_HEX_LEN + 4096)
    else:
        dict_end += 2

    sig_dict_slice = raw_pdf[dict_start:dict_end]
    result["reason"] = _extract_pdf_field_near(sig_dict_slice, b"/Reason")
    pdf_m_date = _parse_pdf_date(_extract_pdf_field_near(sig_dict_slice, b"/M"))
    result["signed_at"] = pdf_m_date

    # Extract /Contents <hex>
    contents_match = re.search(rb"/Contents\s*<([0-9A-Fa-f\s]+)>", sig_dict_slice)
    if not contents_match:
        result["status"] = "MALFORMED_SIGNATURE"
        result["error"] = "Signature dictionary is missing hex-encoded /Contents"
        return result

    contents_hex_clean = re.sub(rb"\s+", b"", contents_match.group(1))
    try:
        cms_raw_bytes = bytes.fromhex(contents_hex_clean.decode("ascii"))
    except ValueError as e:
        result["status"] = "MALFORMED_SIGNATURE"
        result["error"] = f"Invalid hex encoding in /Contents: {e}"
        return result

    # 2. Parse CMS SignedData & extract signer certificate / attributes (before failing on ByteRange
    #    so caller still gets signer identity metadata even when tampered)
    try:
        content_info = cms.ContentInfo.load(cms_raw_bytes, strict=False)
        if content_info["content_type"].native != "signed_data":
            raise ValueError("CMS ContentInfo is not SignedData")

        # Verify trailing bytes after DER structure are exclusively zero-padding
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

        # Match signer certificate by IssuerAndSerialNumber (fallback to first cert if SKI)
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
        result["signer_cn"] = signer_cn
        result["signer_email"] = signer_email

        spki_der = matched_cert["tbs_certificate"]["subject_public_key_info"].dump()
        cert_pub_rsa = RSA.import_key(spki_der)
        cert_pub_pem = cert_pub_rsa.publickey().export_key("PEM").decode("ascii")
        signer_fp = get_public_key_fingerprint(cert_pub_pem)
        result["signer_fingerprint"] = signer_fp

        # Check expected owner public key match if provided
        if expected_public_key_pem is not None:
            expected_rsa = RSA.import_key(_coerce_pem_bytes(expected_public_key_pem)).publickey()
            expected_fp = get_public_key_fingerprint(expected_rsa.export_key("PEM").decode("ascii"))
            result["matches_expected_owner"] = hmac.compare_digest(signer_fp, expected_fp)

        # Extract signedAttrs (message_digest + signing_time)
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
                    result["signed_at"] = st_val.astimezone(datetime.timezone.utc).isoformat()

        if cms_message_digest is None:
            raise ValueError("CMS signedAttrs is missing messageDigest attribute")

        signature_bytes = signer_info["signature"].native
    except Exception as e:
        result["status"] = "MALFORMED_CMS"
        result["error"] = f"Failed to parse CMS SignedData: {e}"
        return result

    # 3. Validate /ByteRange geometry & EOF coverage
    total_len = len(raw_pdf)
    if o1 != 0 or l1 <= 0 or o2 <= l1 or l2 <= 0:
        result["status"] = "INVALID_BYTERANGE"
        result["error"] = f"Invalid /ByteRange bounds: {byte_range}"
        return result

    if o2 + l2 > total_len:
        result["status"] = "TRUNCATED_PDF"
        result["error"] = (
            f"PDF is truncated: /ByteRange ends at {o2 + l2}, but file length is {total_len}"
        )
        return result

    if o2 + l2 < total_len:
        extra_bytes = total_len - (o2 + l2)
        result["status"] = "TAMPERED_APPENDED_DATA"
        result["error"] = (
            f"Post-signing modification detected: {extra_bytes} unsigned byte(s) appended after signed range"
        )
        return result

    # Ensure the excluded gap [l1 : o2] is strictly the `<hex>` token in /Contents
    gap_bytes = raw_pdf[l1:o2]
    if not (gap_bytes.startswith(b"<") and gap_bytes.endswith(b">")):
        result["status"] = "INVALID_BYTERANGE"
        result["error"] = "/ByteRange gap does not align strictly with /Contents <...> delimiters"
        return result
    if re.sub(rb"\s+", b"", gap_bytes[1:-1]) != contents_hex_clean:
        result["status"] = "INVALID_BYTERANGE"
        result["error"] = "/ByteRange excluded region does not match /Contents hex payload"
        return result

    # 4. Recompute SHA-256 over the two /ByteRange slices using PyCryptodome
    digest_alg = signer_info["digest_algorithm"]["algorithm"].native
    if digest_alg != "sha256":
        result["status"] = "UNSUPPORTED_ALGORITHM"
        result["error"] = f"Unsupported CMS digest algorithm: {digest_alg} (expected sha256)"
        return result

    recomputed_hasher = SHA256.new()
    recomputed_hasher.update(raw_pdf[o1 : o1 + l1])
    recomputed_hasher.update(raw_pdf[o2 : o2 + l2])
    recomputed_digest = recomputed_hasher.digest()

    if not hmac.compare_digest(recomputed_digest, cms_message_digest):
        result["status"] = "TAMPERED_CONTENT"
        result["error"] = "Document hash mismatch: PDF bytes were modified after signing"
        return result

    # 5. Verify RSA-PKCS1-v1_5 SHA-256 signature over DER SET OF (0x31) signedAttrs
    attrs_der_set = signed_attrs.untag().dump()
    try:
        pkcs1_15.new(cert_pub_rsa).verify(SHA256.new(attrs_der_set), signature_bytes)
    except (ValueError, TypeError):
        result["status"] = "INVALID_SIGNATURE"
        result["error"] = "Cryptographic RSA signature verification failed"
        return result

    # 6. Check expected owner key match if requested
    if result["matches_expected_owner"] is False:
        result["status"] = "OWNER_MISMATCH"
        result["error"] = "Cryptographic signature is intact, but signer public key does not match expected owner"
        return result

    result["valid"] = True
    result["status"] = "VALID"
    result["error"] = None
    return result
