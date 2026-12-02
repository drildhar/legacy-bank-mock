"""
Unit Tests for Assignment 3, Stage 1:
ISO 32000-1 PDF Digital Signature & Verification Engine (`app/pdf_signer.py`).
"""

from __future__ import annotations

import hashlib
import os
import re
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from io import BytesIO

from asn1crypto import cms
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509.oid import NameOID
from pypdf import PdfReader, PdfWriter

from app.crypto_engine import generate_rsa_keypair, get_public_key_fingerprint
from app.main import generate_synthetic_pdf
from app.pdf_signer import (
    generate_user_x509_cert,
    issue_local_rfc3161_timestamp,
    sign_pdf_bytes,
    verify_pdf_bytes,
)


def _make_minimal_valid_pdf() -> bytes:
    """Build a minimal standards-compliant PDF-1.4 document with exact xref offsets."""
    header = b"%PDF-1.4\n"
    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Length 46 >>\nstream\nBT /F1 12 Tf 72 720 Td (ATM Dispute Doc) Tj ET\nendstream\nendobj\n",
    ]

    buf = bytearray(header)
    offsets = []
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)

    xref_offset = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f\r\n")
    for off in offsets:
        buf.extend(f"{off:010d} 00000 n\r\n".encode("ascii"))

    buf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode("ascii")
    )
    return bytes(buf)


def _make_xref_stream_pdf() -> bytes:
    """Build a valid PDF 1.5+ document with a compressed Cross-Reference Stream (/Type /XRef)."""
    writer = PdfWriter()
    writer.add_blank_page(width=612, height=792)
    writer.compress_identical_objects()
    out = BytesIO()
    writer.write(out)
    # Build a minimal explicit XRef-stream PDF to guarantee /Type /XRef is exercised
    header = b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n"
    objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n",
    ]
    buf = bytearray(header)
    offsets = []
    for obj in objs:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_off = len(buf)
    rows = bytearray()
    # Obj 0: free
    rows.extend(b"\x00\x00\x00\x00\x00\xff")
    for off in offsets:
        rows.append(1)
        rows.extend(off.to_bytes(4, "big"))
        rows.append(0)
    # Obj 4: xref stream itself
    rows.append(1)
    rows.extend(xref_off.to_bytes(4, "big"))
    rows.append(0)
    buf.extend(
        f"4 0 obj\n<< /Type /XRef /Size 5 /W [1 4 1] /Root 1 0 R /Length {len(rows)} >>\nstream\n".encode("ascii")
        + bytes(rows)
        + f"\nendstream\nendobj\nstartxref\n{xref_off}\n%%EOF\n".encode("ascii")
    )
    return bytes(buf)


class TestPDFSignerEngine(unittest.TestCase):
    """Tests X.509 cert generation, ISO 32000-1 PDF signing, and tamper/owner verification."""

    @classmethod
    def setUpClass(cls):
        cls._prev_tsa_url = os.environ.get("BN_TSA_URL")
        os.environ["BN_TSA_URL"] = "local"
        cls.alice_pub_pem, cls.alice_priv_pem = generate_rsa_keypair(bits=2048)
        cls.bob_pub_pem, cls.bob_priv_pem = generate_rsa_keypair(bits=2048)
        cls.alice_fp = get_public_key_fingerprint(cls.alice_pub_pem)
        cls.minimal_pdf = _make_minimal_valid_pdf()

    @classmethod
    def tearDownClass(cls):
        if cls._prev_tsa_url is None:
            os.environ.pop("BN_TSA_URL", None)
        else:
            os.environ["BN_TSA_URL"] = cls._prev_tsa_url

    def test_generate_user_x509_cert_attributes_and_key_usage(self):
        cert_der = generate_user_x509_cert(
            self.alice_priv_pem.encode("utf-8"),
            username="alice_nasabah",
            email="alice@banknusantara.co.id",
        )
        cert = x509.load_der_x509_certificate(cert_der)

        self.assertEqual(cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value, "alice_nasabah")
        self.assertEqual(
            cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value,
            "Bank Nusantara Customer Vault",
        )
        self.assertEqual(
            cert.subject.get_attributes_for_oid(NameOID.EMAIL_ADDRESS)[0].value,
            "alice@banknusantara.co.id",
        )

        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        self.assertTrue(ku.digital_signature)
        self.assertTrue(ku.content_commitment)  # nonRepudiation

        # Verify self-signature cryptographically
        cert.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )

    def test_sign_and_verify_minimal_pdf_passes(self):
        signed = sign_pdf_bytes(
            pdf_bytes=self.minimal_pdf,
            private_key_pem=self.alice_priv_pem.encode("utf-8"),
            username="alice_nasabah",
            email="alice@banknusantara.co.id",
            reason="ATM Cash-Not-Dispensed Affidavit",
        )

        signed_pdf = signed["signed_pdf_bytes"]
        self.assertTrue(signed_pdf.startswith(self.minimal_pdf.rstrip(b"\n")))
        self.assertEqual(signed["signer_fingerprint"], self.alice_fp)
        self.assertEqual(signed["pdf_sha256"], hashlib.sha256(signed_pdf).hexdigest())
        self.assertEqual(len(signed["byte_range"]), 4)
        self.assertEqual(signed["byte_range"][0], 0)
        self.assertEqual(signed["byte_range"][2] + signed["byte_range"][3], len(signed_pdf))

        # Verify signed PDF remains structurally readable by pypdf
        reader = PdfReader(BytesIO(signed_pdf))
        self.assertEqual(len(reader.pages), 1)
        acro_form = reader.trailer["/Root"]["/AcroForm"].get_object()
        self.assertEqual(int(acro_form["/SigFlags"]), 3)
        self.assertEqual(len(acro_form["/Fields"]), 1)

        # Verify with our independent verifier (without and with expected owner key)
        ver_no_owner = verify_pdf_bytes(signed_pdf)
        self.assertTrue(ver_no_owner["valid"])
        self.assertTrue(ver_no_owner["has_signature"])
        self.assertEqual(ver_no_owner["status"], "VALID")
        self.assertEqual(ver_no_owner["signer_cn"], "alice_nasabah")
        self.assertEqual(ver_no_owner["signer_email"], "alice@banknusantara.co.id")
        self.assertEqual(ver_no_owner["signer_fingerprint"], self.alice_fp)
        self.assertEqual(ver_no_owner["reason"], "ATM Cash-Not-Dispensed Affidavit")
        self.assertIsNone(ver_no_owner["matches_expected_owner"])
        self.assertIsNone(ver_no_owner["error"])

        ver_owner = verify_pdf_bytes(signed_pdf, expected_public_key_pem=self.alice_pub_pem.encode("utf-8"))
        self.assertTrue(ver_owner["valid"])
        self.assertTrue(ver_owner["matches_expected_owner"])

    def test_sign_and_verify_reportlab_and_xref_stream_pdfs(self):
        # 1. Real ReportLab affidavit generated by Bank Nusantara
        rl_pdf, _, _ = generate_synthetic_pdf(
            "Budi Santoso", "1029384756", "Rp 2.500.000", "STAN8841", "ATM-JKT-042"
        )
        signed_rl = sign_pdf_bytes(
            rl_pdf, self.alice_priv_pem.encode("utf-8"), "budi_santoso", "budi@banknusantara.co.id"
        )
        ver_rl = verify_pdf_bytes(signed_rl["signed_pdf_bytes"], self.alice_pub_pem.encode("utf-8"))
        self.assertTrue(ver_rl["valid"])
        self.assertTrue(ver_rl["matches_expected_owner"])
        self.assertEqual(len(PdfReader(BytesIO(signed_rl["signed_pdf_bytes"])).pages), 1)

        # 2. PDF 1.5+ Cross-Reference Stream PDF
        xref_stream_pdf = _make_xref_stream_pdf()
        signed_xs = sign_pdf_bytes(
            xref_stream_pdf, self.alice_priv_pem.encode("utf-8"), "alice_nasabah", "alice@banknusantara.co.id"
        )
        ver_xs = verify_pdf_bytes(signed_xs["signed_pdf_bytes"], self.alice_pub_pem.encode("utf-8"))
        self.assertTrue(ver_xs["valid"])
        self.assertEqual(len(PdfReader(BytesIO(signed_xs["signed_pdf_bytes"])).pages), 1)

    def test_flip_one_byte_in_pdf_body_fails_verification(self):
        signed = sign_pdf_bytes(
            self.minimal_pdf,
            self.alice_priv_pem.encode("utf-8"),
            username="alice_nasabah",
            email="alice@banknusantara.co.id",
        )
        tampered = bytearray(signed["signed_pdf_bytes"])
        # Flip 1 byte inside the PDF body text ("ATM Dispute Doc")
        target_idx = tampered.find(b"ATM Dispute Doc")
        self.assertGreater(target_idx, 0)
        tampered[target_idx] ^= 0x01

        ver = verify_pdf_bytes(bytes(tampered))
        self.assertFalse(ver["valid"])
        self.assertTrue(ver["has_signature"])
        self.assertEqual(ver["status"], "TAMPERED_CONTENT")
        self.assertIsNotNone(ver["error"])

    def test_appending_bytes_after_eof_is_detected_and_fails(self):
        signed = sign_pdf_bytes(
            self.minimal_pdf,
            self.alice_priv_pem.encode("utf-8"),
            username="alice_nasabah",
            email="alice@banknusantara.co.id",
        )
        appended_pdf = signed["signed_pdf_bytes"] + b"\n% injected post-EOF payload\n"

        ver = verify_pdf_bytes(appended_pdf)
        self.assertFalse(ver["valid"])
        self.assertTrue(ver["has_signature"])
        self.assertEqual(ver["status"], "TAMPERED_APPENDED_DATA")
        self.assertIn("appended", ver["error"].lower())

    def test_wrong_expected_owner_public_key_flags_mismatch(self):
        signed = sign_pdf_bytes(
            self.minimal_pdf,
            self.alice_priv_pem.encode("utf-8"),
            username="alice_nasabah",
            email="alice@banknusantara.co.id",
        )

        ver = verify_pdf_bytes(
            signed["signed_pdf_bytes"],
            expected_public_key_pem=self.bob_pub_pem.encode("utf-8"),
        )
        self.assertTrue(ver["has_signature"])
        self.assertFalse(ver["matches_expected_owner"])
        self.assertFalse(ver["valid"])
        self.assertEqual(ver["status"], "OWNER_MISMATCH")

    def test_unsigned_pdf_returns_has_signature_false(self):
        ver = verify_pdf_bytes(self.minimal_pdf)
        self.assertFalse(ver["has_signature"])
        self.assertFalse(ver["valid"])
        self.assertEqual(ver["status"], "UNSIGNED")

    def _flip_rsa_signature_hex_byte(self, pdf_bytes: bytes, contents_start: int, contents_end: int) -> bytes:
        """Locate the signer's RSA signature hex bytes inside `/Contents` and flip one nibble."""
        tampered = bytearray(pdf_bytes)
        cms_hex_region = bytes(tampered[contents_start:contents_end]).rstrip(b"0")
        if len(cms_hex_region) % 2 == 1:
            cms_hex_region += b"0"
        ci = cms.ContentInfo.load(bytes.fromhex(cms_hex_region.decode("ascii")), strict=False)
        sig_hex = ci["content"]["signer_infos"][0]["signature"].native.hex().encode("ascii")
        rel_idx = cms_hex_region.find(sig_hex)
        self.assertGreaterEqual(rel_idx, 0)
        flip_at = contents_start + rel_idx + 8
        tampered[flip_at] = ord("a") if tampered[flip_at] != ord("a") else ord("b")
        return bytes(tampered)

    def test_tampered_cms_signature_fails_verification(self):
        signed = sign_pdf_bytes(
            self.minimal_pdf,
            self.alice_priv_pem.encode("utf-8"),
            username="alice_nasabah",
            email="alice@banknusantara.co.id",
        )
        contents_start = signed["signed_pdf_bytes"].find(b"/Contents <") + len(b"/Contents <")
        contents_end = signed["byte_range"][2] - 1
        tampered = self._flip_rsa_signature_hex_byte(
            signed["signed_pdf_bytes"], contents_start, contents_end
        )

        ver = verify_pdf_bytes(tampered)
        self.assertFalse(ver["valid"])
        self.assertTrue(ver["has_signature"])
        self.assertEqual(ver["status"], "INVALID_SIGNATURE")

    def test_non_pdf_input_rejected(self):
        with self.assertRaises(ValueError):
            sign_pdf_bytes(b"NOT A PDF", self.alice_priv_pem.encode("utf-8"), "alice", "a@b.id")

        ver = verify_pdf_bytes(b"NOT A PDF")
        self.assertFalse(ver["valid"])
        self.assertFalse(ver["has_signature"])
        self.assertEqual(ver["status"], "INVALID_PDF")

    def test_multiple_signatures_byterange_chain_valid_and_tamper_detected(self):
        """
        Signing a PDF multiple times produces valid incremental revisions where each
        prior /ByteRange ends cleanly at its own %%EOF and is covered by subsequent
        signatures, while tampering with an earlier signature still fails verification.
        """
        s1 = sign_pdf_bytes(
            self.minimal_pdf,
            self.alice_priv_pem.encode("utf-8"),
            username="alice_nasabah",
            email="alice@banknusantara.co.id",
            reason="Signature One",
        )
        s2 = sign_pdf_bytes(
            s1["signed_pdf_bytes"],
            self.bob_priv_pem.encode("utf-8"),
            username="bob_auditor",
            email="bob@banknusantara.co.id",
            reason="Signature Two",
        )
        s3 = sign_pdf_bytes(
            s2["signed_pdf_bytes"],
            self.alice_priv_pem.encode("utf-8"),
            username="alice_nasabah",
            email="alice@banknusantara.co.id",
            reason="Signature Three",
        )

        pdf_3x = s3["signed_pdf_bytes"]
        ver = verify_pdf_bytes(pdf_3x, expected_public_key_pem=self.alice_pub_pem.encode("utf-8"))
        self.assertTrue(ver["valid"], ver)
        self.assertTrue(ver["has_signature"])
        self.assertEqual(ver["status"], "VALID")
        self.assertTrue(ver["matches_expected_owner"])
        self.assertEqual(ver["signature_count"], 3)
        self.assertEqual(len(ver["signatures"]), 3)

        # Earlier signatures end at their own revision %%EOF (< len(pdf_3x)), final covers whole file
        self.assertFalse(ver["signatures"][0]["covers_whole_file"])
        self.assertFalse(ver["signatures"][1]["covers_whole_file"])
        self.assertTrue(ver["signatures"][2]["covers_whole_file"])
        self.assertEqual(ver["signatures"][0]["reason"], "Signature One")
        self.assertEqual(ver["signatures"][1]["reason"], "Signature Two")
        self.assertEqual(ver["signatures"][2]["reason"], "Signature Three")
        for sig_rep in ver["signatures"]:
            self.assertTrue(sig_rep["valid"])
            self.assertEqual(sig_rep["status"], "VALID")

        # Tampering inside Signature #1's CMS signature must fail even if Signature #2 is intact on top
        s1_len = len(s1["signed_pdf_bytes"])
        c_start = s1["signed_pdf_bytes"].find(b"/Contents <") + len(b"/Contents <")
        c_end = s1["byte_range"][2] - 1
        tampered_early = self._flip_rsa_signature_hex_byte(s1["signed_pdf_bytes"], c_start, c_end)

        re_signed = sign_pdf_bytes(
            tampered_early,
            self.bob_priv_pem.encode("utf-8"),
            username="bob_auditor",
            email="bob@banknusantara.co.id",
            reason="Countersign Over Tampered Sig1",
        )
        self.assertEqual(len(s1["signed_pdf_bytes"]), s1_len)
        ver_tampered_early = verify_pdf_bytes(re_signed["signed_pdf_bytes"])
        self.assertFalse(ver_tampered_early["valid"])
        self.assertEqual(ver_tampered_early["status"], "INVALID_SIGNATURE")
        self.assertIn("Signature #1", ver_tampered_early["error"])

    def test_multiple_signatures_on_xref_stream_and_synthetic_pdf(self):
        xs_pdf = _make_xref_stream_pdf()
        cur = xs_pdf
        for idx in range(1, 4):
            cur = sign_pdf_bytes(
                cur,
                self.alice_priv_pem.encode("utf-8"),
                username="alice_nasabah",
                email="alice@banknusantara.co.id",
                reason=f"XS Sign {idx}",
            )["signed_pdf_bytes"]
        ver_xs = verify_pdf_bytes(cur, self.alice_pub_pem.encode("utf-8"))
        self.assertTrue(ver_xs["valid"], ver_xs)
        self.assertEqual(ver_xs["signature_count"], 3)

        rl_pdf, _, _ = generate_synthetic_pdf(
            "Budi Santoso", "1029384756", "Rp 2.500.000", "STAN8841", "ATM-JKT-042"
        )
        cur_rl = rl_pdf
        for idx in range(1, 4):
            cur_rl = sign_pdf_bytes(
                cur_rl,
                self.alice_priv_pem.encode("utf-8"),
                username="budi_santoso",
                email="budi@banknusantara.co.id",
                reason=f"RL Sign {idx}",
            )["signed_pdf_bytes"]
        ver_rl = verify_pdf_bytes(cur_rl, self.alice_pub_pem.encode("utf-8"))
        self.assertTrue(ver_rl["valid"], ver_rl)
        self.assertEqual(ver_rl["signature_count"], 3)
        self.assertEqual(len(PdfReader(BytesIO(cur_rl)).pages), 1)

    def _assert_all_classic_xref_entries_20_bytes_and_valid(self, pdf_bytes: bytes) -> None:
        """
        Verify ISO 32000-1 §7.5.4 & §7.5.5 strict invariants across every classic xref
        section in `pdf_bytes`:
          1. Every `startxref <offset>` immediately precedes `%%EOF` (no padding gap).
          2. Every classic xref table entry is strictly 20 bytes (including 2-byte EOL).
          3. Every in-use (`n`) entry's byte offset points exactly to `<obj_num> <gen> obj`.
        """
        eof_matches = list(re.finditer(rb"%%EOF", pdf_bytes))
        self.assertGreaterEqual(len(eof_matches), 1)
        for m in eof_matches:
            tail = pdf_bytes[max(0, m.start() - 64) : m.start()]
            self.assertRegex(
                tail,
                rb"startxref\r?\n\d+\r?\n$",
                f"Expected startxref immediately before %%EOF, found: {tail!r}",
            )

        for sx_match in re.finditer(rb"startxref\r?\n(\d+)\r?\n", pdf_bytes):
            xref_off = int(sx_match.group(1))
            if not pdf_bytes[xref_off : xref_off + 4] == b"xref":
                continue  # PDF 1.5+ XRef stream
            pos = xref_off + 4
            while pos < len(pdf_bytes) and pdf_bytes[pos : pos + 1] in (b"\r", b"\n", b" "):
                pos += 1
            while not pdf_bytes[pos : pos + 7] == b"trailer":
                nl_idx = pdf_bytes.find(b"\n", pos)
                self.assertNotEqual(nl_idx, -1)
                header_line = pdf_bytes[pos:nl_idx].strip().decode("ascii")
                start_obj, count = map(int, header_line.split())
                pos = nl_idx + 1
                for idx in range(count):
                    entry = pdf_bytes[pos : pos + 20]
                    self.assertEqual(len(entry), 20, f"XRef entry not 20 bytes: {entry!r}")
                    self.assertRegex(
                        entry,
                        rb"^\d{10} \d{5} [nf](?:\r\n| \n| \r)$",
                        f"Non-ISO-32000-1 20-byte xref entry: {entry!r}",
                    )
                    offset = int(entry[0:10])
                    gen = int(entry[11:16])
                    flag = entry[17:18]
                    if flag == b"n":
                        obj_num = start_obj + idx
                        expected_hdr = f"{obj_num} {gen} obj".encode("ascii")
                        self.assertTrue(
                            pdf_bytes[offset : offset + len(expected_hdr)] == expected_hdr,
                            f"XRef offset {offset} for obj {obj_num} {gen} pointed to "
                            f"{pdf_bytes[offset : offset + 24]!r}",
                        )
                    pos += 20
                while pos < len(pdf_bytes) and pdf_bytes[pos : pos + 1] in (b"\r", b"\n"):
                    pos += 1

    def test_iso32000_xref_20byte_entries_and_clean_synthetic_pdf_padding(self):
        """
        Regression test for Adobe Acrobat compatibility:
        - Synthetic PDF padding must NOT sit between startxref and %%EOF.
        - Every classic xref table entry (base + Rev.1 + Rev.2) must be exact 20 bytes
          with exact object offsets.
        - Rev.1 allocates an indirect /AcroForm so Rev.2 leaves /Root untouched.
        """
        rl_pdf, _, _ = generate_synthetic_pdf(
            "Budi Santoso", "1029384756", "Rp 2.500.000", "STAN8841", "ATM-JKT-042"
        )
        # Base synthetic PDF must be ~350 KB and parse cleanly with stock pypdf (no hack)
        self.assertGreaterEqual(len(rl_pdf), 340 * 1024)
        base_reader = PdfReader(BytesIO(rl_pdf))
        self.assertEqual(len(base_reader.pages), 1)
        self._assert_all_classic_xref_entries_20_bytes_and_valid(rl_pdf)

        # Sign Rev. 1
        s1 = sign_pdf_bytes(
            rl_pdf,
            self.alice_priv_pem.encode("utf-8"),
            username="alice_nasabah",
            email="alice@banknusantara.co.id",
            reason="Rev 1",
        )
        rev1_pdf = s1["signed_pdf_bytes"]
        self._assert_all_classic_xref_entries_20_bytes_and_valid(rev1_pdf)

        # Confirm /AcroForm is an indirect object after Rev. 1
        r1 = PdfReader(BytesIO(rev1_pdf))
        root1 = r1.trailer["/Root"].get_object()
        self.assertTrue(hasattr(root1.raw_get("/AcroForm"), "idnum"))

        # Sign Rev. 2
        s2 = sign_pdf_bytes(
            rev1_pdf,
            self.bob_priv_pem.encode("utf-8"),
            username="bob_auditor",
            email="bob@banknusantara.co.id",
            reason="Rev 2",
        )
        rev2_pdf = s2["signed_pdf_bytes"]
        self._assert_all_classic_xref_entries_20_bytes_and_valid(rev2_pdf)

        # Confirm Rev. 2 incremental update did NOT rewrite /Root Catalog
        root_ref = r1.trailer.raw_get("/Root")
        rev2_delta = rev2_pdf[len(rev1_pdf) :]
        self.assertNotIn(f"{root_ref.idnum} {root_ref.generation} obj".encode("ascii"), rev2_delta)

        ver = verify_pdf_bytes(rev2_pdf, expected_public_key_pem=self.bob_pub_pem.encode("utf-8"))
        self.assertTrue(ver["valid"], ver)
        self.assertEqual(ver["signature_count"], 2)

    def test_rfc3161_http_tsa_server_fallback_and_tamper_detection(self):
        """
        Verify RFC 3161 TimeStampToken embedding & verification:
          1. Local HTTP RFC 3161 TSA server returns valid TimeStampResp over HTTP.
          2. Tampering inside the embedded TimeStampToken triggers INVALID_TIMESTAMP.
          3. Unreachable remote TSA falls back cleanly when tsa_fallback=True, and raises when False.
        """
        received_requests = []

        class _TSAHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                req_body = self.rfile.read(length)
                received_requests.append((self.headers.get("Content-Type"), len(req_body)))
                resp_der = issue_local_rfc3161_timestamp(req_body)
                self.send_response(200)
                self.send_header("Content-Type", "application/timestamp-reply")
                self.send_header("Content-Length", str(len(resp_der)))
                self.end_headers()
                self.wfile.write(resp_der)

            def log_message(self, format, *args):
                return

        server = HTTPServer(("127.0.0.1", 0), _TSAHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            signed = sign_pdf_bytes(
                self.minimal_pdf,
                self.alice_priv_pem.encode("utf-8"),
                username="alice_nasabah",
                email="alice@banknusantara.co.id",
                reason="HTTP TSA Test",
                tsa_url=f"http://127.0.0.1:{port}/tsa",
                tsa_fallback=False,
            )
            self.assertEqual(len(received_requests), 1)
            self.assertEqual(received_requests[0][0], "application/timestamp-query")
            self.assertTrue(signed["tsa"]["tsa_present"])
            self.assertTrue(signed["tsa"]["tsa_valid"])
            self.assertIn("Bank Nusantara Internal RFC 3161 TSA", signed["tsa"]["tsa_authority"])

            ver = verify_pdf_bytes(signed["signed_pdf_bytes"], self.alice_pub_pem.encode("utf-8"))
            self.assertTrue(ver["valid"], ver)
            self.assertTrue(ver["tsa_present"])
            self.assertTrue(ver["tsa_valid"])
            self.assertIsNotNone(ver["tsa_gen_time"])
            self.assertIsNotNone(ver["tsa_serial"])

            # Tamper with the TSA signature bytes at the tail of unsigned_attrs
            tampered = bytearray(signed["signed_pdf_bytes"])
            c_start = tampered.find(b"/Contents <") + len(b"/Contents <")
            c_end = signed["byte_range"][2] - 1
            cms_hex = bytes(tampered[c_start:c_end]).rstrip(b"0")
            flip_pos = c_start + len(cms_hex) - 8
            tampered[flip_pos] = ord("a") if tampered[flip_pos] != ord("a") else ord("b")

            ver_bad_tsa = verify_pdf_bytes(bytes(tampered))
            self.assertFalse(ver_bad_tsa["valid"])
            self.assertTrue(ver_bad_tsa["tsa_present"])
            self.assertFalse(ver_bad_tsa["tsa_valid"])
            self.assertEqual(ver_bad_tsa["status"], "INVALID_TIMESTAMP")

            # Unreachable TSA falls back cleanly when tsa_fallback=True
            fb_signed = sign_pdf_bytes(
                self.minimal_pdf,
                self.alice_priv_pem.encode("utf-8"),
                username="alice_nasabah",
                email="alice@banknusantara.co.id",
                tsa_url="http://127.0.0.1:1/unreachable-tsa",
                tsa_fallback=True,
                tsa_timeout=0.5,
            )
            self.assertTrue(fb_signed["tsa"]["tsa_present"])
            self.assertIn("fallback", fb_signed["tsa"]["tsa_source"])
            self.assertTrue(verify_pdf_bytes(fb_signed["signed_pdf_bytes"])["valid"])

            # Unreachable TSA raises when tsa_fallback=False
            with self.assertRaises(Exception):
                sign_pdf_bytes(
                    self.minimal_pdf,
                    self.alice_priv_pem.encode("utf-8"),
                    username="alice_nasabah",
                    email="alice@banknusantara.co.id",
                    tsa_url="http://127.0.0.1:1/unreachable-tsa",
                    tsa_fallback=False,
                    tsa_timeout=0.5,
                )
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
