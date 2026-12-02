"""
Isolated Integration Tests for Assignment 3, Stage 3:
PDF Digital Signing & Verification REST API:
- POST /api/cases/<case_id>/attachments/<attachment_id>/sign
- GET  /api/cases/<case_id>/attachments/<attachment_id>/verify?cipher=aes|des|rc4
- GET  /api/shares/<share_id>/attachments/<attachment_id>/verify
- POST /api/signatures/verify-upload
"""

from __future__ import annotations

import io
import os
import tempfile
import unittest
from pathlib import Path

import app.database as db
import app.main as main_mod


class TestAssignment3Stage3SigningAPI(unittest.TestCase):
    """End-to-end tests for PDF signing, tri-cipher vault verification, tamper detection, and shared verification."""

    def setUp(self):
        self._prev_tsa_url = os.environ.get("BN_TSA_URL")
        os.environ["BN_TSA_URL"] = "local"
        self._tmpdir = tempfile.TemporaryDirectory()
        tmp_path = Path(self._tmpdir.name)

        self._orig_paths = (
            db.STORAGE_DIR,
            db.DB_PATH,
            db.VAULT_DIR,
            db.VAULT_AES,
            db.VAULT_DES,
            db.VAULT_RC4,
            db.VAULT_SHARED,
            main_mod.VAULT_AES,
            main_mod.VAULT_DES,
            main_mod.VAULT_RC4,
            main_mod.VAULT_SHARED,
        )

        storage_dir = tmp_path / "storage"
        vault_dir = storage_dir / "vault"
        db.STORAGE_DIR = storage_dir
        db.DB_PATH = storage_dir / "bank_vault.db"
        db.VAULT_DIR = vault_dir
        db.VAULT_AES = vault_dir / "aes"
        db.VAULT_DES = vault_dir / "des"
        db.VAULT_RC4 = vault_dir / "rc4"
        db.VAULT_SHARED = vault_dir / "shared"

        main_mod.VAULT_AES = db.VAULT_AES
        main_mod.VAULT_DES = db.VAULT_DES
        main_mod.VAULT_RC4 = db.VAULT_RC4
        main_mod.VAULT_SHARED = db.VAULT_SHARED

        main_mod.ACTIVE_KEY_SESSIONS.clear()
        self.flask_app = main_mod.create_app()
        self.flask_app.config["TESTING"] = True

    def tearDown(self):
        if self._prev_tsa_url is None:
            os.environ.pop("BN_TSA_URL", None)
        else:
            os.environ["BN_TSA_URL"] = self._prev_tsa_url
        main_mod.ACTIVE_KEY_SESSIONS.clear()
        (
            db.STORAGE_DIR,
            db.DB_PATH,
            db.VAULT_DIR,
            db.VAULT_AES,
            db.VAULT_DES,
            db.VAULT_RC4,
            db.VAULT_SHARED,
            main_mod.VAULT_AES,
            main_mod.VAULT_DES,
            main_mod.VAULT_RC4,
            main_mod.VAULT_SHARED,
        ) = self._orig_paths
        self._tmpdir.cleanup()

    def _register_and_client(self, username: str, email: str, password: str = "StrongPass#2026"):
        client = self.flask_app.test_client()
        resp = client.post(
            "/api/auth/register",
            json={"username": username, "email": email, "password": password},
        )
        self.assertEqual(resp.status_code, 201, resp.get_data(as_text=True))
        return client, resp.get_json()

    def _create_demo_case(self, client):
        resp = client.post("/api/cases/demo")
        self.assertEqual(resp.status_code, 201, resp.get_data(as_text=True))
        case_id = resp.get_json()["case_id"]
        detail = client.get(f"/api/cases/{case_id}?cipher=aes").get_json()
        atts = detail["attachments"]
        return case_id, atts

    def test_sign_and_verify_pdf_across_tri_cipher_vault(self):
        """
        Owner signs a PDF attachment, non-owners/non-PDFs/missing-keypair are rejected,
        and verifying across AES, DES, and RC4 all return VALID matching the owner.
        """
        alice_client, alice_reg = self._register_and_client("alice_owner", "alice@banknusantara.co.id")
        bob_client, _ = self._register_and_client("bob_auditor", "bob@banknusantara.co.id")
        alice_fp = alice_reg["user"]["public_key_fingerprint"]

        case_id, atts = self._create_demo_case(alice_client)
        pdf_id = atts["office_doc"]["id"]
        svg_id = atts["id_scan"]["id"]
        mp4_id = atts["video_evidence"]["id"]

        # 1. Non-owner cannot sign or verify Alice's attachment
        bob_sign = bob_client.post(f"/api/cases/{case_id}/attachments/{pdf_id}/sign", json={"reason": "Unauthorized"})
        self.assertEqual(bob_sign.status_code, 404)
        bob_verify = bob_client.get(f"/api/cases/{case_id}/attachments/{pdf_id}/verify?cipher=aes")
        self.assertEqual(bob_verify.status_code, 404)

        # 2. Non-PDF attachments are rejected with 400
        svg_sign = alice_client.post(f"/api/cases/{case_id}/attachments/{svg_id}/sign", json={})
        self.assertEqual(svg_sign.status_code, 400)
        self.assertIn("Only PDF", svg_sign.get_json()["error"])

        mp4_sign = alice_client.post(f"/api/cases/{case_id}/attachments/{mp4_id}/sign", json={})
        self.assertEqual(mp4_sign.status_code, 400)

        # 3. Missing RSA private key in ACTIVE_KEY_SESSIONS returns 400
        alice_session_entry = next(
            v for v in main_mod.ACTIVE_KEY_SESSIONS.values() if v["username"] == "alice_owner"
        )
        saved_priv_key = alice_session_entry["private_key_pem"]
        alice_session_entry["private_key_pem"] = None
        no_key_resp = alice_client.post(f"/api/cases/{case_id}/attachments/{pdf_id}/sign", json={})
        self.assertEqual(no_key_resp.status_code, 400)
        self.assertIn("private key", no_key_resp.get_json()["error"].lower())
        alice_session_entry["private_key_pem"] = saved_priv_key

        # 4. Before signing, verify endpoint reports UNSIGNED
        pre_ver = alice_client.get(f"/api/cases/{case_id}/attachments/{pdf_id}/verify?cipher=aes")
        self.assertEqual(pre_ver.status_code, 200)
        pre_data = pre_ver.get_json()
        self.assertFalse(pre_data["valid"])
        self.assertFalse(pre_data["has_signature"])
        self.assertEqual(pre_data["status"], "UNSIGNED")

        # 5. Sign the PDF attachment as owner
        custom_reason = "Affidavit of Disputed ATM Withdrawal #4021"
        sign_resp = alice_client.post(
            f"/api/cases/{case_id}/attachments/{pdf_id}/sign",
            json={"reason": custom_reason},
        )
        self.assertEqual(sign_resp.status_code, 200, sign_resp.get_data(as_text=True))
        sign_payload = sign_resp.get_json()
        sig = sign_payload["signature"]
        self.assertTrue(sig["is_signed"])
        self.assertEqual(sig["signer_fingerprint"], alice_fp)
        self.assertEqual(sig["signature_reason"], custom_reason)
        self.assertEqual(len(sig["byte_range"]), 4)
        self.assertTrue(sig["signed_at"])
        self.assertEqual(len(sig["pdf_sha256"]), 64)
        self.assertIsNotNone(sig.get("tsa"))
        self.assertTrue(sig["tsa"]["tsa_present"])
        self.assertTrue(sig["tsa"]["tsa_valid"])

        # 6. Case detail endpoint exposes updated signature metadata
        case_after = alice_client.get(f"/api/cases/{case_id}?cipher=aes").get_json()
        doc_meta = case_after["attachments"]["office_doc"]
        self.assertTrue(doc_meta["is_signed"])
        self.assertEqual(doc_meta["signature_fingerprint"], alice_fp)
        self.assertEqual(doc_meta["signature_reason"], custom_reason)
        self.assertEqual(doc_meta["signed_at"], sig["signed_at"])
        self.assertEqual(doc_meta["sha256"], sig["pdf_sha256"])

        # 7. Verify across all 3 ciphers (AES, DES, RC4)
        for cipher_name in ("aes", "des", "rc4"):
            ver_resp = alice_client.get(f"/api/cases/{case_id}/attachments/{pdf_id}/verify?cipher={cipher_name}")
            self.assertEqual(ver_resp.status_code, 200, f"{cipher_name}: {ver_resp.get_data(as_text=True)}")
            report = ver_resp.get_json()
            self.assertTrue(report["valid"], f"{cipher_name} failed: {report}")
            self.assertTrue(report["has_signature"])
            self.assertEqual(report["status"], "VALID")
            self.assertTrue(report["matches_expected_owner"])
            self.assertEqual(report["signer_fingerprint"], alice_fp)
            self.assertEqual(report["reason"], custom_reason)
            self.assertEqual(report["cipher_used"], cipher_name.upper())
            self.assertIsNotNone(report["registered_user"])
            self.assertEqual(report["registered_user"]["username"], "alice_owner")
            self.assertEqual(report["registered_user"]["email"], "alice@banknusantara.co.id")
            self.assertTrue(report["tsa_present"])
            self.assertTrue(report["tsa_valid"])
            self.assertIsNotNone(report["tsa_authority"])
            self.assertIsNotNone(report["tsa_gen_time"])

    def test_download_and_standalone_verify_upload_and_tamper_detection(self):
        """
        Signed PDF downloaded from any cipher verifies via /api/signatures/verify-upload,
        while flipping 1 byte inside the signed PDF body triggers TAMPERED_CONTENT.
        """
        alice_client, alice_reg = self._register_and_client("alice_signer", "alice.s@banknusantara.co.id")
        bob_client, _ = self._register_and_client("bob_verifier", "bob.v@banknusantara.co.id")
        alice_fp = alice_reg["user"]["public_key_fingerprint"]

        case_id, atts = self._create_demo_case(alice_client)
        pdf_id = atts["office_doc"]["id"]

        # Download unsigned PDF before signing
        unsigned_dl = alice_client.get(f"/api/attachments/{pdf_id}/download?cipher=aes")
        self.assertEqual(unsigned_dl.status_code, 200)
        unsigned_bytes = unsigned_dl.data

        # Upload unsigned PDF to standalone verifier
        unsigned_ver = bob_client.post(
            "/api/signatures/verify-upload",
            data={"file": (io.BytesIO(unsigned_bytes), "unsigned_affidavit.pdf")},
            content_type="multipart/form-data",
        )
        self.assertEqual(unsigned_ver.status_code, 200)
        u_rep = unsigned_ver.get_json()
        self.assertFalse(u_rep["valid"])
        self.assertFalse(u_rep["has_signature"])
        self.assertEqual(u_rep["status"], "UNSIGNED")

        # Sign PDF as Alice
        sign_resp = alice_client.post(
            f"/api/cases/{case_id}/attachments/{pdf_id}/sign",
            json={"reason": "Official Branch Verification"},
        )
        self.assertEqual(sign_resp.status_code, 200)

        # Download signed PDF across AES, DES, RC4 and ensure identical bytes + SHA-256 header
        dl_aes = alice_client.get(f"/api/attachments/{pdf_id}/download?cipher=aes")
        dl_des = alice_client.get(f"/api/attachments/{pdf_id}/download?cipher=des")
        dl_rc4 = alice_client.get(f"/api/attachments/{pdf_id}/download?cipher=rc4")
        for resp in (dl_aes, dl_des, dl_rc4):
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.headers.get("X-SHA256-Verified"), "true")
        signed_bytes = dl_aes.data
        self.assertEqual(signed_bytes, dl_des.data)
        self.assertEqual(signed_bytes, dl_rc4.data)

        # Standalone verification by another authenticated user (Bob) succeeds
        valid_ver = bob_client.post(
            "/api/signatures/verify-upload",
            data={"file": (io.BytesIO(signed_bytes), "signed_affidavit.pdf")},
            content_type="multipart/form-data",
        )
        self.assertEqual(valid_ver.status_code, 200, valid_ver.get_data(as_text=True))
        v_rep = valid_ver.get_json()
        self.assertTrue(v_rep["valid"])
        self.assertTrue(v_rep["has_signature"])
        self.assertEqual(v_rep["status"], "VALID")
        self.assertEqual(v_rep["signer_fingerprint"], alice_fp)
        self.assertEqual(v_rep["registered_user"]["username"], "alice_signer")
        self.assertEqual(v_rep["filename"], "signed_affidavit.pdf")
        self.assertEqual(v_rep["file_size"], len(signed_bytes))

        # Flip 1 byte inside the signed document body (early byte in PDF content)
        tampered = bytearray(signed_bytes)
        tamper_idx = min(64, len(tampered) - 1)
        tampered[tamper_idx] ^= 0x01
        tamper_ver = bob_client.post(
            "/api/signatures/verify-upload",
            data={"file": (io.BytesIO(bytes(tampered)), "tampered_affidavit.pdf")},
            content_type="multipart/form-data",
        )
        self.assertEqual(tamper_ver.status_code, 200)
        t_rep = tamper_ver.get_json()
        self.assertFalse(t_rep["valid"])
        self.assertTrue(t_rep["has_signature"])
        self.assertEqual(t_rep["status"], "TAMPERED_CONTENT")

        # Missing or empty file returns 400
        missing_resp = bob_client.post("/api/signatures/verify-upload", data={}, content_type="multipart/form-data")
        self.assertEqual(missing_resp.status_code, 400)
        empty_resp = bob_client.post(
            "/api/signatures/verify-upload",
            data={"file": (io.BytesIO(b""), "empty.pdf")},
            content_type="multipart/form-data",
        )
        self.assertEqual(empty_resp.status_code, 400)

    def test_share_signed_pdf_with_auditor_and_verify_shared_endpoint(self):
        """
        Alice signs a PDF, shares the dispute case with Bob via Assignment 2 RSA key exchange,
        Bob unlocks the share, and verifies the signed PDF via /api/shares/<share_id>/attachments/<att_id>/verify.
        """
        alice_client, alice_reg = self._register_and_client("alice_sharer", "alice.sh@banknusantara.co.id")
        bob_client, _ = self._register_and_client("bob_auditor_sh", "bob.sh@banknusantara.co.id")
        alice_fp = alice_reg["user"]["public_key_fingerprint"]

        case_id, atts = self._create_demo_case(alice_client)
        pdf_id = atts["office_doc"]["id"]

        # 1. Alice signs the PDF attachment
        sign_resp = alice_client.post(
            f"/api/cases/{case_id}/attachments/{pdf_id}/sign",
            json={"reason": "Signed Prior to Audit Share"},
        )
        self.assertEqual(sign_resp.status_code, 200)

        # 2. Bob requests access to Alice's case
        req_resp = bob_client.post(
            "/api/shares/request",
            json={"case_id": case_id, "reason": "External Compliance Audit"},
        )
        self.assertEqual(req_resp.status_code, 201, req_resp.get_data(as_text=True))
        share_id = req_resp.get_json()["share_id"]

        # 3. Alice approves and receives RSA-OAEP encrypted share key for Bob
        app_resp = alice_client.post(f"/api/shares/{share_id}/approve")
        self.assertEqual(app_resp.status_code, 200, app_resp.get_data(as_text=True))
        enc_share_key = app_resp.get_json()["encrypted_share_key_blob"]

        # 4. Before unlocking, Bob cannot verify the shared PDF (403)
        locked_ver = bob_client.get(f"/api/shares/{share_id}/attachments/{pdf_id}/verify")
        self.assertEqual(locked_ver.status_code, 403)

        # Owner (non-requester) cannot call requester-only verify route (403)
        owner_ver = alice_client.get(f"/api/shares/{share_id}/attachments/{pdf_id}/verify")
        self.assertEqual(owner_ver.status_code, 403)

        # 5. Bob unlocks the shared case with the RSA-encrypted share key
        unlock_resp = bob_client.post(
            f"/api/shares/{share_id}/unlock",
            json={"encrypted_share_key": enc_share_key},
        )
        self.assertEqual(unlock_resp.status_code, 200, unlock_resp.get_data(as_text=True))
        unlock_data = unlock_resp.get_json()
        shared_pdf_meta = unlock_data["attachments_by_category"]["office_doc"]
        self.assertTrue(shared_pdf_meta["is_signed"])
        self.assertEqual(shared_pdf_meta["signature_fingerprint"], alice_fp)
        self.assertEqual(shared_pdf_meta["signature_reason"], "Signed Prior to Audit Share")

        # 6. Bob verifies the shared PDF signature against Alice's public key
        shared_ver = bob_client.get(f"/api/shares/{share_id}/attachments/{pdf_id}/verify")
        self.assertEqual(shared_ver.status_code, 200, shared_ver.get_data(as_text=True))
        s_rep = shared_ver.get_json()
        self.assertTrue(s_rep["valid"], f"Shared PDF verification failed: {s_rep}")
        self.assertTrue(s_rep["has_signature"])
        self.assertEqual(s_rep["status"], "VALID")
        self.assertTrue(s_rep["matches_expected_owner"])
        self.assertEqual(s_rep["signer_fingerprint"], alice_fp)
        self.assertEqual(s_rep["reason"], "Signed Prior to Audit Share")
        self.assertEqual(s_rep["owner_username"], "alice_sharer")
        self.assertIsNotNone(s_rep["registered_user"])
        self.assertEqual(s_rep["registered_user"]["username"], "alice_sharer")

        # 7. After Alice revokes the share, Bob can no longer verify it (403)
        rev_resp = alice_client.post(f"/api/shares/{share_id}/revoke")
        self.assertEqual(rev_resp.status_code, 200)
        revoked_ver = bob_client.get(f"/api/shares/{share_id}/attachments/{pdf_id}/verify")
        self.assertEqual(revoked_ver.status_code, 403)

    def test_signing_same_pdf_multiple_times_via_api_remains_valid(self):
        """
        Signing the same vaulted PDF attachment 3 times appends valid incremental
        signatures and passes vault verification across AES/DES/RC4 and verify-upload.
        """
        alice_client, alice_reg = self._register_and_client("alice_multi", "alice.m@banknusantara.co.id")
        alice_fp = alice_reg["user"]["public_key_fingerprint"]
        case_id, atts = self._create_demo_case(alice_client)
        pdf_id = atts["office_doc"]["id"]

        for i in range(1, 4):
            resp = alice_client.post(
                f"/api/cases/{case_id}/attachments/{pdf_id}/sign",
                json={"reason": f"Attestation #{i}"},
            )
            self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))

        for cipher_name in ("aes", "des", "rc4"):
            ver_resp = alice_client.get(f"/api/cases/{case_id}/attachments/{pdf_id}/verify?cipher={cipher_name}")
            self.assertEqual(ver_resp.status_code, 200)
            rep = ver_resp.get_json()
            self.assertTrue(rep["valid"], rep)
            self.assertEqual(rep["status"], "VALID")
            self.assertEqual(rep["signature_count"], 3)
            self.assertEqual(len(rep["signatures"]), 3)
            self.assertEqual(rep["signer_fingerprint"], alice_fp)
            self.assertEqual(rep["reason"], "Attestation #3")

        dl = alice_client.get(f"/api/attachments/{pdf_id}/download?cipher=aes")
        self.assertEqual(dl.status_code, 200)
        up = alice_client.post(
            "/api/signatures/verify-upload",
            data={"file": (io.BytesIO(dl.data), "multi_signed.pdf")},
            content_type="multipart/form-data",
        )
        self.assertEqual(up.status_code, 200)
        up_rep = up.get_json()
        self.assertTrue(up_rep["valid"], up_rep)
        self.assertEqual(up_rep["signature_count"], 3)


if __name__ == "__main__":
    unittest.main()
