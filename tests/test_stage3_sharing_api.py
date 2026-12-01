"""
Integration Tests for Stage 3: Secure Case Sharing REST API
(Directory -> Request -> Approve -> Out-of-Band RSA-OAEP Unlock ->
AES-256-GCM Attachment Download + SHA-256 Verification -> Wrong/Tampered Key Rejection -> Revoke).
"""

from __future__ import annotations

import base64
import hashlib
import tempfile
import unittest
from pathlib import Path

import app.database as db
import app.main as main_mod
from app.crypto_engine import generate_share_key, rsa_encrypt_share_key


class TestStage3SharingAPI(unittest.TestCase):
    """End-to-end integration tests for the Assignment 2 case-sharing workflow."""

    def setUp(self):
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
        self.app = main_mod.create_app()

    def tearDown(self):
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

    def _register(self, username: str, password: str, full_name: str):
        client = self.app.test_client()
        res = client.post("/api/auth/register", json={
            "username": username,
            "password": password,
            "full_name": full_name,
        })
        self.assertEqual(res.status_code, 201)
        return client, res.get_json()

    def test_full_end_to_end_sharing_lifecycle(self):
        # 1. Register Alice (owner), Bob (requester), and Eve (third party)
        alice_client, alice_reg = self._register("alice_owner", "AliceSecret2026!", "Alice Putri")
        bob_client, bob_reg = self._register("bob_auditor", "BobSecret2026!", "Bob Wijaya")
        eve_client, _ = self._register("eve_outsider", "EveSecret2026!", "Eve Outsider")

        alice_fp = alice_reg["user"]["public_key_fingerprint"]
        bob_fp = bob_reg["user"]["public_key_fingerprint"]
        bob_token = bob_reg["token"]

        # 2. Alice files a dispute case with sensitive Tier 1 & Tier 2 fields + 3 files
        case_res = alice_client.post("/api/cases", data={
            "atm_terminal_id": "ATM-JKT-SCBD-099",
            "full_name": "Alice Putri",
            "nik": "3171098765432101",
            "phone": "+6281122334455",
            "mothers_maiden_name": "Ratna Sari",
            "card_pan": "5241480099887766",
            "account_number": "998877665544",
            "atm_stan": "STAN7711",
            "disputed_amount": "Rp 4.250.000",
            "incident_narrative": "Skimming device observed at ATM SCBD 099.",
        })
        self.assertEqual(case_res.status_code, 201)
        case_payload = case_res.get_json()["case"]
        case_id = case_payload["id"]
        case_ref = case_payload["case_reference"]

        # 3. Bob inspects GET /api/shares/directory (Tier 0 metadata only, excludes self)
        dir_res = bob_client.get("/api/shares/directory")
        self.assertEqual(dir_res.status_code, 200)
        dir_users = dir_res.get_json()["users"]
        usernames = [u["username"] for u in dir_users]
        self.assertIn("alice_owner", usernames)
        self.assertIn("eve_outsider", usernames)
        self.assertNotIn("bob_auditor", usernames)

        alice_entry = next(u for u in dir_users if u["username"] == "alice_owner")
        self.assertEqual(alice_entry["public_key_fingerprint"], alice_fp)
        self.assertEqual(len(alice_entry["cases"]), 1)
        dir_case = alice_entry["cases"][0]
        self.assertEqual(set(dir_case.keys()), {"case_id", "case_reference", "atm_terminal_id", "created_at"})
        self.assertEqual(dir_case["case_id"], case_id)
        self.assertEqual(dir_case["case_reference"], case_ref)

        # 4. Alice cannot request her own case
        self_req = alice_client.post("/api/shares/request", json={
            "case_id": case_id,
            "reason": "Self access test",
        })
        self.assertEqual(self_req.status_code, 400)

        # 5. Bob submits a share request -> PENDING
        req_res = bob_client.post("/api/shares/request", json={
            "case_id": case_id,
            "reason": "OJK compliance audit review for ATM SCBD 099",
        })
        self.assertEqual(req_res.status_code, 201)
        share_id = req_res.get_json()["share_id"]
        self.assertEqual(req_res.get_json()["request"]["status"], "PENDING")

        # Duplicate active request is blocked (409)
        dup_res = bob_client.post("/api/shares/request", json={
            "case_id": case_id,
            "reason": "Duplicate request",
        })
        self.assertEqual(dup_res.status_code, 409)

        # 6. Check incoming (Alice) & outgoing (Bob)
        inc_res = alice_client.get("/api/shares/incoming")
        self.assertEqual(inc_res.status_code, 200)
        inc_list = inc_res.get_json()["requests"]
        self.assertEqual(len(inc_list), 1)
        self.assertEqual(inc_list[0]["id"], share_id)
        self.assertEqual(inc_list[0]["requester_username"], "bob_auditor")
        self.assertEqual(inc_list[0]["requester_fingerprint"], bob_fp)
        self.assertEqual(inc_list[0]["case_reference"], case_ref)
        self.assertEqual(inc_list[0]["status"], "PENDING")

        out_res = bob_client.get("/api/shares/outgoing")
        self.assertEqual(out_res.status_code, 200)
        out_list = out_res.get_json()["requests"]
        self.assertEqual(len(out_list), 1)
        self.assertEqual(out_list[0]["owner_username"], "alice_owner")
        self.assertEqual(out_list[0]["owner_fingerprint"], alice_fp)
        self.assertEqual(out_list[0]["status"], "PENDING")
        self.assertFalse(out_list[0]["is_unlocked"])

        # Non-owner cannot approve; requester cannot unlock before approval
        self.assertEqual(bob_client.post(f"/api/shares/{share_id}/approve").status_code, 403)
        self.assertEqual(
            bob_client.post(f"/api/shares/{share_id}/unlock", json={"encrypted_share_key": "abc"}).status_code,
            403,
        )

        # 7. Alice approves the request -> one-time encrypted_share_key_blob
        approve_res = alice_client.post(f"/api/shares/{share_id}/approve")
        self.assertEqual(approve_res.status_code, 200)
        approve_data = approve_res.get_json()
        self.assertEqual(approve_data["status"], "APPROVED")
        encrypted_blob = approve_data["encrypted_share_key_blob"]
        self.assertIsInstance(encrypted_blob, str)
        self.assertGreater(len(encrypted_blob), 100)

        # Cannot re-approve an already APPROVED share
        self.assertEqual(alice_client.post(f"/api/shares/{share_id}/approve").status_code, 400)

        # Verify zero-plaintext at rest in DB and no stored RSA blob for requester
        sr_row = db.get_share_request_by_id(share_id)
        self.assertEqual(sr_row["status"], "APPROVED")
        self.assertNotIn("3171098765432101", sr_row["shared_fields_enc_json"])
        self.assertNotIn("5241480099887766", sr_row["shared_fields_enc_json"])
        self.assertNotIn("Ratna Sari", sr_row["shared_fields_enc_json"])
        self.assertNotIn(encrypted_blob, str(sr_row))
        self.assertTrue((db.VAULT_SHARED / share_id).is_dir())
        self.assertEqual(len(list((db.VAULT_SHARED / share_id).glob("*.enc"))), 3)

        # 8. Before unlocking, Bob cannot download shared attachments
        first_att_id = case_payload["attachments"]["id_scan"]["id"]
        pre_dl = bob_client.get(f"/api/shares/{share_id}/attachments/{first_att_id}/download")
        self.assertEqual(pre_dl.status_code, 403)

        # 9. Wrong-user, tampered, and wrong-key unlock attempts are rejected
        # 9a. Eve (wrong requester)
        eve_unlock = eve_client.post(
            f"/api/shares/{share_id}/unlock",
            json={"encrypted_share_key": encrypted_blob},
        )
        self.assertEqual(eve_unlock.status_code, 403)

        # 9b. Tampered RSA ciphertext blob
        raw_blob = bytearray(base64.b64decode(encrypted_blob))
        raw_blob[12] ^= 0xFF
        tampered_blob = base64.b64encode(raw_blob).decode("ascii")
        tampered_unlock = bob_client.post(
            f"/api/shares/{share_id}/unlock",
            json={"encrypted_share_key": tampered_blob},
        )
        self.assertEqual(tampered_unlock.status_code, 403)

        # 9c. Valid RSA-OAEP blob encrypted for Alice instead of Bob
        alice_db = db.get_user_by_username("alice_owner")
        wrong_recipient_blob = rsa_encrypt_share_key(generate_share_key(), alice_db["public_key_pem"])
        wrong_recipient_unlock = bob_client.post(
            f"/api/shares/{share_id}/unlock",
            json={"encrypted_share_key": wrong_recipient_blob},
        )
        self.assertEqual(wrong_recipient_unlock.status_code, 403)

        # 9d. Valid RSA-OAEP blob for Bob, but containing a DIFFERENT 32-byte key (GCM tag mismatch)
        bob_db = db.get_user_by_username("bob_auditor")
        wrong_sym_blob = rsa_encrypt_share_key(generate_share_key(), bob_db["public_key_pem"])
        wrong_sym_unlock = bob_client.post(
            f"/api/shares/{share_id}/unlock",
            json={"encrypted_share_key": wrong_sym_blob},
        )
        self.assertEqual(wrong_sym_unlock.status_code, 403)

        # 10. Bob unlocks with the genuine out-of-band RSA-encrypted share key blob
        unlock_res = bob_client.post(
            f"/api/shares/{share_id}/unlock",
            json={"encrypted_share_key": encrypted_blob},
        )
        self.assertEqual(unlock_res.status_code, 200)
        unlock_data = unlock_res.get_json()
        self.assertTrue(unlock_data["aad_verified"])
        unlocked_case = unlock_data["case"]
        self.assertEqual(unlocked_case["full_name"], "Alice Putri")
        self.assertEqual(unlocked_case["nik"], "3171098765432101")
        self.assertEqual(unlocked_case["card_pan"], "5241480099887766")
        self.assertEqual(unlocked_case["atm_stan"], "STAN7711")
        self.assertEqual(unlocked_case["dispute_amount"], "Rp 4.250.000")
        self.assertEqual(len(unlock_data["attachments"]), 3)

        # Outgoing list reflects unlocked RAM state
        out_unlocked = bob_client.get("/api/shares/outgoing").get_json()["requests"][0]
        self.assertTrue(out_unlocked["is_unlocked"])
        self.assertIn(share_id, main_mod.ACTIVE_KEY_SESSIONS[bob_token]["unlocked_shares"])

        # 11. Bob downloads all 3 attachments and verifies bit-for-bit SHA-256 parity with Alice's files
        for att in unlock_data["attachments"]:
            att_id = att["id"]
            bob_dl = bob_client.get(f"/api/shares/{share_id}/attachments/{att_id}/download")
            self.assertEqual(bob_dl.status_code, 200)
            self.assertEqual(bob_dl.headers.get("X-SHA256-Verified"), "true")
            self.assertEqual(bob_dl.headers.get("X-Decryption-Cipher"), "AES-256-GCM-SHARED")
            self.assertEqual(hashlib.sha256(bob_dl.data).hexdigest(), att["plaintext_sha256"])

            alice_dl = alice_client.get(f"/api/attachments/{att_id}/download?cipher=aes")
            self.assertEqual(alice_dl.status_code, 200)
            self.assertEqual(bob_dl.data, alice_dl.data)

        # 12. Non-owner cannot revoke; Alice revokes -> purges DB, disk, and Bob's RAM cache
        self.assertEqual(bob_client.post(f"/api/shares/{share_id}/revoke").status_code, 403)

        revoke_res = alice_client.post(f"/api/shares/{share_id}/revoke")
        self.assertEqual(revoke_res.status_code, 200)
        self.assertEqual(revoke_res.get_json()["status"], "REVOKED")

        # DB snapshot columns cleared & shared vault dir deleted
        revoked_row = db.get_share_request_by_id(share_id)
        self.assertEqual(revoked_row["status"], "REVOKED")
        self.assertIsNone(revoked_row["wrapped_share_key_owner"])
        self.assertIsNone(revoked_row["shared_fields_enc_json"])
        self.assertIsNone(revoked_row["shared_attachments_meta_json"])
        self.assertFalse((db.VAULT_SHARED / share_id).exists())

        # Bob's RAM cache evicted and further download/unlock blocked
        self.assertNotIn(share_id, main_mod.ACTIVE_KEY_SESSIONS[bob_token]["unlocked_shares"])
        self.assertEqual(
            bob_client.get(f"/api/shares/{share_id}/attachments/{first_att_id}/download").status_code,
            403,
        )
        self.assertEqual(
            bob_client.post(f"/api/shares/{share_id}/unlock", json={"encrypted_share_key": encrypted_blob}).status_code,
            403,
        )

        # Alice's own original case & attachments remain completely intact
        alice_check = alice_client.get(f"/api/attachments/{first_att_id}/download?cipher=aes")
        self.assertEqual(alice_check.status_code, 200)
        self.assertEqual(alice_check.headers.get("X-SHA256-Verified"), "true")


if __name__ == "__main__":
    unittest.main()
