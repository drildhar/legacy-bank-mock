"""
Isolated Integration Tests for Assignment 3, Stage 2:
- Safe migration of legacy `case_attachments` table to add signature metadata columns.
- `update_attachment_signature()` atomic update & exposure in `GET /api/cases/<case_id>`.
- `POST /api/auth/keys/generate` (explicit generation for users without keys + idempotent behavior).
- `GET /api/auth/me` `has_keypair` flag.
- `get_user_by_public_key_fingerprint()` public lookup.
"""

from __future__ import annotations

import base64
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

import app.database as db
import app.main as main_mod
from app.crypto_engine import (
    derive_kek,
    generate_dek_bundle,
    hash_password,
    unwrap_private_key,
    wrap_dek_bundle,
)


class TestAssignment3Stage2DBAndKeys(unittest.TestCase):
    """Tests Assignment 3 Stage 2 DB migrations, signature metadata, and explicit keypair generation."""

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

    def test_legacy_attachments_table_migration_preserves_rows(self):
        """Existing case_attachments table without signature columns migrates cleanly on init_db()."""
        db.STORAGE_DIR.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db.DB_PATH))
        with conn:
            conn.execute("""
            CREATE TABLE users (
                id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                email TEXT NOT NULL,
                auth_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                kdf_salt TEXT NOT NULL,
                wrapped_dek_bundle TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """)
            conn.execute("""
            CREATE TABLE dispute_cases (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                case_reference TEXT NOT NULL,
                atm_terminal_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                enc_full_name TEXT NOT NULL,
                enc_nik TEXT NOT NULL,
                enc_phone TEXT NOT NULL,
                enc_mothers_maiden_name TEXT NOT NULL,
                enc_card_pan TEXT NOT NULL,
                enc_account_number TEXT NOT NULL,
                enc_atm_stan TEXT NOT NULL,
                enc_dispute_amount TEXT NOT NULL,
                enc_incident_narrative TEXT NOT NULL,
                field_telemetry_json TEXT NOT NULL
            );
            """)
            conn.execute("""
            CREATE TABLE case_attachments (
                id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                category TEXT NOT NULL,
                enc_original_filename TEXT NOT NULL,
                enc_mime_type TEXT NOT NULL,
                plaintext_size INTEGER NOT NULL,
                plaintext_sha256 TEXT NOT NULL,
                aes_meta_json TEXT NOT NULL,
                des_meta_json TEXT NOT NULL,
                rc4_meta_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """)
            conn.execute(
                "INSERT INTO users VALUES ('u1','old_u','old@b.id','s','h','ks','{}','2026-01-01T00:00:00Z')"
            )
            conn.execute(
                "INSERT INTO dispute_cases VALUES ('c1','u1','DSP-1','ATM-1','2026-01-01T00:00:00Z','{}','{}','{}','{}','{}','{}','{}','{}','{}','{}')"
            )
            conn.execute(
                "INSERT INTO case_attachments VALUES ('a1','c1','u1','office_doc','{}','{}',1024,'abc','{}','{}','{}','2026-01-01T00:00:00Z')"
            )
        conn.close()

        # Run init_db() twice to confirm idempotency
        db.init_db()
        db.init_db()

        conn = db.get_db_connection()
        try:
            cols = {row["name"] for row in conn.execute("PRAGMA table_info(case_attachments);").fetchall()}
            for expected in ("is_signed", "signed_by_user_id", "signature_fingerprint", "signed_at", "signature_reason"):
                self.assertIn(expected, cols)

            row = conn.execute("SELECT * FROM case_attachments WHERE id = 'a1'").fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["is_signed"], 0)
            self.assertIsNone(row["signed_by_user_id"])
            self.assertIsNone(row["signature_fingerprint"])
            self.assertIsNone(row["signed_at"])
            self.assertIsNone(row["signature_reason"])
        finally:
            conn.close()

    def test_explicit_keypair_generate_and_idempotency_and_fingerprint_lookup(self):
        """
        Tests POST /api/auth/keys/generate:
        1. For a user without a keypair -> generates RSA-2048, wraps with session KEK,
           saves to DB, loads into ACTIVE_KEY_SESSIONS, returns 201 + generated=True.
        2. Re-calling when keypair exists -> returns 200 + already_exists=True (idempotent).
        3. get_user_by_public_key_fingerprint() resolves the registered user cleanly.
        """
        app = main_mod.create_app()
        client = app.test_client()

        # Create a user WITHOUT an RSA keypair directly in DB
        pwd = "NoKeyUser2026!"
        dek = generate_dek_bundle()
        wrapped = wrap_dek_bundle(dek, pwd)
        pwd_info = hash_password(pwd)
        user = db.create_user(
            username="nokey_customer",
            email="nokey@banknusantara.co.id",
            auth_salt=pwd_info["salt_hex"],
            password_hash=pwd_info["hash_hex"],
            kdf_salt=wrapped["kdf_salt_hex"],
            wrapped_dek_bundle=wrapped["wrapped_bundle_json"],
        )

        # Simulate an authenticated session prior to RSA keypair creation
        token = "test-session-nokey"
        main_mod.ACTIVE_KEY_SESSIONS[token] = {
            "user_id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "full_name": "No Key Customer",
            "kek": derive_kek(pwd, user["kdf_salt"]),
            "dek_bundle": dek,
            "public_key_pem": None,
            "public_key_fingerprint": None,
            "private_key_pem": None,
        }
        headers = {"Authorization": f"Bearer {token}"}

        # /api/auth/me reports has_keypair == False initially
        me_before = client.get("/api/auth/me", headers=headers).get_json()
        self.assertTrue(me_before["authenticated"])
        self.assertFalse(me_before["has_keypair"])
        self.assertFalse(me_before["user"]["has_keypair"])

        # 1. Generate keypair explicitly -> 201
        gen_res = client.post("/api/auth/keys/generate", headers=headers)
        self.assertEqual(gen_res.status_code, 201)
        gen_data = gen_res.get_json()
        self.assertTrue(gen_data["generated"])
        self.assertFalse(gen_data["already_exists"])
        self.assertTrue(gen_data["has_keypair"])
        fp = gen_data["public_key_fingerprint"]
        self.assertEqual(len(fp.split(":")), 32)

        # Verify loaded into RAM session and persisted & wrapped in DB
        sess = main_mod.ACTIVE_KEY_SESSIONS[token]
        self.assertTrue(sess["private_key_pem"].startswith("-----BEGIN RSA PRIVATE KEY-----"))
        self.assertEqual(sess["public_key_fingerprint"], fp)

        db_user = db.get_user_by_id(user["id"])
        self.assertEqual(db_user["public_key_fingerprint"], fp)
        self.assertNotIn("BEGIN RSA PRIVATE KEY", db_user["wrapped_private_key"])
        # Confirm password-based unwrap works on future logins
        unwrapped_priv = unwrap_private_key(db_user["wrapped_private_key"], pwd, db_user["kdf_salt"])
        self.assertEqual(unwrapped_priv, sess["private_key_pem"])

        # /api/auth/me now reports has_keypair == True
        me_after = client.get("/api/auth/me", headers=headers).get_json()
        self.assertTrue(me_after["has_keypair"])
        self.assertTrue(me_after["user"]["has_keypair"])
        self.assertEqual(me_after["user"]["public_key_fingerprint"], fp)

        # 2. Calling /api/auth/keys/generate again is idempotent -> 200
        gen_again = client.post("/api/auth/keys/generate", headers=headers)
        self.assertEqual(gen_again.status_code, 200)
        again_data = gen_again.get_json()
        self.assertTrue(again_data["already_exists"])
        self.assertFalse(again_data["generated"])
        self.assertEqual(again_data["public_key_fingerprint"], fp)

        # 3. Fingerprint lookup (case-insensitive, public fields only)
        found = db.get_user_by_public_key_fingerprint(fp.lower())
        self.assertIsNotNone(found)
        self.assertEqual(found["id"], user["id"])
        self.assertEqual(found["username"], "nokey_customer")
        self.assertEqual(found["email"], "nokey@banknusantara.co.id")
        for secret in ("password_hash", "auth_salt", "kdf_salt", "wrapped_dek_bundle", "wrapped_private_key"):
            self.assertNotIn(secret, found)

        self.assertIsNone(db.get_user_by_public_key_fingerprint("00:11:22:33"))

    def test_update_attachment_signature_and_case_detail_exposure(self):
        """update_attachment_signature() persists metadata and GET /api/cases/<id> returns it."""
        app = main_mod.create_app()
        client = app.test_client()

        demo_res = client.post("/api/cases/demo")
        self.assertEqual(demo_res.status_code, 201)
        case_data = demo_res.get_json()["case"]
        case_id = case_data["id"]
        doc_att_id = case_data["attachments"]["office_doc"]["id"]
        me = client.get("/api/auth/me").get_json()["user"]

        # Before signing: is_signed is False
        detail_before = client.get(f"/api/cases/{case_id}?cipher=aes").get_json()
        doc_before = detail_before["attachments"]["office_doc"]
        self.assertFalse(doc_before["is_signed"])
        self.assertIsNone(doc_before["signed_by_user_id"])
        self.assertIsNone(doc_before["signature_fingerprint"])

        # Atomically update signature metadata via helper
        dummy_b64 = base64.b64encode(b"0" * 16).decode("ascii")
        dummy_mac = base64.b64encode(b"1" * 32).decode("ascii")
        updated = db.update_attachment_signature(
            attachment_id=doc_att_id,
            signed_by_user_id=me["id"],
            signature_fingerprint=me["public_key_fingerprint"],
            signed_at="2026-12-01T14:55:00+00:00",
            signature_reason="Bank Nusantara ATM Dispute Affidavit",
            plaintext_size=365000,
            plaintext_sha256="a" * 64,
            aes_iv=dummy_b64,
            aes_mac=dummy_mac,
            aes_size=365008,
            des_iv=base64.b64encode(b"2" * 8).decode("ascii"),
            des_mac=dummy_mac,
            des_size=365008,
            rc4_nonce=dummy_b64,
            rc4_mac=dummy_mac,
            rc4_size=365000,
        )
        self.assertIsNotNone(updated)
        self.assertEqual(updated["is_signed"], 1)
        self.assertEqual(json.loads(updated["aes_meta_json"])["iv_b64"], dummy_b64)

        # Verify GET /api/cases/<case_id> returns signature metadata
        detail_after = client.get(f"/api/cases/{case_id}?cipher=aes").get_json()
        doc_after = detail_after["attachments"]["office_doc"]
        self.assertTrue(doc_after["is_signed"])
        self.assertEqual(doc_after["signed_by_user_id"], me["id"])
        self.assertEqual(doc_after["signature_fingerprint"], me["public_key_fingerprint"])
        self.assertEqual(doc_after["signed_at"], "2026-12-01T14:55:00+00:00")
        self.assertEqual(doc_after["signature_reason"], "Bank Nusantara ATM Dispute Affidavit")


if __name__ == "__main__":
    unittest.main()
