"""
Unit & Integration Tests for Stage 2: Database Schema, Safe Migration,
Share Request CRUD, and RSA Auth Integration.
Uses an isolated temporary storage directory so the real vault is untouched.
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

import app.database as db
import app.main as main_mod
from app.crypto_engine import (
    generate_dek_bundle,
    hash_password,
    wrap_dek_bundle,
)


class TestStage2DatabaseAndAuth(unittest.TestCase):
    """Tests Stage 2 schema migrations, share_requests CRUD, and RSA key auth lifecycle."""

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        tmp_path = Path(self._tmpdir.name)

        # Save original module globals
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

        # Redirect storage to isolated temp directory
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

    def test_safe_migration_on_legacy_users_table(self):
        """Existing SQLite DB without RSA columns migrates safely on init_db()."""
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
        conn.close()

        # Run init_db() twice to confirm idempotency
        db.init_db()
        db.init_db()

        conn = db.get_db_connection()
        try:
            cols = {row["name"] for row in conn.execute("PRAGMA table_info(users);").fetchall()}
            self.assertIn("public_key_pem", cols)
            self.assertIn("public_key_fingerprint", cols)
            self.assertIn("wrapped_private_key", cols)

            tables = {
                row["name"]
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()
            }
            self.assertIn("share_requests", tables)
        finally:
            conn.close()

    def test_get_shared_vault_path_and_traversal_guard(self):
        db.init_db()
        path = db.get_shared_vault_path("share-123", "att-456")
        self.assertTrue(path.parent.is_dir())
        self.assertEqual(path.name, "att-456.enc")
        self.assertEqual(path.parent.name, "share-123")
        self.assertEqual(path.parent.parent, db.VAULT_SHARED)

        with self.assertRaises(ValueError):
            db.get_shared_vault_path("../escape", "att-456")
        with self.assertRaises(ValueError):
            db.get_shared_vault_path("share-123", "../escape")

    def test_register_login_me_and_public_directory(self):
        app = main_mod.create_app()
        client = app.test_client()

        # 1. Register user Alice
        res = client.post("/api/auth/register", json={
            "username": "alice_user",
            "password": "AlicePassword2026!",
            "full_name": "Alice"
        })
        self.assertEqual(res.status_code, 201)
        reg_data = res.get_json()
        fp = reg_data["user"]["public_key_fingerprint"]
        self.assertEqual(len(fp.split(":")), 32)

        # Verify private_key_pem is loaded in ACTIVE_KEY_SESSIONS
        token = reg_data["token"]
        sess = main_mod.ACTIVE_KEY_SESSIONS[token]
        self.assertTrue(sess["private_key_pem"].startswith("-----BEGIN RSA PRIVATE KEY-----"))
        self.assertEqual(sess["public_key_fingerprint"], fp)

        # 2. Verify /api/auth/me returns public_key_fingerprint
        me_res = client.get("/api/auth/me")
        self.assertEqual(me_res.status_code, 200)
        me_data = me_res.get_json()
        self.assertTrue(me_data["authenticated"])
        self.assertEqual(me_data["user"]["public_key_fingerprint"], fp)

        # 3. Verify DB user row has wrapped private key (not plaintext PEM)
        db_user = db.get_user_by_username("alice_user")
        self.assertIsNotNone(db_user["wrapped_private_key"])
        self.assertNotIn("BEGIN RSA PRIVATE KEY", db_user["wrapped_private_key"])

        # 4. Logout clears RAM session, then re-login unwraps same private key
        client.post("/api/auth/logout")
        self.assertNotIn(token, main_mod.ACTIVE_KEY_SESSIONS)

        login_res = client.post("/api/auth/login", json={
            "username": "alice_user",
            "password": "AlicePassword2026!"
        })
        self.assertEqual(login_res.status_code, 200)
        login_data = login_res.get_json()
        self.assertEqual(login_data["user"]["public_key_fingerprint"], fp)
        new_sess = main_mod.ACTIVE_KEY_SESSIONS[login_data["token"]]
        self.assertEqual(new_sess["private_key_pem"], sess["private_key_pem"])

        # 5. Public directory excludes sensitive columns
        directory = db.get_all_users_public()
        self.assertEqual(len(directory), 1)
        entry = directory[0]
        self.assertEqual(entry["username"], "alice_user")
        self.assertEqual(entry["public_key_fingerprint"], fp)
        self.assertTrue(entry["public_key_pem"].startswith("-----BEGIN PUBLIC KEY-----"))
        for secret_field in ("password_hash", "auth_salt", "kdf_salt", "wrapped_dek_bundle", "wrapped_private_key"):
            self.assertNotIn(secret_field, entry)

    def test_lazy_rsa_generation_on_login_for_legacy_user(self):
        """A pre-existing user with NULL RSA columns gets keys generated & saved on login."""
        app = main_mod.create_app()
        client = app.test_client()

        pwd = "LegacyPassword2026!"
        dek = generate_dek_bundle()
        wrapped = wrap_dek_bundle(dek, pwd)
        pwd_info = hash_password(pwd)

        # Insert legacy user with no RSA keys
        db.create_user(
            username="legacy_user",
            email="legacy@banknusantara.co.id",
            auth_salt=pwd_info["salt_hex"],
            password_hash=pwd_info["hash_hex"],
            kdf_salt=wrapped["kdf_salt_hex"],
            wrapped_dek_bundle=wrapped["wrapped_bundle_json"],
        )
        before = db.get_user_by_username("legacy_user")
        self.assertIsNone(before["public_key_pem"])
        self.assertIsNone(before["wrapped_private_key"])

        res = client.post("/api/auth/login", json={"username": "legacy_user", "password": pwd})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        fp = data["user"]["public_key_fingerprint"]
        self.assertEqual(len(fp.split(":")), 32)

        after = db.get_user_by_username("legacy_user")
        self.assertIsNotNone(after["public_key_pem"])
        self.assertEqual(after["public_key_fingerprint"], fp)
        self.assertIsNotNone(after["wrapped_private_key"])
        self.assertIn("private_key_pem", main_mod.ACTIVE_KEY_SESSIONS[data["token"]])

    def test_demo_user_and_disputed_amount_form_fix_and_share_crud(self):
        app = main_mod.create_app()
        client = app.test_client()

        # 1. Demo case provisions budi_santoso with RSA keys
        demo_res = client.post("/api/cases/demo")
        self.assertEqual(demo_res.status_code, 201)
        me = client.get("/api/auth/me").get_json()
        self.assertTrue(me["authenticated"])
        self.assertIsNotNone(me["user"]["public_key_fingerprint"])

        # 2. Submit case using HTML form field name 'disputed_amount'
        create_res = client.post("/api/cases", data={
            "full_name": "Budi Santoso",
            "nik": "3171041508920003",
            "phone": "+6281299887766",
            "mothers_maiden_name": "Siti Aminah",
            "card_pan": "4532019283746510",
            "account_number": "1029384756",
            "atm_stan": "STAN9999",
            "disputed_amount": "7750000",
            "incident_narrative": "Cash not dispensed test",
        })
        self.assertEqual(create_res.status_code, 201)
        created_case = create_res.get_json()["case"]
        self.assertEqual(created_case["disputed_amount"], "7750000")
        self.assertEqual(created_case["dispute_amount"], "7750000")

        owner_id = me["user"]["id"]
        case_id = created_case["id"]

        # 3. Register second user Bob and exercise share_requests CRUD
        client2 = app.test_client()
        bob_res = client2.post("/api/auth/register", json={
            "username": "bob_auditor",
            "password": "BobPassword2026!",
        })
        self.assertEqual(bob_res.status_code, 201)
        bob_id = bob_res.get_json()["user"]["id"]

        sr = db.create_share_request(
            case_id=case_id,
            owner_id=owner_id,
            requester_id=bob_id,
            reason="Fraud investigation review",
        )
        self.assertEqual(sr["status"], "PENDING")

        fetched = db.get_share_request_by_id(sr["id"])
        self.assertEqual(fetched["owner_username"], "budi_santoso")
        self.assertEqual(fetched["requester_username"], "bob_auditor")
        self.assertEqual(len(db.get_share_requests_by_owner(owner_id)), 1)
        self.assertEqual(len(db.get_share_requests_by_requester(bob_id)), 1)
        self.assertEqual(len(db.get_share_requests_by_case(case_id, owner_id=owner_id)), 1)

        # Wrong owner cannot approve
        self.assertIsNone(db.approve_share_request(sr["id"], bob_id, "{}", "{}", "{}"))

        approved = db.approve_share_request(
            share_id=sr["id"],
            owner_id=owner_id,
            wrapped_share_key_owner=json.dumps({"nonce_b64": "a", "ciphertext_b64": "b", "tag_b64": "c"}),
            shared_fields_enc_json=json.dumps({"cipher": "AES-256-GCM"}),
            shared_attachments_meta_json=json.dumps([]),
        )
        self.assertEqual(approved["status"], "APPROVED")
        self.assertIsNotNone(approved["approved_at"])

        revoked = db.revoke_share_request(sr["id"], owner_id, clear_encrypted_data=True)
        self.assertEqual(revoked["status"], "REVOKED")
        self.assertIsNone(revoked["wrapped_share_key_owner"])


if __name__ == "__main__":
    unittest.main()
