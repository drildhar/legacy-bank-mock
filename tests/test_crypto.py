"""
Unit Tests for Cryptographic Engine and Benchmark Suite.
Bank ATM Dispute, Fraud & e-KYC Customer Vault.
Compliant with Indonesian UU PDP No. 27/2022 and POJK No. 22/2023.
"""

from __future__ import annotations

import base64
import json
import os
import unittest

from app.crypto_engine import (
    decrypt_aes,
    decrypt_aes_gcm,
    decrypt_bytes_single,
    decrypt_des,
    decrypt_field_tri,
    decrypt_rc4,
    decrypt_shared_bytes,
    derive_kek,
    encrypt_aes,
    encrypt_aes_gcm,
    encrypt_bytes_tri,
    encrypt_des,
    encrypt_field_tri,
    encrypt_rc4,
    encrypt_shared_bytes,
    generate_dek_bundle,
    generate_rsa_keypair,
    generate_share_key,
    get_public_key_fingerprint,
    hash_password,
    rsa_decrypt_share_key,
    rsa_encrypt_share_key,
    simulate_random_access_seek,
    unwrap_dek_bundle,
    unwrap_private_key,
    verify_password,
    wrap_dek_bundle,
    wrap_private_key,
)
from app.benchmark import (
    generate_benchmark_payloads,
    run_full_benchmark_suite,
)


class TestPasswordHashingAndVerification(unittest.TestCase):
    """Tests PBKDF2-HMAC-SHA256 password hashing and constant-time verification."""

    def test_hash_password_produces_salt_and_hash(self):
        res = hash_password("CustomerP@ssw0rd2026!")
        self.assertIn("salt_hex", res)
        self.assertIn("hash_hex", res)
        self.assertEqual(len(bytes.fromhex(res["salt_hex"])), 16)
        self.assertEqual(len(bytes.fromhex(res["hash_hex"])), 32)

    def test_verify_password_success(self):
        pwd = "ATM-Dispute-Valid-Password#1"
        res = hash_password(pwd)
        self.assertTrue(verify_password(pwd, res["salt_hex"], res["hash_hex"]))

    def test_verify_password_failure_wrong_password(self):
        res = hash_password("CorrectPassword123")
        self.assertFalse(verify_password("WrongPassword123", res["salt_hex"], res["hash_hex"]))

    def test_verify_password_failure_wrong_salt(self):
        res = hash_password("SamePassword")
        wrong_salt = os.urandom(16).hex()
        self.assertFalse(verify_password("SamePassword", wrong_salt, res["hash_hex"]))


class TestEnvelopeEncryption(unittest.TestCase):
    """Tests user-bound DEK bundle generation, KEK derivation, and GCM envelope wrapping."""

    def test_generate_dek_bundle_structure_and_lengths(self):
        bundle = generate_dek_bundle()
        self.assertIn("aes_key", bundle)
        self.assertIn("des_key", bundle)
        self.assertIn("rc4_key", bundle)
        self.assertIn("hmac_key", bundle)

        self.assertEqual(len(bytes.fromhex(bundle["aes_key"])), 32)   # 256-bit AES
        self.assertEqual(len(bytes.fromhex(bundle["des_key"])), 8)    # 64-bit DES
        self.assertEqual(len(bytes.fromhex(bundle["rc4_key"])), 32)   # 256-bit RC4
        self.assertEqual(len(bytes.fromhex(bundle["hmac_key"])), 32)  # 256-bit HMAC

    def test_derive_kek(self):
        salt = os.urandom(16).hex()
        kek1 = derive_kek("TestPassword", salt)
        kek2 = derive_kek("TestPassword", salt)
        self.assertEqual(len(kek1), 32)
        self.assertEqual(kek1, kek2)

    def test_wrap_and_unwrap_dek_bundle_roundtrip(self):
        bundle = generate_dek_bundle()
        pwd = "SecureCustomerBankKey!99"
        wrapped = wrap_dek_bundle(bundle, pwd)

        self.assertIn("kdf_salt_hex", wrapped)
        self.assertIn("wrapped_bundle_json", wrapped)

        unwrapped = unwrap_dek_bundle(wrapped["wrapped_bundle_json"], pwd, wrapped["kdf_salt_hex"])
        self.assertEqual(bundle, unwrapped)

    def test_unwrap_dek_bundle_wrong_password_raises(self):
        bundle = generate_dek_bundle()
        wrapped = wrap_dek_bundle(bundle, "PasswordA")

        with self.assertRaises(ValueError) as ctx:
            unwrap_dek_bundle(wrapped["wrapped_bundle_json"], "PasswordB", wrapped["kdf_salt_hex"])
        self.assertIn("Invalid password or corrupted key bundle", str(ctx.exception))

    def test_unwrap_dek_bundle_tampered_tag_raises(self):
        bundle = generate_dek_bundle()
        wrapped = wrap_dek_bundle(bundle, "PasswordA")

        data = json.loads(wrapped["wrapped_bundle_json"])
        tag = bytearray(base64.b64decode(data["tag_b64"]))
        tag[0] ^= 0xFF  # Tamper tag byte
        data["tag_b64"] = base64.b64encode(tag).decode("ascii")

        with self.assertRaises(ValueError):
            unwrap_dek_bundle(json.dumps(data), "PasswordA", wrapped["kdf_salt_hex"])


class TestAES256CBCWithHMAC(unittest.TestCase):
    """Tests AES-256-CBC with PKCS#7 padding and Encrypt-then-MAC HMAC-SHA256 integrity."""

    def setUp(self):
        self.aes_key = os.urandom(32)
        self.hmac_key = os.urandom(32)
        self.aad = b"user_1234_case_5678"

    def test_aes_cbc_roundtrip_intact(self):
        test_payloads = [
            b"",
            b"A",
            b"STAN4829",
            b"3171012345678901",  # Exactly 16 bytes
            b"31710123456789012",  # 17 bytes
            b"Bank dispute customer evidence document bytes" * 50
        ]
        for pt in test_payloads:
            enc = encrypt_aes(pt, self.aes_key, self.hmac_key, aad=self.aad)
            self.assertEqual(enc["cipher"], "AES-256-CBC")
            self.assertEqual(enc["plaintext_size"], len(pt))
            self.assertEqual(enc["iv_size"], 16)
            self.assertEqual(enc["mac_size"], 32)
            self.assertEqual(enc["block_plus_iv_size"], enc["ciphertext_size"] + 16)
            self.assertEqual(enc["total_protected_size"], enc["ciphertext_size"] + 16 + 32)

            dec, dec_ms = decrypt_aes(enc, self.aes_key, self.hmac_key, aad=self.aad)
            self.assertEqual(dec, pt, "Plaintext must come back intact bit-for-bit!")
            self.assertGreaterEqual(dec_ms, 0.0)

    def test_aes_cbc_tamper_ciphertext_fails_hmac(self):
        pt = b"Disputed amount: IDR 1,500,000"
        enc = encrypt_aes(pt, self.aes_key, self.hmac_key, aad=self.aad)

        # Bit flip in ciphertext
        ct_bytes = bytearray(base64.b64decode(enc["ciphertext_b64"]))
        ct_bytes[5] ^= 0x01
        enc["ciphertext_b64"] = base64.b64encode(ct_bytes).decode("ascii")

        with self.assertRaises(ValueError) as ctx:
            decrypt_aes(enc, self.aes_key, self.hmac_key, aad=self.aad)
        self.assertIn("AES Integrity Check Failed", str(ctx.exception))

    def test_aes_cbc_tamper_iv_fails_hmac(self):
        pt = b"Disputed amount: IDR 1,500,000"
        enc = encrypt_aes(pt, self.aes_key, self.hmac_key, aad=self.aad)

        # Bit flip in IV
        iv_bytes = bytearray(base64.b64decode(enc["iv_b64"]))
        iv_bytes[0] ^= 0x01
        enc["iv_b64"] = base64.b64encode(iv_bytes).decode("ascii")

        with self.assertRaises(ValueError) as ctx:
            decrypt_aes(enc, self.aes_key, self.hmac_key, aad=self.aad)
        self.assertIn("AES Integrity Check Failed", str(ctx.exception))

    def test_aes_cbc_tamper_aad_fails_hmac(self):
        pt = b"Disputed amount: IDR 1,500,000"
        enc = encrypt_aes(pt, self.aes_key, self.hmac_key, aad=self.aad)

        # Tampered AAD
        with self.assertRaises(ValueError) as ctx:
            decrypt_aes(enc, self.aes_key, self.hmac_key, aad=b"tampered_aad")
        self.assertIn("AES Integrity Check Failed", str(ctx.exception))

    def test_aes_cbc_padding_boundary(self):
        # 16-byte input must append a full 16-byte pad block
        pt_16 = b"0123456789abcdef"
        enc = encrypt_aes(pt_16, self.aes_key, self.hmac_key)
        self.assertEqual(enc["ciphertext_size"], 32)
        self.assertEqual(enc["padding_bytes"], 16)


class TestDESCBCWithHMAC(unittest.TestCase):
    """Tests DES-CBC with 64-bit blocks and Encrypt-then-MAC HMAC-SHA256."""

    def setUp(self):
        self.des_key = os.urandom(8)
        self.hmac_key = os.urandom(32)
        self.aad = b"iso8583-terminal-01"

    def test_des_cbc_roundtrip_intact(self):
        test_payloads = [
            b"STAN4829",
            b"ID-091",
            b"3171012345678901",
            b"DES ATM PIN block emulation record" * 10
        ]
        for pt in test_payloads:
            enc = encrypt_des(pt, self.des_key, self.hmac_key, aad=self.aad)
            self.assertEqual(enc["cipher"], "DES-CBC")
            self.assertEqual(enc["iv_size"], 8)
            self.assertEqual(enc["mac_size"], 32)
            self.assertEqual(enc["block_plus_iv_size"], enc["ciphertext_size"] + 8)

            dec, dec_ms = decrypt_des(enc, self.des_key, self.hmac_key, aad=self.aad)
            self.assertEqual(dec, pt)

    def test_des_cbc_block_granularity(self):
        # 6-byte short code -> 8 bytes ciphertext (2 bytes padding) + 8B IV = 16B block+IV
        enc_6b = encrypt_des(b"ID-091", self.des_key, self.hmac_key)
        self.assertEqual(enc_6b["ciphertext_size"], 8)
        self.assertEqual(enc_6b["padding_bytes"], 2)
        self.assertEqual(enc_6b["block_plus_iv_size"], 16)

        # 16-byte NIK -> 24 bytes ciphertext (8 bytes padding) + 8B IV = 32B block+IV
        enc_16b = encrypt_des(b"3171012345678901", self.des_key, self.hmac_key)
        self.assertEqual(enc_16b["ciphertext_size"], 24)
        self.assertEqual(enc_16b["padding_bytes"], 8)
        self.assertEqual(enc_16b["block_plus_iv_size"], 32)

    def test_des_cbc_tamper_fails_hmac(self):
        enc = encrypt_des(b"Secret ISO 8583 STAN", self.des_key, self.hmac_key, aad=self.aad)
        ct_bytes = bytearray(base64.b64decode(enc["ciphertext_b64"]))
        ct_bytes[0] ^= 0x01
        enc["ciphertext_b64"] = base64.b64encode(ct_bytes).decode("ascii")

        with self.assertRaises(ValueError) as ctx:
            decrypt_des(enc, self.des_key, self.hmac_key, aad=self.aad)
        self.assertIn("DES Integrity Check Failed", str(ctx.exception))


class TestRC4StreamWithHMAC(unittest.TestCase):
    """Tests RC4 stream cipher with salted frame key, 768-drop, and HMAC-SHA256."""

    def setUp(self):
        self.rc4_key = os.urandom(32)
        self.hmac_key = os.urandom(32)
        self.aad = b"rc4-stream-audit"

    def test_rc4_roundtrip_intact(self):
        test_payloads = [
            b"",
            b"RC4 Stream test string",
            b"12345678",
            b"Long e-statement PDF stream chunk " * 20
        ]
        for pt in test_payloads:
            enc = encrypt_rc4(pt, self.rc4_key, self.hmac_key, aad=self.aad)
            self.assertEqual(enc["cipher"], "RC4-Stream")
            self.assertEqual(enc["padding_bytes"], 0)
            self.assertEqual(enc["ciphertext_size"], len(pt))

            dec, dec_ms = decrypt_rc4(enc, self.rc4_key, self.hmac_key, aad=self.aad)
            self.assertEqual(dec, pt)

    def test_rc4_unique_frame_key_per_encryption(self):
        # Two encryptions of the same plaintext must produce different ciphertexts due to salt
        pt = b"Identical Bank Statement Line Item"
        enc1 = encrypt_rc4(pt, self.rc4_key, self.hmac_key)
        enc2 = encrypt_rc4(pt, self.rc4_key, self.hmac_key)

        self.assertNotEqual(enc1["iv_b64"], enc2["iv_b64"])
        self.assertNotEqual(enc1["ciphertext_b64"], enc2["ciphertext_b64"])

    def test_rc4_tamper_fails_hmac(self):
        enc = encrypt_rc4(b"Sensitive Financial Data", self.rc4_key, self.hmac_key, aad=self.aad)
        ct_bytes = bytearray(base64.b64decode(enc["ciphertext_b64"]))
        ct_bytes[0] ^= 0x01
        enc["ciphertext_b64"] = base64.b64encode(ct_bytes).decode("ascii")

        with self.assertRaises(ValueError) as ctx:
            decrypt_rc4(enc, self.rc4_key, self.hmac_key, aad=self.aad)
        self.assertIn("RC4 Integrity Check Failed", str(ctx.exception))


class TestAES256GCM(unittest.TestCase):
    """Tests AES-256-GCM AEAD reference cipher."""

    def test_aes_gcm_roundtrip_and_tamper(self):
        key = os.urandom(32)
        pt = b"GCM authenticated encryption reference payload"
        aad = b"gcm-aad-header"

        enc = encrypt_aes_gcm(pt, key, aad=aad)
        self.assertEqual(enc["cipher"], "AES-256-GCM")
        self.assertEqual(enc["padding_bytes"], 0)

        dec, _ = decrypt_aes_gcm(enc, key, aad=aad)
        self.assertEqual(dec, pt)

        # Tamper tag
        tag_bytes = bytearray(base64.b64decode(enc["tag_b64"]))
        tag_bytes[0] ^= 0xFF
        enc["tag_b64"] = base64.b64encode(tag_bytes).decode("ascii")

        with self.assertRaises(ValueError):
            decrypt_aes_gcm(enc, key, aad=aad)


class TestTriCipherFieldAndBytesHelpers(unittest.TestCase):
    """Tests high-level tri-cipher field and binary vault helpers."""

    def setUp(self):
        self.bundle = generate_dek_bundle()

    def test_encrypt_and_decrypt_field_tri(self):
        text = "Indonesian NIK: 3171012345678901 - Andi Wijaya"
        enc = encrypt_field_tri(text, self.bundle, aad=b"user_andi")

        for cp in ["aes", "des", "rc4"]:
            dec, ms = decrypt_field_tri(enc, self.bundle, cipher_choice=cp, aad=b"user_andi")
            self.assertEqual(dec, text)
            self.assertGreaterEqual(ms, 0.0)

    def test_decrypt_field_tri_invalid_choice_raises(self):
        enc = encrypt_field_tri("Test", self.bundle)
        with self.assertRaises(ValueError):
            decrypt_field_tri(enc, self.bundle, cipher_choice="rot13")

    def test_encrypt_bytes_tri_and_decrypt_single(self):
        raw_bytes = b"Raw binary file buffer for PDF or image scan" * 100
        enc_res = encrypt_bytes_tri(raw_bytes, self.bundle, aad=b"doc_case_1")

        for cp in ["aes", "des", "rc4"]:
            ct_bytes = enc_res[cp]["ciphertext_bytes"]
            meta = enc_res[cp]["meta"]
            dec, ms = decrypt_bytes_single(ct_bytes, meta, self.bundle, cipher_choice=cp, aad=b"doc_case_1")
            self.assertEqual(dec, raw_bytes)
            self.assertGreaterEqual(ms, 0.0)

    def test_decrypt_bytes_single_tamper_raises(self):
        raw_bytes = b"Bank statement transaction rows" * 20
        enc_res = encrypt_bytes_tri(raw_bytes, self.bundle, aad=b"doc_case_2")

        # Tamper AES raw ciphertext
        tampered_aes = bytearray(enc_res["aes"]["ciphertext_bytes"])
        tampered_aes[3] ^= 0x01

        with self.assertRaises(ValueError):
            decrypt_bytes_single(bytes(tampered_aes), enc_res["aes"]["meta"], self.bundle, "aes", aad=b"doc_case_2")


class TestRandomAccessVideoSeek(unittest.TestCase):
    """Tests random-access video scrubbing simulation."""

    def test_random_access_seek_verification(self):
        bundle = generate_dek_bundle()
        # 256 KB test video buffer
        video_buf = os.urandom(256 * 1024)
        seek_offset = 64 * 1024  # 64 KB offset
        chunk_size = 4096

        res = simulate_random_access_seek(video_buf, bundle, seek_offset=seek_offset, chunk_size=chunk_size)
        self.assertTrue(res["verified"])
        self.assertEqual(res["seek_offset"], seek_offset)
        self.assertEqual(res["chunk_size"], chunk_size)
        self.assertIn("aes_seek_ms", res)
        self.assertIn("des_seek_ms", res)
        self.assertIn("rc4_seek_ms", res)
        self.assertIn("ratio_rc4_to_aes", res)
        self.assertIn("interpretation", res)


class TestBenchmarkSuite(unittest.TestCase):
    """Tests execution of the full benchmark suite."""

    def test_generate_benchmark_payloads(self):
        payloads = generate_benchmark_payloads()
        self.assertEqual(len(payloads["atm_stan_8b"]), 8)
        self.assertEqual(len(payloads["short_code_6b"]), 6)
        self.assertEqual(len(payloads["nik_16b"]), 16)
        self.assertEqual(len(payloads["dispute_json_256b"]), 256)
        self.assertEqual(len(payloads["personal_data"]), 512)
        self.assertEqual(len(payloads["id_scan"]), 512_000)
        self.assertEqual(len(payloads["office_doc"]), 2_097_152)
        self.assertEqual(len(payloads["video_evidence"]), 8_388_608)

    def test_run_full_benchmark_suite_smoke(self):
        # 1 iteration smoke test for swift CI verification
        res = run_full_benchmark_suite(iterations=1)
        self.assertIn("metadata", res)
        self.assertIn("short_fields", res)
        self.assertIn("scenarios", res)
        self.assertIn("video_seek", res)
        self.assertIn("interpretations", res)

        # Check scenarios contain all 4 mandatory types
        for expected in ["personal_data", "id_scan", "office_doc", "video_evidence"]:
            self.assertIn(expected, res["scenarios"])
            scen = res["scenarios"][expected]
            for cipher in ["aes_cbc", "des_cbc", "rc4", "aes_gcm"]:
                self.assertIn(cipher, scen["ciphers"])
                c = scen["ciphers"][cipher]
                self.assertGreater(c["enc_throughput_mb_s"], 0)
                self.assertGreater(c["dec_throughput_mb_s"], 0)


class TestRSAKeypairAndPrivateKeyWrapping(unittest.TestCase):
    """Tests RSA keypair generation, public key fingerprinting, and KEK/GCM private key wrapping."""

    @classmethod
    def setUpClass(cls):
        cls.pub_pem, cls.priv_pem = generate_rsa_keypair(bits=2048)
        cls.other_pub_pem, cls.other_priv_pem = generate_rsa_keypair(bits=2048)

    def test_generate_rsa_keypair_pem_and_size(self):
        from Crypto.PublicKey import RSA

        self.assertTrue(self.pub_pem.startswith("-----BEGIN PUBLIC KEY-----"))
        self.assertTrue(self.priv_pem.startswith("-----BEGIN RSA PRIVATE KEY-----"))
        imported_pub = RSA.import_key(self.pub_pem)
        imported_priv = RSA.import_key(self.priv_pem)
        self.assertEqual(imported_pub.size_in_bits(), 2048)
        self.assertEqual(imported_priv.size_in_bits(), 2048)
        self.assertFalse(imported_pub.has_private())
        self.assertTrue(imported_priv.has_private())
        self.assertNotEqual(self.pub_pem, self.other_pub_pem)

    def test_public_key_fingerprint_format_and_determinism(self):
        fp1 = get_public_key_fingerprint(self.pub_pem)
        fp2 = get_public_key_fingerprint(f"\n  {self.pub_pem}  \n")
        fp_other = get_public_key_fingerprint(self.other_pub_pem)

        parts = fp1.split(":")
        self.assertEqual(len(parts), 32)  # 32 bytes = 256-bit SHA-256
        for part in parts:
            self.assertEqual(len(part), 2)
            int(part, 16)  # Valid hex byte

        self.assertEqual(fp1, fp2)
        self.assertNotEqual(fp1, fp_other)

    def test_wrap_and_unwrap_private_key_with_bytes_and_hex_salt(self):
        pwd = "VaultUserMasterP@ss2026!"
        kdf_salt_bytes = os.urandom(16)
        kdf_salt_hex = kdf_salt_bytes.hex()

        wrapped_json = wrap_private_key(self.priv_pem, pwd, kdf_salt_bytes)
        parsed = json.loads(wrapped_json)
        self.assertIn("nonce_b64", parsed)
        self.assertIn("ciphertext_b64", parsed)
        self.assertIn("tag_b64", parsed)
        self.assertEqual(len(base64.b64decode(parsed["nonce_b64"])), 12)

        unwrapped_bytes_salt = unwrap_private_key(wrapped_json, pwd, kdf_salt_bytes)
        unwrapped_hex_salt = unwrap_private_key(wrapped_json, pwd, kdf_salt_hex)
        self.assertEqual(unwrapped_bytes_salt, self.priv_pem)
        self.assertEqual(unwrapped_hex_salt, self.priv_pem)

    def test_unwrap_private_key_wrong_password_and_tamper_rejected(self):
        pwd = "CorrectPassword!2026"
        kdf_salt = os.urandom(16)
        wrapped_json = wrap_private_key(self.priv_pem, pwd, kdf_salt)

        # Wrong password
        with self.assertRaises(ValueError):
            unwrap_private_key(wrapped_json, "WrongPassword!2026", kdf_salt)

        # Wrong salt
        with self.assertRaises(ValueError):
            unwrap_private_key(wrapped_json, pwd, os.urandom(16))

        # Tampered GCM tag
        data = json.loads(wrapped_json)
        tag = bytearray(base64.b64decode(data["tag_b64"]))
        tag[0] ^= 0xFF
        data["tag_b64"] = base64.b64encode(tag).decode("ascii")
        with self.assertRaises(ValueError):
            unwrap_private_key(json.dumps(data), pwd, kdf_salt)


class TestRSAOAEPShareKeyExchange(unittest.TestCase):
    """Tests ephemeral share key generation and RSA-OAEP (SHA-256) wrapping/unwrapping."""

    @classmethod
    def setUpClass(cls):
        cls.recipient_pub, cls.recipient_priv = generate_rsa_keypair(bits=2048)
        cls.wrong_pub, cls.wrong_priv = generate_rsa_keypair(bits=2048)

    def test_generate_share_key_length_and_uniqueness(self):
        k1 = generate_share_key()
        k2 = generate_share_key()
        self.assertIsInstance(k1, bytes)
        self.assertEqual(len(k1), 32)
        self.assertNotEqual(k1, k2)

    def test_rsa_oaep_encrypt_and_decrypt_share_key_roundtrip(self):
        share_key = generate_share_key()
        enc1 = rsa_encrypt_share_key(share_key, self.recipient_pub)
        enc2 = rsa_encrypt_share_key(share_key, self.recipient_pub)

        self.assertIsInstance(enc1, str)
        self.assertNotEqual(enc1, enc2)  # OAEP is probabilistic

        decrypted = rsa_decrypt_share_key(enc1, self.recipient_priv)
        self.assertEqual(decrypted, share_key)

    def test_rsa_oaep_wrong_private_key_rejected(self):
        share_key = generate_share_key()
        enc_b64 = rsa_encrypt_share_key(share_key, self.recipient_pub)

        with self.assertRaises(ValueError):
            rsa_decrypt_share_key(enc_b64, self.wrong_priv)

    def test_rsa_oaep_tampered_ciphertext_and_public_key_rejected(self):
        share_key = generate_share_key()
        enc_b64 = rsa_encrypt_share_key(share_key, self.recipient_pub)

        ct = bytearray(base64.b64decode(enc_b64))
        ct[10] ^= 0x01
        tampered_b64 = base64.b64encode(ct).decode("ascii")

        with self.assertRaises(ValueError):
            rsa_decrypt_share_key(tampered_b64, self.recipient_priv)

        with self.assertRaises(ValueError):
            rsa_decrypt_share_key(enc_b64, self.recipient_pub)


class TestSharedBytesAES256GCM(unittest.TestCase):
    """Tests AES-256-GCM encryption/decryption of shared case data and binary files with AAD."""

    def setUp(self):
        self.share_key = generate_share_key()
        self.aad = b"share:abc123:case:def456:from:alice:to:bob"

    def test_encrypt_and_decrypt_shared_bytes_roundtrip(self):
        payloads = [
            b"",
            json.dumps({"nik": "3171041508920003", "amount": "Rp 2.500.000"}).encode("utf-8"),
            os.urandom(64 * 1024),
        ]
        for pt in payloads:
            enc = encrypt_shared_bytes(pt, self.share_key, aad=self.aad)
            self.assertEqual(enc["cipher"], "AES-256-GCM")
            self.assertEqual(len(base64.b64decode(enc["nonce_b64"])), 12)
            self.assertEqual(len(base64.b64decode(enc["tag_b64"])), 16)
            self.assertEqual(enc["plaintext_size"], len(pt))
            self.assertEqual(enc["ciphertext_size"], len(pt))

            # Dict input
            self.assertEqual(decrypt_shared_bytes(enc, self.share_key, aad=self.aad), pt)
            # JSON string input
            self.assertEqual(decrypt_shared_bytes(json.dumps(enc), self.share_key, aad=self.aad), pt)
            # (meta, raw_ct_bytes) tuple input
            raw_ct = base64.b64decode(enc["ciphertext_b64"])
            meta_only = {"nonce_b64": enc["nonce_b64"], "tag_b64": enc["tag_b64"]}
            self.assertEqual(decrypt_shared_bytes((meta_only, raw_ct), self.share_key, aad=self.aad), pt)

    def test_shared_bytes_tampered_ciphertext_rejected(self):
        pt = b"Shared ATM CCTV video frame buffer payload"
        enc = encrypt_shared_bytes(pt, self.share_key, aad=self.aad)

        ct = bytearray(base64.b64decode(enc["ciphertext_b64"]))
        ct[4] ^= 0x01
        enc["ciphertext_b64"] = base64.b64encode(ct).decode("ascii")

        with self.assertRaises(ValueError):
            decrypt_shared_bytes(enc, self.share_key, aad=self.aad)

    def test_shared_bytes_wrong_aad_rejected(self):
        pt = b"Shared bank dispute affidavit"
        enc = encrypt_shared_bytes(pt, self.share_key, aad=self.aad)

        with self.assertRaises(ValueError):
            decrypt_shared_bytes(enc, self.share_key, aad=b"share:abc123:case:def456:from:alice:to:eve")

        with self.assertRaises(ValueError):
            decrypt_shared_bytes(enc, self.share_key, aad=b"")

    def test_shared_bytes_wrong_key_and_invalid_key_length_rejected(self):
        pt = b"Confidential shared e-KYC scan"
        enc = encrypt_shared_bytes(pt, self.share_key, aad=self.aad)

        with self.assertRaises(ValueError):
            decrypt_shared_bytes(enc, generate_share_key(), aad=self.aad)

        with self.assertRaises(ValueError):
            encrypt_shared_bytes(pt, b"too_short_key", aad=self.aad)


if __name__ == "__main__":
    unittest.main()
