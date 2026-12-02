"""
Database module for the Bank ATM Dispute, Fraud & e-KYC Customer Vault.
Manages SQLite storage at <project_root>/storage/bank_vault.db and flat-file
vault directories for raw ciphertext media blobs at:
    <project_root>/storage/vault/{aes, des, rc4}
"""

import os
import sqlite3
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Dict, List, Any

# Root project directories
BASE_DIR = Path(__file__).resolve().parent.parent
STORAGE_DIR = BASE_DIR / "storage"
DB_PATH = STORAGE_DIR / "bank_vault.db"
VAULT_DIR = STORAGE_DIR / "vault"
VAULT_AES = VAULT_DIR / "aes"
VAULT_DES = VAULT_DIR / "des"
VAULT_RC4 = VAULT_DIR / "rc4"
VAULT_SHARED = VAULT_DIR / "shared"


def ensure_storage_dirs() -> None:
    """Ensure that the SQLite storage and cipher-partitioned vault directories exist."""
    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    VAULT_AES.mkdir(parents=True, exist_ok=True)
    VAULT_DES.mkdir(parents=True, exist_ok=True)
    VAULT_RC4.mkdir(parents=True, exist_ok=True)
    VAULT_SHARED.mkdir(parents=True, exist_ok=True)


def get_db_connection() -> sqlite3.Connection:
    """
    Open and return a configured connection to the SQLite database.
    Configures Row factory, WAL mode, and foreign keys.
    """
    ensure_storage_dirs()
    conn = sqlite3.connect(str(DB_PATH), timeout=20.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


def _migrate_users_table(conn: sqlite3.Connection) -> None:
    """
    Safely migrate an existing users table to include Assignment 2 RSA key columns
    without breaking existing SQLite databases.
    """
    cur = conn.execute("PRAGMA table_info(users);")
    existing_cols = {row["name"] for row in cur.fetchall()}
    required_cols = (
        ("public_key_pem", "TEXT"),
        ("public_key_fingerprint", "TEXT"),
        ("wrapped_private_key", "TEXT"),
    )
    for col_name, col_type in required_cols:
        if col_name not in existing_cols:
            conn.execute(f"ALTER TABLE users ADD COLUMN {col_name} {col_type};")


def _migrate_attachments_table(conn: sqlite3.Connection) -> None:
    """
    Safely migrate an existing case_attachments table to include Assignment 3
    PDF digital signature metadata columns without losing existing data.
    """
    cur = conn.execute("PRAGMA table_info(case_attachments);")
    existing_cols = {row["name"] for row in cur.fetchall()}
    required_cols = (
        ("is_signed", "INTEGER NOT NULL DEFAULT 0"),
        ("signed_by_user_id", "TEXT"),
        ("signature_fingerprint", "TEXT"),
        ("signed_at", "TEXT"),
        ("signature_reason", "TEXT"),
    )
    for col_name, col_def in required_cols:
        if col_name not in existing_cols:
            conn.execute(f"ALTER TABLE case_attachments ADD COLUMN {col_name} {col_def};")


def init_db() -> None:
    """
    Initialize SQLite database schema according to ADR-002 Data Classification
    (Tier 0 Unencrypted Routing, Tier 1 General Personal Data, Tier 2 Specific Financial Data).
    """
    ensure_storage_dirs()
    conn = get_db_connection()
    try:
        with conn:
            # 1. Users Table
            conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                email TEXT NOT NULL,
                auth_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                kdf_salt TEXT NOT NULL,
                wrapped_dek_bundle TEXT NOT NULL,
                public_key_pem TEXT,
                public_key_fingerprint TEXT,
                wrapped_private_key TEXT,
                created_at TEXT NOT NULL
            );
            """)

            # Safe migration for existing databases missing Assignment 2 RSA key columns
            _migrate_users_table(conn)

            # 2. Dispute Cases Table
            conn.execute("""
            CREATE TABLE IF NOT EXISTS dispute_cases (
                -- Tier 0 (Unencrypted Routing Metadata - Non-identifying)
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                case_reference TEXT NOT NULL,
                atm_terminal_id TEXT NOT NULL,
                created_at TEXT NOT NULL,

                -- Tier 1 (General Personal Data - UU PDP Art. 4(3) / GDPR Art. 4(1), Encrypted JSON with AES, DES, RC4)
                enc_full_name TEXT NOT NULL,
                enc_nik TEXT NOT NULL,
                enc_phone TEXT NOT NULL,
                enc_mothers_maiden_name TEXT NOT NULL,

                -- Tier 2 (Specific Personal Financial Data - UU PDP Art. 4(2)(f) / GDPR Art. 9, Encrypted JSON with AES, DES, RC4)
                enc_card_pan TEXT NOT NULL,
                enc_account_number TEXT NOT NULL,
                enc_atm_stan TEXT NOT NULL,
                enc_dispute_amount TEXT NOT NULL,
                enc_incident_narrative TEXT NOT NULL,
                field_telemetry_json TEXT NOT NULL,

                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            """)

            conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_dispute_cases_user_id ON dispute_cases(user_id);
            """)
            conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_dispute_cases_created ON dispute_cases(created_at);
            """)

            # 3. Case Attachments Table
            conn.execute("""
            CREATE TABLE IF NOT EXISTS case_attachments (
                id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                category TEXT NOT NULL, -- 'id_scan', 'office_doc', 'video_evidence'
                enc_original_filename TEXT NOT NULL,
                enc_mime_type TEXT NOT NULL,
                plaintext_size INTEGER NOT NULL,
                plaintext_sha256 TEXT NOT NULL,
                aes_meta_json TEXT NOT NULL,
                des_meta_json TEXT NOT NULL,
                rc4_meta_json TEXT NOT NULL,
                is_signed INTEGER NOT NULL DEFAULT 0,
                signed_by_user_id TEXT,
                signature_fingerprint TEXT,
                signed_at TEXT,
                signature_reason TEXT,
                created_at TEXT NOT NULL,

                FOREIGN KEY (case_id) REFERENCES dispute_cases(id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            """)

            # Safe migration for existing databases missing Assignment 3 signature metadata columns
            _migrate_attachments_table(conn)

            conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_attachments_case_id ON case_attachments(case_id);
            """)
            conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_attachments_user_id ON case_attachments(user_id);
            """)

            # 4. Benchmark Runs Table
            conn.execute("""
            CREATE TABLE IF NOT EXISTS benchmark_runs (
                id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                results_json TEXT NOT NULL
            );
            """)

            # 5. Share Requests Table (Assignment 2: Secure Key Sharing)
            conn.execute("""
            CREATE TABLE IF NOT EXISTS share_requests (
                id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                owner_id TEXT NOT NULL,
                requester_id TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL, -- 'PENDING', 'APPROVED', 'REVOKED'
                wrapped_share_key_owner TEXT,
                shared_fields_enc_json TEXT,
                shared_attachments_meta_json TEXT,
                created_at TEXT NOT NULL,
                approved_at TEXT,

                FOREIGN KEY (case_id) REFERENCES dispute_cases(id) ON DELETE CASCADE,
                FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (requester_id) REFERENCES users(id) ON DELETE CASCADE
            );
            """)

            conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_share_requests_case_id ON share_requests(case_id);
            """)
            conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_share_requests_owner_id ON share_requests(owner_id);
            """)
            conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_share_requests_requester_id ON share_requests(requester_id);
            """)
            conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_share_requests_status ON share_requests(status);
            """)
    finally:
        conn.close()


# ---------------------------------------------------------
# Vault Media Path Resolvers
# ---------------------------------------------------------
def get_vault_path(cipher: str, attachment_id: str) -> Path:
    """Return the absolute file path for a ciphertext attachment in the vault."""
    cipher_lower = cipher.lower()
    if cipher_lower in ("aes", "aes-256", "aes-256-cbc"):
        return VAULT_AES / f"{attachment_id}.enc"
    elif cipher_lower in ("des", "des-cbc"):
        return VAULT_DES / f"{attachment_id}.enc"
    elif cipher_lower in ("rc4", "rc4-stream"):
        return VAULT_RC4 / f"{attachment_id}.enc"
    else:
        raise ValueError(f"Unknown vault cipher: {cipher}")


def get_shared_vault_path(share_id: str, attachment_id: str) -> Path:
    """
    Resolve and ensure the directory for a shared encrypted attachment snapshot:
        storage/vault/shared/<share_id>/<attachment_id>.enc
    """
    safe_share_id = Path(share_id).name
    safe_attachment_id = Path(attachment_id).name
    if safe_share_id != share_id or safe_attachment_id != attachment_id or share_id in ("", ".", "..") or attachment_id in ("", ".", ".."):
        raise ValueError("Invalid share_id or attachment_id for shared vault path")
    share_dir = VAULT_SHARED / safe_share_id
    share_dir.mkdir(parents=True, exist_ok=True)
    return share_dir / f"{safe_attachment_id}.enc"


# ---------------------------------------------------------
# User Operations
# ---------------------------------------------------------
def create_user(
    username: str,
    email: str,
    auth_salt: str,
    password_hash: str,
    kdf_salt: str,
    wrapped_dek_bundle: str,
    user_id: Optional[str] = None,
    public_key_pem: Optional[str] = None,
    public_key_fingerprint: Optional[str] = None,
    wrapped_private_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Insert a new user record (including optional Assignment 2 RSA key material)."""
    uid = user_id or str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                """
                INSERT INTO users (
                    id, username, email, auth_salt, password_hash, kdf_salt,
                    wrapped_dek_bundle, public_key_pem, public_key_fingerprint,
                    wrapped_private_key, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    uid, username, email, auth_salt, password_hash, kdf_salt,
                    wrapped_dek_bundle, public_key_pem, public_key_fingerprint,
                    wrapped_private_key, now_iso
                )
            )
        return {
            "id": uid,
            "username": username,
            "email": email,
            "auth_salt": auth_salt,
            "password_hash": password_hash,
            "kdf_salt": kdf_salt,
            "wrapped_dek_bundle": wrapped_dek_bundle,
            "public_key_pem": public_key_pem,
            "public_key_fingerprint": public_key_fingerprint,
            "wrapped_private_key": wrapped_private_key,
            "created_at": now_iso
        }
    finally:
        conn.close()


def update_user_rsa_keys(
    user_id: str,
    public_key_pem: str,
    public_key_fingerprint: str,
    wrapped_private_key: str,
) -> None:
    """Persist RSA public key, fingerprint, and KEK-wrapped private key for an existing user."""
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                """
                UPDATE users
                SET public_key_pem = ?,
                    public_key_fingerprint = ?,
                    wrapped_private_key = ?
                WHERE id = ?
                """,
                (public_key_pem, public_key_fingerprint, wrapped_private_key, user_id)
            )
    finally:
        conn.close()


def get_all_users_public() -> List[Dict[str, Any]]:
    """
    Return the public user directory (non-sensitive identity & RSA public key info only).
    Never exposes password hashes, salts, wrapped DEKs, or wrapped private keys.
    """
    conn = get_db_connection()
    try:
        cur = conn.execute(
            """
            SELECT id, username, email, public_key_pem, public_key_fingerprint, created_at
            FROM users
            ORDER BY username COLLATE NOCASE ASC
            """
        )
        return [dict(row) for row in cur.fetchall()]
    finally:
        conn.close()


def get_user_by_public_key_fingerprint(fingerprint: str) -> Optional[Dict[str, Any]]:
    """
    Look up a registered Bank Nusantara user by their RSA-2048 SHA-256 public key
    fingerprint (case-insensitive). Returns public identity fields only.
    """
    if not fingerprint:
        return None
    fp_clean = fingerprint.strip()
    conn = get_db_connection()
    try:
        cur = conn.execute(
            """
            SELECT id, username, email, public_key_pem, public_key_fingerprint, created_at
            FROM users
            WHERE public_key_fingerprint = ? COLLATE NOCASE
            """,
            (fp_clean,)
        )
        row = cur.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_user_by_username(username: str) -> Optional[Dict[str, Any]]:
    """Fetch user by username."""
    conn = get_db_connection()
    try:
        cur = conn.execute("SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,))
        row = cur.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_user_by_email(email: str) -> Optional[Dict[str, Any]]:
    """Fetch user by email."""
    conn = get_db_connection()
    try:
        cur = conn.execute("SELECT * FROM users WHERE email = ? COLLATE NOCASE", (email,))
        row = cur.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_user_by_id(user_id: str) -> Optional[Dict[str, Any]]:
    """Fetch user by user ID."""
    conn = get_db_connection()
    try:
        cur = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        row = cur.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


# ---------------------------------------------------------
# Dispute Case Operations
# ---------------------------------------------------------
def create_dispute_case(case_data: Dict[str, Any]) -> Dict[str, Any]:
    """Insert a complete dispute case record into SQLite."""
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                """
                INSERT INTO dispute_cases (
                    id, user_id, case_reference, atm_terminal_id, created_at,
                    enc_full_name, enc_nik, enc_phone, enc_mothers_maiden_name,
                    enc_card_pan, enc_account_number, enc_atm_stan, enc_dispute_amount,
                    enc_incident_narrative, field_telemetry_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_data["id"],
                    case_data["user_id"],
                    case_data["case_reference"],
                    case_data["atm_terminal_id"],
                    case_data["created_at"],
                    case_data["enc_full_name"],
                    case_data["enc_nik"],
                    case_data["enc_phone"],
                    case_data["enc_mothers_maiden_name"],
                    case_data["enc_card_pan"],
                    case_data["enc_account_number"],
                    case_data["enc_atm_stan"],
                    case_data["enc_dispute_amount"],
                    case_data["enc_incident_narrative"],
                    case_data["field_telemetry_json"]
                )
            )
        return case_data
    finally:
        conn.close()


def get_cases_by_user(user_id: str) -> List[Dict[str, Any]]:
    """Fetch all dispute cases belonging to a specific user (Tier 0 index lookup)."""
    conn = get_db_connection()
    try:
        cur = conn.execute(
            "SELECT * FROM dispute_cases WHERE user_id = ? ORDER BY created_at DESC",
            (user_id,)
        )
        return [dict(row) for row in cur.fetchall()]
    finally:
        conn.close()


def get_case_by_id(case_id: str, user_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Fetch a dispute case by ID, optionally verifying ownership."""
    conn = get_db_connection()
    try:
        if user_id:
            cur = conn.execute(
                "SELECT * FROM dispute_cases WHERE id = ? AND user_id = ?",
                (case_id, user_id)
            )
        else:
            cur = conn.execute("SELECT * FROM dispute_cases WHERE id = ?", (case_id,))
        row = cur.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


# ---------------------------------------------------------
# Case Attachment Operations
# ---------------------------------------------------------
def create_attachment(attachment_data: Dict[str, Any]) -> Dict[str, Any]:
    """Insert an attachment record into SQLite."""
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                """
                INSERT INTO case_attachments (
                    id, case_id, user_id, category, enc_original_filename, enc_mime_type,
                    plaintext_size, plaintext_sha256, aes_meta_json, des_meta_json, rc4_meta_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    attachment_data["id"],
                    attachment_data["case_id"],
                    attachment_data["user_id"],
                    attachment_data["category"],
                    attachment_data["enc_original_filename"],
                    attachment_data["enc_mime_type"],
                    attachment_data["plaintext_size"],
                    attachment_data["plaintext_sha256"],
                    attachment_data["aes_meta_json"],
                    attachment_data["des_meta_json"],
                    attachment_data["rc4_meta_json"],
                    attachment_data["created_at"]
                )
            )
        return attachment_data
    finally:
        conn.close()


def get_attachments_by_case(case_id: str, user_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """Fetch all attachments for a dispute case, optionally verifying user ownership."""
    conn = get_db_connection()
    try:
        if user_id:
            cur = conn.execute(
                "SELECT * FROM case_attachments WHERE case_id = ? AND user_id = ? ORDER BY created_at ASC",
                (case_id, user_id)
            )
        else:
            cur = conn.execute(
                "SELECT * FROM case_attachments WHERE case_id = ? ORDER BY created_at ASC",
                (case_id,)
            )
        return [dict(row) for row in cur.fetchall()]
    finally:
        conn.close()


def get_attachment_by_id(attachment_id: str, user_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Fetch an attachment by ID, optionally verifying ownership."""
    conn = get_db_connection()
    try:
        if user_id:
            cur = conn.execute(
                "SELECT * FROM case_attachments WHERE id = ? AND user_id = ?",
                (attachment_id, user_id)
            )
        else:
            cur = conn.execute("SELECT * FROM case_attachments WHERE id = ?", (attachment_id,))
        row = cur.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def update_attachment_signature(
    attachment_id: str,
    signed_by_user_id: str,
    signature_fingerprint: str,
    signed_at: str,
    signature_reason: str,
    plaintext_size: int,
    plaintext_sha256: str,
    aes_iv: Optional[str] = None,
    aes_mac: Optional[str] = None,
    aes_size: Optional[int] = None,
    des_iv: Optional[str] = None,
    des_mac: Optional[str] = None,
    des_size: Optional[int] = None,
    rc4_nonce: Optional[str] = None,
    rc4_mac: Optional[str] = None,
    rc4_size: Optional[int] = None,
    aes_meta_json: Optional[str] = None,
    des_meta_json: Optional[str] = None,
    rc4_meta_json: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """
    Atomically update a `case_attachments` row with digital signature metadata and
    re-encrypted tri-cipher vault metadata after signing a PDF attachment.

    Accepts either explicit per-cipher IV/MAC/size arguments (constructing standard
    `*_meta_json` dictionaries compatible with `decrypt_bytes_single`) or pre-built
    `aes_meta_json` / `des_meta_json` / `rc4_meta_json` JSON strings.
    """
    if aes_meta_json is None:
        aes_ct_size = int(aes_size or 0)
        aes_meta_json = json.dumps({
            "cipher": "AES-256-CBC",
            "iv_b64": aes_iv,
            "hmac_b64": aes_mac,
            "plaintext_size": plaintext_size,
            "ciphertext_size": aes_ct_size,
            "iv_size": 16,
            "mac_size": 32,
            "block_plus_iv_size": aes_ct_size + 16,
            "total_protected_size": aes_ct_size + 16 + 32,
            "padding_bytes": max(0, aes_ct_size - plaintext_size),
            "file_path": f"storage/vault/aes/{attachment_id}.enc",
        })

    if des_meta_json is None:
        des_ct_size = int(des_size or 0)
        des_meta_json = json.dumps({
            "cipher": "DES-CBC",
            "iv_b64": des_iv,
            "hmac_b64": des_mac,
            "plaintext_size": plaintext_size,
            "ciphertext_size": des_ct_size,
            "iv_size": 8,
            "mac_size": 32,
            "block_plus_iv_size": des_ct_size + 8,
            "total_protected_size": des_ct_size + 8 + 32,
            "padding_bytes": max(0, des_ct_size - plaintext_size),
            "file_path": f"storage/vault/des/{attachment_id}.enc",
        })

    if rc4_meta_json is None:
        rc4_ct_size = int(rc4_size or 0)
        rc4_meta_json = json.dumps({
            "cipher": "RC4-Stream",
            "iv_b64": rc4_nonce,
            "hmac_b64": rc4_mac,
            "plaintext_size": plaintext_size,
            "ciphertext_size": rc4_ct_size,
            "iv_size": 16,
            "mac_size": 32,
            "block_plus_iv_size": rc4_ct_size + 16,
            "total_protected_size": rc4_ct_size + 16 + 32,
            "padding_bytes": 0,
            "file_path": f"storage/vault/rc4/{attachment_id}.enc",
        })

    conn = get_db_connection()
    try:
        with conn:
            cur = conn.execute(
                """
                UPDATE case_attachments
                SET is_signed = 1,
                    signed_by_user_id = ?,
                    signature_fingerprint = ?,
                    signed_at = ?,
                    signature_reason = ?,
                    plaintext_size = ?,
                    plaintext_sha256 = ?,
                    aes_meta_json = ?,
                    des_meta_json = ?,
                    rc4_meta_json = ?
                WHERE id = ?
                """,
                (
                    signed_by_user_id,
                    signature_fingerprint,
                    signed_at,
                    signature_reason,
                    plaintext_size,
                    plaintext_sha256,
                    aes_meta_json,
                    des_meta_json,
                    rc4_meta_json,
                    attachment_id,
                )
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM case_attachments WHERE id = ?", (attachment_id,)).fetchone()
            return dict(row) if row else None
    finally:
        conn.close()


# ---------------------------------------------------------
# Benchmark Runs Operations
# ---------------------------------------------------------
def save_benchmark_run(results_dict: Dict[str, Any], run_id: Optional[str] = None) -> Dict[str, Any]:
    """Store benchmark execution results into benchmark_runs."""
    rid = run_id or str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    results_json = json.dumps(results_dict)
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                "INSERT INTO benchmark_runs (id, created_at, results_json) VALUES (?, ?, ?)",
                (rid, now_iso, results_json)
            )
        return {"id": rid, "created_at": now_iso, "results": results_dict}
    finally:
        conn.close()


def get_latest_benchmark_run() -> Optional[Dict[str, Any]]:
    """Retrieve the most recent benchmark run from the database."""
    conn = get_db_connection()
    try:
        cur = conn.execute("SELECT * FROM benchmark_runs ORDER BY created_at DESC LIMIT 1")
        row = cur.fetchone()
        if not row:
            return None
        return {
            "id": row["id"],
            "created_at": row["created_at"],
            "results": json.loads(row["results_json"])
        }
    finally:
        conn.close()


def get_all_benchmark_runs() -> List[Dict[str, Any]]:
    """Retrieve all historic benchmark runs."""
    conn = get_db_connection()
    try:
        cur = conn.execute("SELECT id, created_at, results_json FROM benchmark_runs ORDER BY created_at DESC")
        rows = cur.fetchall()
        return [
            {
                "id": r["id"],
                "created_at": r["created_at"],
                "results": json.loads(r["results_json"])
            }
            for r in rows
        ]
    finally:
        conn.close()


# ---------------------------------------------------------
# Share Request Operations (Assignment 2: Secure Key Sharing)
# ---------------------------------------------------------
_SHARE_REQUEST_SELECT = """
SELECT
    sr.*,
    dc.case_reference AS case_reference,
    dc.atm_terminal_id AS atm_terminal_id,
    owner_u.username AS owner_username,
    owner_u.public_key_fingerprint AS owner_fingerprint,
    req_u.username AS requester_username,
    req_u.public_key_pem AS requester_public_key_pem,
    req_u.public_key_fingerprint AS requester_fingerprint
FROM share_requests sr
JOIN dispute_cases dc ON dc.id = sr.case_id
JOIN users owner_u ON owner_u.id = sr.owner_id
JOIN users req_u ON req_u.id = sr.requester_id
"""


def create_share_request(
    case_id: str,
    owner_id: str,
    requester_id: str,
    reason: str,
    status: str = "PENDING",
    share_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Create a new share request for a dispute case."""
    sid = share_id or str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = get_db_connection()
    try:
        with conn:
            conn.execute(
                """
                INSERT INTO share_requests (
                    id, case_id, owner_id, requester_id, reason, status,
                    wrapped_share_key_owner, shared_fields_enc_json,
                    shared_attachments_meta_json, created_at, approved_at
                )
                VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL, ?, NULL)
                """,
                (sid, case_id, owner_id, requester_id, reason, status, now_iso)
            )
        return {
            "id": sid,
            "case_id": case_id,
            "owner_id": owner_id,
            "requester_id": requester_id,
            "reason": reason,
            "status": status,
            "wrapped_share_key_owner": None,
            "shared_fields_enc_json": None,
            "shared_attachments_meta_json": None,
            "created_at": now_iso,
            "approved_at": None,
        }
    finally:
        conn.close()


def get_share_request_by_id(share_id: str) -> Optional[Dict[str, Any]]:
    """Fetch a single share request by ID, including joined case & user public metadata."""
    conn = get_db_connection()
    try:
        cur = conn.execute(f"{_SHARE_REQUEST_SELECT} WHERE sr.id = ?", (share_id,))
        row = cur.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_share_requests_by_owner(owner_id: str) -> List[Dict[str, Any]]:
    """Fetch all incoming share requests for cases owned by owner_id."""
    conn = get_db_connection()
    try:
        cur = conn.execute(
            f"{_SHARE_REQUEST_SELECT} WHERE sr.owner_id = ? ORDER BY sr.created_at DESC",
            (owner_id,)
        )
        return [dict(row) for row in cur.fetchall()]
    finally:
        conn.close()


def get_share_requests_by_requester(requester_id: str) -> List[Dict[str, Any]]:
    """Fetch all outgoing share requests created by requester_id."""
    conn = get_db_connection()
    try:
        cur = conn.execute(
            f"{_SHARE_REQUEST_SELECT} WHERE sr.requester_id = ? ORDER BY sr.created_at DESC",
            (requester_id,)
        )
        return [dict(row) for row in cur.fetchall()]
    finally:
        conn.close()


def get_share_requests_by_case(case_id: str, owner_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """Fetch all share requests targeting a specific dispute case."""
    conn = get_db_connection()
    try:
        if owner_id:
            cur = conn.execute(
                f"{_SHARE_REQUEST_SELECT} WHERE sr.case_id = ? AND sr.owner_id = ? ORDER BY sr.created_at DESC",
                (case_id, owner_id)
            )
        else:
            cur = conn.execute(
                f"{_SHARE_REQUEST_SELECT} WHERE sr.case_id = ? ORDER BY sr.created_at DESC",
                (case_id,)
            )
        return [dict(row) for row in cur.fetchall()]
    finally:
        conn.close()


def approve_share_request(
    share_id: str,
    owner_id: str,
    wrapped_share_key_owner: str,
    shared_fields_enc_json: str,
    shared_attachments_meta_json: str,
) -> Optional[Dict[str, Any]]:
    """
    Mark a share request as APPROVED and persist the owner-wrapped share key,
    encrypted shared fields snapshot, and encrypted attachments metadata snapshot.
    Returns the updated share request record, or None if not found / not owned by owner_id.
    """
    now_iso = datetime.now(timezone.utc).isoformat()
    conn = get_db_connection()
    try:
        with conn:
            cur = conn.execute(
                """
                UPDATE share_requests
                SET status = 'APPROVED',
                    wrapped_share_key_owner = ?,
                    shared_fields_enc_json = ?,
                    shared_attachments_meta_json = ?,
                    approved_at = ?
                WHERE id = ? AND owner_id = ?
                """,
                (
                    wrapped_share_key_owner,
                    shared_fields_enc_json,
                    shared_attachments_meta_json,
                    now_iso,
                    share_id,
                    owner_id,
                )
            )
            if cur.rowcount == 0:
                return None
        return get_share_request_by_id(share_id)
    finally:
        conn.close()


def revoke_share_request(
    share_id: str,
    owner_id: str,
    clear_encrypted_data: bool = False,
) -> Optional[Dict[str, Any]]:
    """
    Mark a share request as REVOKED (optionally zeroizing stored encrypted snapshots).
    Returns the updated share request record, or None if not found / not owned by owner_id.
    """
    conn = get_db_connection()
    try:
        with conn:
            if clear_encrypted_data:
                cur = conn.execute(
                    """
                    UPDATE share_requests
                    SET status = 'REVOKED',
                        wrapped_share_key_owner = NULL,
                        shared_fields_enc_json = NULL,
                        shared_attachments_meta_json = NULL
                    WHERE id = ? AND owner_id = ?
                    """,
                    (share_id, owner_id)
                )
            else:
                cur = conn.execute(
                    """
                    UPDATE share_requests
                    SET status = 'REVOKED'
                    WHERE id = ? AND owner_id = ?
                    """,
                    (share_id, owner_id)
                )
            if cur.rowcount == 0:
                return None
        return get_share_request_by_id(share_id)
    finally:
        conn.close()
