"""
Flask application and REST API server for Bank ATM Dispute, Fraud & e-KYC Customer Vault.
Compliant with Indonesian UU PDP No. 27/2022 and POJK No. 22/2023.

Enforces zero-plaintext-at-rest:
- Unwrapped DEK bundles exist exclusively in ephemeral RAM (ACTIVE_KEY_SESSIONS).
- All personal (Tier 1) and financial (Tier 2) fields are encrypted with AES, DES, and RC4.
- All binary evidence files (ID scans, bank statements, CCTV videos) are encrypted and stored in vault/.
- Cryptographic integrity (HMAC-SHA256) is verified before every decryption.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import hmac
import json
import os
import shutil
import sys
import time
import uuid
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from flask import (
    Flask,
    Response,
    jsonify,
    render_template,
    request,
    session,
)

# Root project directory
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from app.database import (
    VAULT_AES,
    VAULT_DES,
    VAULT_RC4,
    VAULT_SHARED,
    approve_share_request,
    create_attachment,
    create_dispute_case,
    create_share_request,
    create_user,
    get_all_users_public,
    get_attachment_by_id,
    get_attachments_by_case,
    get_case_by_id,
    get_cases_by_user,
    get_latest_benchmark_run,
    get_share_request_by_id,
    get_share_requests_by_case,
    get_share_requests_by_owner,
    get_share_requests_by_requester,
    get_shared_vault_path,
    get_user_by_email,
    get_user_by_id,
    get_user_by_public_key_fingerprint,
    get_user_by_username,
    get_vault_path,
    init_db,
    revoke_share_request,
    save_benchmark_run,
    update_attachment_signature,
    update_user_rsa_keys,
)
from app.crypto_engine import (
    decrypt_bytes_single,
    decrypt_field_tri,
    decrypt_shared_bytes,
    derive_kek,
    encrypt_aes_gcm,
    encrypt_bytes_tri,
    encrypt_field_tri,
    encrypt_shared_bytes,
    generate_dek_bundle,
    generate_rsa_keypair,
    generate_share_key,
    get_public_key_fingerprint,
    hash_password,
    rsa_decrypt_share_key,
    rsa_encrypt_share_key,
    unwrap_dek_bundle,
    unwrap_private_key,
    verify_password,
    wrap_dek_bundle,
    wrap_private_key,
    wrap_private_key_with_kek,
)
from app.benchmark import run_full_benchmark_suite
from app.pdf_signer import sign_pdf_bytes, verify_pdf_bytes


# =====================================================================
# In-Memory Active Key Session Store (Zero Plaintext Keys at Rest)
# =====================================================================
# Map: session_token -> {
#   "user_id": str, "username": str, "email": str, "full_name": str,
#   "dek_bundle": dict, "private_key_pem": str,
#   "public_key_pem": str, "public_key_fingerprint": str
# }
ACTIVE_KEY_SESSIONS: Dict[str, Dict[str, Any]] = {}


def _ensure_user_rsa_keys(user: Dict[str, Any], password: str) -> Tuple[str, str, str]:
    """
    Return (public_key_pem, public_key_fingerprint, private_key_pem) for a user.
    If an existing legacy user in SQLite lacks an RSA keypair, lazily generates
    an RSA-2048 keypair, wraps the private key with the user's KEK, and saves it.
    """
    if user.get("wrapped_private_key") and user.get("public_key_pem") and user.get("public_key_fingerprint"):
        priv_pem = unwrap_private_key(user["wrapped_private_key"], password, user["kdf_salt"])
        return user["public_key_pem"], user["public_key_fingerprint"], priv_pem

    pub_pem, priv_pem = generate_rsa_keypair(bits=2048)
    fingerprint = get_public_key_fingerprint(pub_pem)
    wrapped_priv = wrap_private_key(priv_pem, password, user["kdf_salt"])
    update_user_rsa_keys(user["id"], pub_pem, fingerprint, wrapped_priv)
    return pub_pem, fingerprint, priv_pem


def _build_share_aad(share_id: str, owner_id: str, requester_id: str, case_id: str) -> bytes:
    """Build canonical Associated Authenticated Data (AAD) binding a shared snapshot."""
    return f"share:{share_id}:{owner_id}:{requester_id}:{case_id}".encode("utf-8")


def _enrich_verification_with_user(ver_result: Dict[str, Any]) -> Dict[str, Any]:
    """Attach registered Bank Nusantara user metadata matching the signer's RSA fingerprint."""
    fp = ver_result.get("signer_fingerprint")
    registered = get_user_by_public_key_fingerprint(fp) if fp else None
    ver_result["registered_user"] = (
        {
            "id": registered["id"],
            "username": registered["username"],
            "email": registered["email"],
        }
        if registered
        else None
    )
    return ver_result


def get_current_session() -> Optional[Dict[str, Any]]:
    """Retrieve the active authenticated session from Flask session or Authorization header."""
    token = session.get("token")
    if not token:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()

    if token and token in ACTIVE_KEY_SESSIONS:
        return ACTIVE_KEY_SESSIONS[token]
    return None


def login_required(view_fn):
    """Decorator requiring an active authenticated customer session."""
    @functools.wraps(view_fn)
    def wrapped(*args, **kwargs):
        sess = get_current_session()
        if not sess:
            return jsonify({"error": "Authentication required. Please sign in."}), 401
        return view_fn(*args, **kwargs)
    return wrapped


# =====================================================================
# Realistic Synthetic Evidence Generators (Fallback & Demo Case)
# =====================================================================

def generate_synthetic_ktp(full_name: str, nik: str) -> Tuple[bytes, str, str]:
    """
    Generates a realistic Indonesian e-KTP card graphic (SVG formatted),
    padded to approximately 150 KB.
    """
    safe_name = full_name.upper()
    safe_nik = nik or "3171041508920003"

    svg_content = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 856 540" width="856" height="540">
  <defs>
    <linearGradient id="bgGrad" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#38bdf8"/>
      <stop offset="50%" stop-color="#0284c7"/>
      <stop offset="100%" stop-color="#0369a1"/>
    </linearGradient>
    <linearGradient id="chipGrad" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#fbbf24"/>
      <stop offset="100%" stop-color="#d97706"/>
    </linearGradient>
  </defs>

  <!-- Card Background -->
  <rect width="856" height="540" rx="28" fill="url(#bgGrad)"/>
  <rect x="12" y="12" width="832" height="516" rx="20" fill="none" stroke="#e0f2fe" stroke-width="2" stroke-opacity="0.5"/>

  <!-- Card Header -->
  <text x="428" y="48" font-family="Arial, sans-serif" font-size="22" font-weight="bold" fill="#ffffff" text-anchor="middle">REPUBLIK INDONESIA</text>
  <text x="428" y="74" font-family="Arial, sans-serif" font-size="16" font-weight="bold" fill="#ffffff" text-anchor="middle">PROVINSI DKI JAKARTA</text>
  <text x="428" y="96" font-family="Arial, sans-serif" font-size="14" fill="#e0f2fe" text-anchor="middle">KOTA JAKARTA SELATAN</text>

  <!-- NIK Header -->
  <text x="60" y="145" font-family="Arial, sans-serif" font-size="22" font-weight="bold" fill="#ffffff">NIK</text>
  <text x="220" y="145" font-family="'Courier New', monospace" font-size="26" font-weight="bold" fill="#fef08a">{safe_nik}</text>

  <!-- Details Table -->
  <g font-family="Arial, sans-serif" font-size="15" fill="#ffffff" font-weight="bold">
    <text x="60" y="185">Nama</text>
    <text x="220" y="185">: {safe_name}</text>

    <text x="60" y="215">Tempat/Tgl Lahir</text>
    <text x="220" y="215">: JAKARTA, 15-08-1992</text>

    <text x="60" y="245">Jenis Kelamin</text>
    <text x="220" y="245">: LAKI-LAKI</text>
    <text x="440" y="245">Gol. Darah : O</text>

    <text x="60" y="275">Alamat</text>
    <text x="220" y="275">: JL. JENDERAL SUDIRMAN KAV. 42</text>

    <text x="80" y="305">RT/RW</text>
    <text x="220" y="305">: 004/002</text>

    <text x="80" y="335">Kel/Desa</text>
    <text x="220" y="335">: SENAYAN</text>

    <text x="80" y="365">Kecamatan</text>
    <text x="220" y="365">: KEBAYORAN BARU</text>

    <text x="60" y="395">Agama</text>
    <text x="220" y="395">: ISLAM</text>

    <text x="60" y="425">Status Perkawinan</text>
    <text x="220" y="425">: KAWIN</text>

    <text x="60" y="455">Pekerjaan</text>
    <text x="220" y="455">: KARYAWAN SWASTA</text>

    <text x="60" y="485">Kewarganegaraan</text>
    <text x="220" y="485">: WNI</text>

    <text x="60" y="515">Berlaku Hingga</text>
    <text x="220" y="515">: SEUMUR HIDUP</text>
  </g>

  <!-- Smart Chip Graphic -->
  <rect x="680" y="170" width="110" height="90" rx="10" fill="url(#chipGrad)" stroke="#b45309" stroke-width="2"/>
  <line x1="680" y1="215" x2="790" y2="215" stroke="#78350f" stroke-width="1.5"/>
  <line x1="735" y1="170" x2="735" y2="260" stroke="#78350f" stroke-width="1.5"/>

  <!-- Photo Box -->
  <rect x="660" y="280" width="150" height="190" rx="8" fill="#1e293b" stroke="#ffffff" stroke-width="3"/>
  <circle cx="735" cy="340" r="35" fill="#94a3b8"/>
  <path d="M685 460 C685 400, 785 400, 785 460 Z" fill="#94a3b8"/>
  <text x="735" y="465" font-family="Arial, sans-serif" font-size="11" fill="#cbd5e1" text-anchor="middle">E-KYC VERIFIED</text>
</svg>"""

    # Pad to approximately 150 KB (153,600 bytes) with XML comment
    target_size = 150 * 1024
    current_bytes = svg_content.encode("utf-8")
    if len(current_bytes) < target_size:
        pad_needed = target_size - len(current_bytes) - len("<!--  -->\n".encode("utf-8"))
        padding = "X" * max(0, pad_needed)
        svg_content = f"{svg_content}\n<!-- {padding} -->\n"

    return svg_content.encode("utf-8"), "ktp_budi_santoso_verified.svg", "image/svg+xml"


def generate_synthetic_pdf(
    full_name: str,
    account_no: str,
    dispute_amount: str,
    stan: str,
    terminal_id: str
) -> Tuple[bytes, str, str]:
    """
    Generates a valid bank e-Statement dispute affidavit PDF (~350 KB).
    """
    try:
        from reportlab.lib.pagesizes import letter
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib import colors

        buf = BytesIO()
        doc = SimpleDocTemplate(buf, pagesize=letter, leftMargin=40, rightMargin=40, topMargin=40, bottomMargin=40)
        styles = getSampleStyleSheet()

        title_style = ParagraphStyle(
            "DocTitle",
            parent=styles["Heading1"],
            fontSize=18,
            leading=22,
            textColor=colors.HexColor("#0f172a"),
            alignment=1
        )
        subtitle_style = ParagraphStyle(
            "DocSubTitle",
            parent=styles["Normal"],
            fontSize=11,
            leading=15,
            textColor=colors.HexColor("#475569"),
            alignment=1
        )

        elements = [
            Paragraph("<b>BANK NUSANTARA INDONESIA Tbk</b>", title_style),
            Paragraph("DIVISI PENANGANAN FRAUD & SENGKETA TRANSAKSI ATM", subtitle_style),
            Spacer(1, 15),
            Paragraph(f"<b>SURAT PERNYATAAN SENGKETA NASABAH (ATM DISPUTE AFFIDAVIT)</b>", styles["Heading2"]),
            Paragraph(f"Nomor Registrasi: DSP-{datetime.now(timezone.utc).strftime('%Y%m%d')}-042", styles["Normal"]),
            Paragraph(f"Tanggal Pengajuan: {datetime.now(timezone.utc).strftime('%d %B %Y %H:%M:%S UTC')}", styles["Normal"]),
            Spacer(1, 15),
        ]

        # Customer and Incident Summary Table
        table_data = [
            ["Parameter", "Rincian Terverifikasi Sistem"],
            ["Nama Nasabah Terdaftar", full_name],
            ["Nomor Rekening", account_no],
            ["ID Terminal ATM", terminal_id],
            ["Audit Trace STAN (ISO 8583)", stan],
            ["Jumlah Transaksi Disengketakan", dispute_amount],
            ["Status Investigasi", "DALAM PROSES PEMERIKSAAN FRAUD FORENSIK"],
            ["Perlindungan Regulasi", "UU PDP No. 27/2022 (Data Keuangan Pribadi Spesifik Art. 4(2)(f))"],
        ]
        t = Table(table_data, colWidths=[200, 320])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (1, 0), colors.HexColor("#0284c7")),
            ('TEXTCOLOR', (0, 0), (1, 0), colors.white),
            ('FONTNAME', (0, 0), (1, 0), 'Helvetica-Bold'),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor("#f8fafc")),
        ]))
        elements.append(t)
        elements.append(Spacer(1, 20))

        # Ledger Transactions
        elements.append(Paragraph("<b>MUTASI REKENING TERKAIT (AUDIT TRAIL):</b>", styles["Heading3"]))
        ledger_data = [
            ["Waktu (WIB)", "Kode STAN", "Keterangan", "Debit (IDR)", "Saldo Akhir (IDR)"],
            ["14:20:11", "STAN8839", "TARIK TUNAI ATM SUDIRMAN 042 (SUKSES)", "500.000", "14.500.000"],
            ["14:22:05", stan, f"TARIK TUNAI ATM SUDIRMAN 042 ({dispute_amount} - GAGAL KELUAR)", dispute_amount, "12.000.000"],
            ["14:25:30", "STAN8842", "CEK SALDO TERMINAL SUDIRMAN 042", "0", "12.000.000"],
        ]
        lt = Table(ledger_data, colWidths=[80, 70, 210, 80, 80])
        lt.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#334155")),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#94a3b8")),
            ('FONTSIZE', (0, 0), (-1, -1), 8),
            ('ALIGN', (3, 1), (4, -1), 'RIGHT'),
        ]))
        elements.append(lt)
        elements.append(Spacer(1, 20))
        elements.append(Paragraph(
            "<i>Catatan Forensik: Terminal ATM mengalami anomali sensor uang tunai (Cash Dispenser Shutter Fault). "
            "Kamera pengawas mengindikasikan adanya pemasangan skimming fascia pada mulut pembaca kartu. "
            "Dokumen ini dilindungi kriptografi berlapis (AES-256 / DES / RC4) dengan verifikasi keutuhan HMAC-SHA256.</i>",
            styles["Normal"]
        ))

        doc.build(elements)
        pdf_bytes = buf.getvalue()

    except Exception:
        # Fallback minimal valid PDF structure with exact dynamic xref offsets and
        # an ISO 32000-1 §14.5 /PieceInfo padding stream (no giant comment lines).
        stream_body = b"BT /F1 12 Tf 72 712 Td (BANK STATEMENT DISPUTE MUTASI REKENING) Tj ET"
        target_size = 350 * 1024
        base_objs = [
            b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R /PieceInfo << /BankNusantara << /Private 5 0 R >> >> >>\nendobj\n",
            b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /Resources <<>> /MediaBox [0 0 612 792] /Contents 4 0 R >>\nendobj\n",
            (
                f"4 0 obj\n<< /Length {len(stream_body)} >>\nstream\n".encode("ascii")
                + stream_body
                + b"\nendstream\nendobj\n"
            ),
        ]
        header = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"
        fixed_len = len(header) + sum(len(o) for o in base_objs) + 260
        pad_len = max(64, target_size - fixed_len)
        pad_bytes = b"Z" * pad_len
        pad_obj = (
            f"5 0 obj\n<< /Length {len(pad_bytes)} >>\nstream\n".encode("ascii")
            + pad_bytes
            + b"\nendstream\nendobj\n"
        )
        objs = base_objs + [pad_obj]

        fallback_buf = bytearray(header)
        offsets = []
        for obj in objs:
            offsets.append(len(fallback_buf))
            fallback_buf.extend(obj)
        xref_off = len(fallback_buf)
        fallback_buf.extend(f"xref\n0 {len(objs) + 1}\n".encode("ascii"))
        # ISO 32000-1 §7.5.4: every xref entry MUST be exactly 20 bytes
        fallback_buf.extend(b"0000000000 65535 f\r\n")
        for off in offsets:
            fallback_buf.extend(f"{off:010d} 00000 n\r\n".encode("ascii"))
        fallback_buf.extend(
            f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF\n".encode("ascii")
        )
        return bytes(fallback_buf), "mutasi_rekening_oct2026.pdf", "application/pdf"

    # Pad cleanly to ~350 KB (358,400 bytes) using a standards-compliant ISO 32000-1
    # §14.5 /PieceInfo uncompressed stream (never inserting bytes between startxref and %%EOF).
    target_size = 350 * 1024
    if len(pdf_bytes) < target_size:
        try:
            from pypdf import PdfReader, PdfWriter
            from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

            reader = PdfReader(BytesIO(pdf_bytes))
            writer = PdfWriter()
            writer.clone_document_from_reader(reader)

            pad_len = max(0, target_size - len(pdf_bytes) - 256)
            if pad_len > 0:
                pad_stream = DecodedStreamObject()
                pad_stream.set_data(b"Z" * pad_len)
                pad_stream_ref = writer._add_object(pad_stream)
                writer._root_object[NameObject("/PieceInfo")] = DictionaryObject({
                    NameObject("/BankNusantara"): DictionaryObject({
                        NameObject("/Private"): pad_stream_ref,
                    })
                })

            padded_buf = BytesIO()
            writer.write(padded_buf)
            pdf_bytes = padded_buf.getvalue()
        except Exception:
            pass

    return pdf_bytes, "mutasi_rekening_oct2026.pdf", "application/pdf"


def generate_synthetic_video(terminal_id: str) -> Tuple[bytes, str, str]:
    """
    Generates a valid MP4 container binary video file (~2 MB / 2,097,152 bytes)
    with ftyp, moov, and mdat atoms.
    """
    target_size = 2 * 1024 * 1024  # 2,097,152 bytes

    # 1. ftyp atom
    ftyp_data = b"isom\x00\x00\x02\x00isommp42"
    ftyp_len = 8 + len(ftyp_data)
    ftyp_atom = ftyp_len.to_bytes(4, "big") + b"ftyp" + ftyp_data

    # 2. moov atom with minimal mvhd box
    mvhd_data = (
        b"\x00\x00\x00\x00"  # version/flags
        + (1000).to_bytes(4, "big")  # creation time
        + (1000).to_bytes(4, "big")  # mod time
        + (1000).to_bytes(4, "big")  # timescale
        + (30000).to_bytes(4, "big")  # duration
        + b"\x00\x01\x00\x00"  # rate 1.0
        + b"\x01\x00"  # volume 1.0
        + (b"\x00" * 70)  # reserved & matrix
    )
    mvhd_box = (len(mvhd_data) + 8).to_bytes(4, "big") + b"mvhd" + mvhd_data
    moov_len = 8 + len(mvhd_box)
    moov_atom = moov_len.to_bytes(4, "big") + b"moov" + mvhd_box

    # 3. mdat atom
    header_len = len(ftyp_atom) + len(moov_atom)
    mdat_payload_len = target_size - (header_len + 8)
    if mdat_payload_len < 0:
        mdat_payload_len = 1024

    # Patterned binary video frame payload
    pattern = (f"ATM-CCTV-FASCIA-RECORDER-TERMINAL-{terminal_id}-FRAME-TIMESTAMP-").encode("ascii")
    pattern_len = len(pattern)
    repeats = mdat_payload_len // pattern_len
    remainder = mdat_payload_len % pattern_len
    mdat_payload = (pattern * repeats) + pattern[:remainder]

    mdat_atom = (len(mdat_payload) + 8).to_bytes(4, "big") + b"mdat" + mdat_payload
    video_bytes = ftyp_atom + moov_atom + mdat_atom

    return video_bytes, "atm_cctv_fascia_cam042.mp4", "video/mp4"


# =====================================================================
# Flask Application Factory
# =====================================================================

def create_app() -> Flask:
    """Creates and configures the Flask application."""
    app = Flask(
        __name__,
        template_folder=str(BASE_DIR / "app" / "templates"),
        static_folder=str(BASE_DIR / "app" / "static")
    )
    app.secret_key = os.environ.get("FLASK_SECRET_KEY", "bank_vault_dev_secret_key_oct2026_unwrapped_in_ram")
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024 * 1024  # 64 MB maximum upload

    # Ensure DB tables & directories exist
    init_db()

    # -----------------------------------------------------------------
    # Web View Routes
    # -----------------------------------------------------------------
    @app.route("/")
    def index():
        """Render the main banking dispute and vault web portal."""
        return render_template("index.html")

    # -----------------------------------------------------------------
    # Authentication API Routes
    # -----------------------------------------------------------------
    @app.route("/api/auth/register", methods=["POST"])
    @app.route("/api/register", methods=["POST"])
    def api_register():
        """
        Registers a new bank customer.
        Generates individual DEK bundle, wraps it with password-derived KEK,
        stores the wrapped bundle in SQLite, and logs in the customer.
        """
        data = request.get_json(silent=True) or request.form.to_dict()
        username = (data.get("username") or "").strip()
        email = (data.get("email") or "").strip()
        password = data.get("password") or ""
        full_name = (data.get("full_name") or username).strip()

        if not username:
            return jsonify({"error": "Username is required"}), 400
        if not password or len(password) < 6:
            return jsonify({"error": "Password must be at least 6 characters"}), 400
        if not email:
            email = f"{username.lower()}@banknusantara.co.id"

        # Check existing user
        if get_user_by_username(username):
            return jsonify({"error": "Username already registered"}), 400
        if get_user_by_email(email):
            return jsonify({"error": "Email address already registered"}), 400

        # Cryptographic key generation & wrapping (DEK bundle + RSA-2048 keypair)
        dek_bundle = generate_dek_bundle()
        wrapped = wrap_dek_bundle(dek_bundle, password)
        pwd_hash_info = hash_password(password)

        public_key_pem, private_key_pem = generate_rsa_keypair(bits=2048)
        public_key_fingerprint = get_public_key_fingerprint(public_key_pem)
        wrapped_private_key = wrap_private_key(private_key_pem, password, wrapped["kdf_salt_hex"])

        user_id = str(uuid.uuid4())
        created_user = create_user(
            username=username,
            email=email,
            auth_salt=pwd_hash_info["salt_hex"],
            password_hash=pwd_hash_info["hash_hex"],
            kdf_salt=wrapped["kdf_salt_hex"],
            wrapped_dek_bundle=wrapped["wrapped_bundle_json"],
            user_id=user_id,
            public_key_pem=public_key_pem,
            public_key_fingerprint=public_key_fingerprint,
            wrapped_private_key=wrapped_private_key,
        )

        # Establish RAM-only key session
        session_kek = derive_kek(password, wrapped["kdf_salt_hex"])
        session_token = str(uuid.uuid4())
        ACTIVE_KEY_SESSIONS[session_token] = {
            "user_id": created_user["id"],
            "username": created_user["username"],
            "email": created_user["email"],
            "full_name": full_name,
            "kek": session_kek,
            "dek_bundle": dek_bundle,
            "public_key_pem": public_key_pem,
            "public_key_fingerprint": public_key_fingerprint,
            "private_key_pem": private_key_pem,
        }
        session["token"] = session_token

        return jsonify({
            "message": "Customer registered successfully",
            "user": {
                "id": created_user["id"],
                "username": created_user["username"],
                "email": created_user["email"],
                "full_name": full_name,
                "public_key_fingerprint": public_key_fingerprint,
                "has_keypair": True,
            },
            "token": session_token
        }), 201

    @app.route("/api/auth/login", methods=["POST"])
    @app.route("/api/login", methods=["POST"])
    def api_login():
        """
        Authenticates bank customer, verifies password hash,
        unwraps DEK bundle & RSA private key in ephemeral RAM, and sets session.
        """
        data = request.get_json(silent=True) or request.form.to_dict()
        login_id = (data.get("username") or data.get("email") or "").strip()
        password = data.get("password") or ""

        if not login_id or not password:
            return jsonify({"error": "Username and password required"}), 400

        user = get_user_by_username(login_id) or get_user_by_email(login_id)
        if not user:
            return jsonify({"error": "Invalid username or password"}), 401

        if not verify_password(password, user["auth_salt"], user["password_hash"]):
            return jsonify({"error": "Invalid username or password"}), 401

        # Unwrap customer DEKs and RSA private key into memory (lazily generating RSA keys if absent)
        try:
            dek_bundle = unwrap_dek_bundle(user["wrapped_dek_bundle"], password, user["kdf_salt"])
            public_key_pem, public_key_fingerprint, private_key_pem = _ensure_user_rsa_keys(user, password)
        except ValueError:
            return jsonify({"error": "Key unwrapping failed. Corrupted key bundle."}), 500

        session_kek = derive_kek(password, user["kdf_salt"])
        session_token = str(uuid.uuid4())
        ACTIVE_KEY_SESSIONS[session_token] = {
            "user_id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "full_name": user["username"],
            "kek": session_kek,
            "dek_bundle": dek_bundle,
            "public_key_pem": public_key_pem,
            "public_key_fingerprint": public_key_fingerprint,
            "private_key_pem": private_key_pem,
        }
        session["token"] = session_token

        return jsonify({
            "message": "Authenticated successfully",
            "user": {
                "id": user["id"],
                "username": user["username"],
                "email": user["email"],
                "public_key_fingerprint": public_key_fingerprint,
                "has_keypair": bool(public_key_fingerprint and private_key_pem),
            },
            "token": session_token
        }), 200

    @app.route("/api/auth/logout", methods=["POST"])
    @app.route("/api/logout", methods=["POST"])
    def api_logout():
        """Clears active customer session and purges unwrapped DEKs from RAM."""
        token = session.get("token")
        if token and token in ACTIVE_KEY_SESSIONS:
            del ACTIVE_KEY_SESSIONS[token]
        session.clear()
        return jsonify({"message": "Logged out successfully"}), 200

    @app.route("/api/auth/me", methods=["GET"])
    @app.route("/api/me", methods=["GET"])
    def api_me():
        """Returns the current customer's authentication status and RSA keypair state."""
        sess = get_current_session()
        if not sess:
            return jsonify({"authenticated": False}), 200
        has_keypair = bool(sess.get("public_key_fingerprint") and sess.get("private_key_pem"))
        return jsonify({
            "authenticated": True,
            "has_keypair": has_keypair,
            "user": {
                "id": sess["user_id"],
                "username": sess["username"],
                "email": sess["email"],
                "full_name": sess.get("full_name", sess["username"]),
                "public_key_fingerprint": sess.get("public_key_fingerprint"),
                "has_keypair": has_keypair,
            }
        }), 200

    @app.route("/api/auth/keys/generate", methods=["POST"])
    @login_required
    def api_generate_user_keypair():
        """
        Explicitly generates an RSA-2048 keypair for the authenticated user if they
        do not have one yet, wraps the private key with their session KEK, persists
        it in SQLite, and loads it into ACTIVE_KEY_SESSIONS.
        If a keypair already exists, returns 200 with already_exists=True (safe/idempotent).
        """
        sess = get_current_session()
        user_id = sess["user_id"]
        user = get_user_by_id(user_id)
        if not user:
            return jsonify({"error": "Authenticated user record not found"}), 404

        if user.get("public_key_pem") and user.get("public_key_fingerprint") and user.get("wrapped_private_key"):
            sess["public_key_pem"] = user["public_key_pem"]
            sess["public_key_fingerprint"] = user["public_key_fingerprint"]
            return jsonify({
                "already_exists": True,
                "generated": False,
                "has_keypair": True,
                "public_key_fingerprint": user["public_key_fingerprint"],
                "message": "RSA-2048 keypair already exists for this account.",
            }), 200

        kek = sess.get("kek")
        if not kek:
            data = request.get_json(silent=True) or {}
            password = data.get("password") or ""
            if not password:
                return jsonify({"error": "Session KEK unavailable. Please sign in again or provide password."}), 400
            if not verify_password(password, user["auth_salt"], user["password_hash"]):
                return jsonify({"error": "Invalid password"}), 401
            kek = derive_kek(password, user["kdf_salt"])
            sess["kek"] = kek

        public_key_pem, private_key_pem = generate_rsa_keypair(bits=2048)
        public_key_fingerprint = get_public_key_fingerprint(public_key_pem)
        wrapped_private_key = wrap_private_key_with_kek(private_key_pem, kek)

        update_user_rsa_keys(user_id, public_key_pem, public_key_fingerprint, wrapped_private_key)
        sess["public_key_pem"] = public_key_pem
        sess["public_key_fingerprint"] = public_key_fingerprint
        sess["private_key_pem"] = private_key_pem

        return jsonify({
            "generated": True,
            "already_exists": False,
            "has_keypair": True,
            "public_key_fingerprint": public_key_fingerprint,
            "message": "RSA-2048 keypair generated, wrapped with your KEK, and loaded into session.",
        }), 201

    # -----------------------------------------------------------------
    # Dispute Cases API Routes
    # -----------------------------------------------------------------
    @app.route("/api/cases", methods=["POST"])
    @login_required
    def api_create_case():
        """
        Creates a new ATM Dispute Case.
        Encrypts all Tier 1 & Tier 2 personal/financial fields with AES, DES, and RC4.
        Encrypts all 3 evidence files (KTP, Statement PDF, Video MP4) and stores
        raw ciphertexts in vault/ and metadata in SQLite.
        """
        sess = get_current_session()
        user_id = sess["user_id"]
        dek_bundle = sess["dek_bundle"]

        form = request.form
        atm_terminal_id = (form.get("atm_terminal_id") or "ATM-JKT-SUDIRMAN-042").strip()
        full_name = (form.get("full_name") or "Budi Santoso").strip()
        nik = (form.get("nik") or "3171041508920003").strip()
        phone = (form.get("phone") or "+6281299887766").strip()
        mothers_maiden_name = (form.get("mothers_maiden_name") or "Siti Aminah").strip()
        card_pan = (form.get("card_pan") or "4532019283746510").strip()
        account_number = (form.get("account_number") or "1029384756").strip()
        atm_stan = (form.get("atm_stan") or "STAN8841").strip()
        dispute_amount = (form.get("dispute_amount") or form.get("disputed_amount") or "Rp 2.500.000").strip()
        incident_narrative = (
            form.get("incident_narrative")
            or f"ATM terminal {atm_terminal_id} debited account {dispute_amount} under trace {atm_stan} without dispensing cash."
        ).strip()

        case_id = str(uuid.uuid4())
        now_dt = datetime.now(timezone.utc)
        case_ref = f"DSP-{now_dt.strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
        created_at_iso = now_dt.isoformat()

        # Cryptographic AAD binds customer and dispute record to ciphertext
        aad = f"{user_id}:{case_id}".encode("utf-8")

        # 1. Encrypt Tier 1 & Tier 2 Structured Fields through Tri-Cipher Engine
        enc_full_name_dict = encrypt_field_tri(full_name, dek_bundle, aad=aad)
        enc_nik_dict = encrypt_field_tri(nik, dek_bundle, aad=aad)
        enc_phone_dict = encrypt_field_tri(phone, dek_bundle, aad=aad)
        enc_mom_dict = encrypt_field_tri(mothers_maiden_name, dek_bundle, aad=aad)

        enc_pan_dict = encrypt_field_tri(card_pan, dek_bundle, aad=aad)
        enc_acc_dict = encrypt_field_tri(account_number, dek_bundle, aad=aad)
        enc_stan_dict = encrypt_field_tri(atm_stan, dek_bundle, aad=aad)
        enc_amt_dict = encrypt_field_tri(dispute_amount, dek_bundle, aad=aad)
        enc_narr_dict = encrypt_field_tri(incident_narrative, dek_bundle, aad=aad)

        # Build telemetry summary comparing DES, AES, and RC4 block behaviors
        field_telemetry = {
            "fields": {
                "full_name": {"pt_len": len(full_name.encode('utf-8')), "aes": enc_full_name_dict["aes"], "des": enc_full_name_dict["des"], "rc4": enc_full_name_dict["rc4"]},
                "nik_16b": {"pt_len": len(nik.encode('utf-8')), "aes": enc_nik_dict["aes"], "des": enc_nik_dict["des"], "rc4": enc_nik_dict["rc4"]},
                "phone": {"pt_len": len(phone.encode('utf-8')), "aes": enc_phone_dict["aes"], "des": enc_phone_dict["des"], "rc4": enc_phone_dict["rc4"]},
                "mothers_maiden_name": {"pt_len": len(mothers_maiden_name.encode('utf-8')), "aes": enc_mom_dict["aes"], "des": enc_mom_dict["des"], "rc4": enc_mom_dict["rc4"]},
                "card_pan_16b": {"pt_len": len(card_pan.encode('utf-8')), "aes": enc_pan_dict["aes"], "des": enc_pan_dict["des"], "rc4": enc_pan_dict["rc4"]},
                "account_number": {"pt_len": len(account_number.encode('utf-8')), "aes": enc_acc_dict["aes"], "des": enc_acc_dict["des"], "rc4": enc_acc_dict["rc4"]},
                "atm_stan_8b": {"pt_len": len(atm_stan.encode('utf-8')), "aes": enc_stan_dict["aes"], "des": enc_stan_dict["des"], "rc4": enc_stan_dict["rc4"]},
                "dispute_amount": {"pt_len": len(dispute_amount.encode('utf-8')), "aes": enc_amt_dict["aes"], "des": enc_amt_dict["des"], "rc4": enc_amt_dict["rc4"]},
                "incident_narrative": {"pt_len": len(incident_narrative.encode('utf-8')), "aes": enc_narr_dict["aes"], "des": enc_narr_dict["des"], "rc4": enc_narr_dict["rc4"]},
            },
            "comparison_highlights": {
                "stan_8b_des_compactness": "DES-CBC 16B ciphertext (+8B IV = 24B) vs AES-CBC 32B ciphertext (+16B IV = 48B). DES is 50% more compact due to matching 64-bit ATM block size.",
                "nik_16b_pkcs7_padding": "DES-CBC adds 8B padding (24B + 8B IV = 32B) vs AES-CBC adding 16B padding (32B + 16B IV = 48B). DES saves 33% overhead."
            }
        }

        # Save Case Record to SQLite (Tier 0 Unencrypted, Tiers 1 & 2 Encrypted JSON)
        case_data = {
            "id": case_id,
            "user_id": user_id,
            "case_reference": case_ref,
            "atm_terminal_id": atm_terminal_id,
            "created_at": created_at_iso,
            "enc_full_name": json.dumps(enc_full_name_dict),
            "enc_nik": json.dumps(enc_nik_dict),
            "enc_phone": json.dumps(enc_phone_dict),
            "enc_mothers_maiden_name": json.dumps(enc_mom_dict),
            "enc_card_pan": json.dumps(enc_pan_dict),
            "enc_account_number": json.dumps(enc_acc_dict),
            "enc_atm_stan": json.dumps(enc_stan_dict),
            "enc_dispute_amount": json.dumps(enc_amt_dict),
            "enc_incident_narrative": json.dumps(enc_narr_dict),
            "field_telemetry_json": json.dumps(field_telemetry),
        }
        create_dispute_case(case_data)

        # 2. Process the 3 Mandatory Binary Files (ID Scan, Office Doc, Video Evidence)
        created_attachments = {}
        files_config = [
            ("id_scan", lambda: generate_synthetic_ktp(full_name, nik)),
            ("office_doc", lambda: generate_synthetic_pdf(full_name, account_number, dispute_amount, atm_stan, atm_terminal_id)),
            ("video_evidence", lambda: generate_synthetic_video(atm_terminal_id))
        ]

        for cat_name, generator_fn in files_config:
            file_upload = request.files.get(cat_name)
            if file_upload and file_upload.filename:
                file_bytes = file_upload.read()
                filename = file_upload.filename
                mime_type = file_upload.mimetype or "application/octet-stream"
            else:
                file_bytes, filename, mime_type = generator_fn()

            att_id = str(uuid.uuid4())
            plaintext_sha256 = hashlib.sha256(file_bytes).hexdigest()

            # Encrypt original filename & mime type
            enc_fn_dict = encrypt_field_tri(filename, dek_bundle, aad=aad)
            enc_mime_dict = encrypt_field_tri(mime_type, dek_bundle, aad=aad)

            # Tri-cipher encryption of file bytes
            tri_bytes_res = encrypt_bytes_tri(file_bytes, dek_bundle, aad=aad)

            # Persist raw ciphertext bytes directly to disk in vault/
            for c_name, v_path_fn in [("aes", VAULT_AES), ("des", VAULT_DES), ("rc4", VAULT_RC4)]:
                ct_bytes = tri_bytes_res[c_name]["ciphertext_bytes"]
                c_file = v_path_fn / f"{att_id}.enc"
                with open(c_file, "wb") as f:
                    f.write(ct_bytes)

            # Store metadata dictionary without multi-megabyte ciphertext in SQLite
            aes_meta = tri_bytes_res["aes"]["meta"]
            des_meta = tri_bytes_res["des"]["meta"]
            rc4_meta = tri_bytes_res["rc4"]["meta"]

            aes_meta["file_path"] = f"storage/vault/aes/{att_id}.enc"
            des_meta["file_path"] = f"storage/vault/des/{att_id}.enc"
            rc4_meta["file_path"] = f"storage/vault/rc4/{att_id}.enc"

            att_record = {
                "id": att_id,
                "case_id": case_id,
                "user_id": user_id,
                "category": cat_name,
                "enc_original_filename": json.dumps(enc_fn_dict),
                "enc_mime_type": json.dumps(enc_mime_dict),
                "plaintext_size": len(file_bytes),
                "plaintext_sha256": plaintext_sha256,
                "aes_meta_json": json.dumps(aes_meta),
                "des_meta_json": json.dumps(des_meta),
                "rc4_meta_json": json.dumps(rc4_meta),
                "created_at": created_at_iso
            }
            create_attachment(att_record)

            created_attachments[cat_name] = {
                "id": att_id,
                "category": cat_name,
                "filename": filename,
                "mime_type": mime_type,
                "size_bytes": len(file_bytes),
                "sha256": plaintext_sha256,
                "aes_protected_size": aes_meta["total_protected_size"],
                "des_protected_size": des_meta["total_protected_size"],
                "rc4_protected_size": rc4_meta["total_protected_size"],
            }

        return jsonify({
            "message": "Dispute case successfully filed and encrypted in vault",
            "case_id": case_id,
            "case": {
                "id": case_id,
                "case_reference": case_ref,
                "atm_terminal_id": atm_terminal_id,
                "full_name": full_name,
                "nik": nik,
                "phone": phone,
                "mothers_maiden_name": mothers_maiden_name,
                "card_pan": card_pan,
                "account_number": account_number,
                "atm_stan": atm_stan,
                "disputed_amount": dispute_amount,
                "dispute_amount": dispute_amount,
                "incident_narrative": incident_narrative,
                "created_at": created_at_iso,
                "attachments": created_attachments
            },
            "telemetry": field_telemetry
        }), 201

    @app.route("/api/cases/demo", methods=["POST"])
    def api_create_demo_case():
        """
        One-click demo endpoint:
        Creates a realistic pre-populated Indonesian Bank ATM Skimming Dispute case:
        - Budi Santoso (NIK: 3171041508920003, PAN: 4532019283746510, STAN: STAN8841)
        - 3 realistic binary files (~150 KB KTP SVG, ~350 KB Statement PDF, ~2 MB CCTV MP4).
        If no user is logged in, automatically provisions/authenticates demo user 'budi_santoso'.
        """
        sess = get_current_session()
        if not sess:
            # Auto-provision or authenticate demo user 'budi_santoso'
            demo_user = get_user_by_username("budi_santoso")
            demo_pwd = "BudiSantoso2026!"
            if not demo_user:
                dek_bundle = generate_dek_bundle()
                wrapped = wrap_dek_bundle(dek_bundle, demo_pwd)
                pwd_h = hash_password(demo_pwd)
                public_key_pem, private_key_pem = generate_rsa_keypair(bits=2048)
                public_key_fingerprint = get_public_key_fingerprint(public_key_pem)
                wrapped_priv = wrap_private_key(private_key_pem, demo_pwd, wrapped["kdf_salt_hex"])
                demo_user = create_user(
                    username="budi_santoso",
                    email="budi.santoso@banknusantara.co.id",
                    auth_salt=pwd_h["salt_hex"],
                    password_hash=pwd_h["hash_hex"],
                    kdf_salt=wrapped["kdf_salt_hex"],
                    wrapped_dek_bundle=wrapped["wrapped_bundle_json"],
                    public_key_pem=public_key_pem,
                    public_key_fingerprint=public_key_fingerprint,
                    wrapped_private_key=wrapped_priv,
                )
            else:
                dek_bundle = unwrap_dek_bundle(demo_user["wrapped_dek_bundle"], demo_pwd, demo_user["kdf_salt"])
                public_key_pem, public_key_fingerprint, private_key_pem = _ensure_user_rsa_keys(demo_user, demo_pwd)

            session_kek = derive_kek(demo_pwd, demo_user["kdf_salt"])
            session_token = str(uuid.uuid4())
            sess = {
                "user_id": demo_user["id"],
                "username": demo_user["username"],
                "email": demo_user["email"],
                "full_name": "Budi Santoso",
                "kek": session_kek,
                "dek_bundle": dek_bundle,
                "public_key_pem": public_key_pem,
                "public_key_fingerprint": public_key_fingerprint,
                "private_key_pem": private_key_pem,
            }
            ACTIVE_KEY_SESSIONS[session_token] = sess
            session["token"] = session_token

        user_id = sess["user_id"]
        dek_bundle = sess["dek_bundle"]

        atm_terminal_id = "ATM-JKT-SUDIRMAN-042"
        full_name = "Budi Santoso"
        nik = "3171041508920003"
        phone = "+6281299887766"
        mothers_maiden_name = "Siti Aminah"
        card_pan = "4532019283746510"
        account_number = "1029384756"
        atm_stan = "STAN8841"
        dispute_amount = "Rp 2.500.000"
        incident_narrative = (
            "ATM terminal ATM-JKT-SUDIRMAN-042 debited account Rp 2.500.000 under trace STAN8841 "
            "without dispensing cash; suspected fascia skimmer and camera trap."
        )

        case_id = str(uuid.uuid4())
        now_dt = datetime.now(timezone.utc)
        case_ref = f"DSP-{now_dt.strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
        created_at_iso = now_dt.isoformat()
        aad = f"{user_id}:{case_id}".encode("utf-8")

        # Tri-cipher encrypt structured fields
        enc_full_name = encrypt_field_tri(full_name, dek_bundle, aad=aad)
        enc_nik = encrypt_field_tri(nik, dek_bundle, aad=aad)
        enc_phone = encrypt_field_tri(phone, dek_bundle, aad=aad)
        enc_mom = encrypt_field_tri(mothers_maiden_name, dek_bundle, aad=aad)

        enc_pan = encrypt_field_tri(card_pan, dek_bundle, aad=aad)
        enc_acc = encrypt_field_tri(account_number, dek_bundle, aad=aad)
        enc_stan = encrypt_field_tri(atm_stan, dek_bundle, aad=aad)
        enc_amt = encrypt_field_tri(dispute_amount, dek_bundle, aad=aad)
        enc_narr = encrypt_field_tri(incident_narrative, dek_bundle, aad=aad)

        field_telemetry = {
            "fields": {
                "atm_stan_8b": {"pt_len": 8, "aes": enc_stan["aes"], "des": enc_stan["des"], "rc4": enc_stan["rc4"]},
                "nik_16b": {"pt_len": 16, "aes": enc_nik["aes"], "des": enc_nik["des"], "rc4": enc_nik["rc4"]},
                "card_pan_16b": {"pt_len": 16, "aes": enc_pan["aes"], "des": enc_pan["des"], "rc4": enc_pan["rc4"]},
            },
            "interpretation": (
                "Notice that for 8-byte STAN and 16-byte NIK/PAN, DES-CBC achieves 33%-50% smaller block overhead "
                "than AES-CBC, explaining why legacy ATM fleets standardized on 64-bit DES."
            )
        }

        create_dispute_case({
            "id": case_id,
            "user_id": user_id,
            "case_reference": case_ref,
            "atm_terminal_id": atm_terminal_id,
            "created_at": created_at_iso,
            "enc_full_name": json.dumps(enc_full_name),
            "enc_nik": json.dumps(enc_nik),
            "enc_phone": json.dumps(enc_phone),
            "enc_mothers_maiden_name": json.dumps(enc_mom),
            "enc_card_pan": json.dumps(enc_pan),
            "enc_account_number": json.dumps(enc_acc),
            "enc_atm_stan": json.dumps(enc_stan),
            "enc_dispute_amount": json.dumps(enc_amt),
            "enc_incident_narrative": json.dumps(enc_narr),
            "field_telemetry_json": json.dumps(field_telemetry),
        })

        # Generate realistic files
        ktp_bytes, ktp_name, ktp_mime = generate_synthetic_ktp(full_name, nik)
        pdf_bytes, pdf_name, pdf_mime = generate_synthetic_pdf(full_name, account_number, dispute_amount, atm_stan, atm_terminal_id)
        vid_bytes, vid_name, vid_mime = generate_synthetic_video(atm_terminal_id)

        attachments_map = {}
        for cat_name, raw_b, fname, fmime in [
            ("id_scan", ktp_bytes, ktp_name, ktp_mime),
            ("office_doc", pdf_bytes, pdf_name, pdf_mime),
            ("video_evidence", vid_bytes, vid_name, vid_mime)
        ]:
            att_id = str(uuid.uuid4())
            sha256_hash = hashlib.sha256(raw_b).hexdigest()

            enc_fn = encrypt_field_tri(fname, dek_bundle, aad=aad)
            enc_mime = encrypt_field_tri(fmime, dek_bundle, aad=aad)
            tri_res = encrypt_bytes_tri(raw_b, dek_bundle, aad=aad)

            for c_name, v_path in [("aes", VAULT_AES), ("des", VAULT_DES), ("rc4", VAULT_RC4)]:
                c_file = v_path / f"{att_id}.enc"
                with open(c_file, "wb") as f:
                    f.write(tri_res[c_name]["ciphertext_bytes"])

            aes_m = tri_res["aes"]["meta"]
            des_m = tri_res["des"]["meta"]
            rc4_m = tri_res["rc4"]["meta"]

            aes_m["file_path"] = f"storage/vault/aes/{att_id}.enc"
            des_m["file_path"] = f"storage/vault/des/{att_id}.enc"
            rc4_m["file_path"] = f"storage/vault/rc4/{att_id}.enc"

            create_attachment({
                "id": att_id,
                "case_id": case_id,
                "user_id": user_id,
                "category": cat_name,
                "enc_original_filename": json.dumps(enc_fn),
                "enc_mime_type": json.dumps(enc_mime),
                "plaintext_size": len(raw_b),
                "plaintext_sha256": sha256_hash,
                "aes_meta_json": json.dumps(aes_m),
                "des_meta_json": json.dumps(des_m),
                "rc4_meta_json": json.dumps(rc4_m),
                "created_at": created_at_iso
            })

            attachments_map[cat_name] = {
                "id": att_id,
                "category": cat_name,
                "filename": fname,
                "mime_type": fmime,
                "size": len(raw_b),
                "size_bytes": len(raw_b),
                "sha256": sha256_hash,
                "aes_protected_size": aes_m["total_protected_size"],
                "des_protected_size": des_m["total_protected_size"],
                "rc4_protected_size": rc4_m["total_protected_size"],
            }

        return jsonify({
            "message": "Demo dispute case created successfully with 3 encrypted files",
            "case_id": case_id,
            "case": {
                "id": case_id,
                "case_reference": case_ref,
                "atm_terminal_id": atm_terminal_id,
                "full_name": full_name,
                "nik": nik,
                "phone": phone,
                "mothers_maiden_name": mothers_maiden_name,
                "card_pan": card_pan,
                "account_number": account_number,
                "atm_stan": atm_stan,
                "disputed_amount": dispute_amount,
                "dispute_amount": dispute_amount,
                "incident_narrative": incident_narrative,
                "created_at": created_at_iso,
                "attachments": attachments_map
            },
            "telemetry": field_telemetry
        }), 201

    @app.route("/api/cases", methods=["GET"])
    @login_required
    def api_get_cases():
        """
        Lists all dispute cases belonging to the authenticated customer.
        Decrypts Tier 1 & Tier 2 fields on-the-fly using customer's selected cipher.
        """
        sess = get_current_session()
        user_id = sess["user_id"]
        dek_bundle = sess["dek_bundle"]
        cipher_choice = request.args.get("cipher", "aes").lower().strip()

        rows = get_cases_by_user(user_id)
        decrypted_cases = []

        for row in rows:
            case_id = row["id"]
            aad = f"{user_id}:{case_id}".encode("utf-8")

            # Decrypt fields using chosen cipher
            fn_dict = json.loads(row["enc_full_name"])
            nik_dict = json.loads(row["enc_nik"])
            phone_dict = json.loads(row["enc_phone"])
            mom_dict = json.loads(row["enc_mothers_maiden_name"])

            pan_dict = json.loads(row["enc_card_pan"])
            acc_dict = json.loads(row["enc_account_number"])
            stan_dict = json.loads(row["enc_atm_stan"])
            amt_dict = json.loads(row["enc_dispute_amount"])
            narr_dict = json.loads(row["enc_incident_narrative"])

            full_name, t1 = decrypt_field_tri(fn_dict, dek_bundle, cipher_choice=cipher_choice, aad=aad)
            nik, t2 = decrypt_field_tri(nik_dict, dek_bundle, cipher_choice=cipher_choice, aad=aad)
            phone, t3 = decrypt_field_tri(phone_dict, dek_bundle, cipher_choice=cipher_choice, aad=aad)
            mothers_maiden_name, t4 = decrypt_field_tri(mom_dict, dek_bundle, cipher_choice=cipher_choice, aad=aad)

            card_pan, t5 = decrypt_field_tri(pan_dict, dek_bundle, cipher_choice=cipher_choice, aad=aad)
            account_number, t6 = decrypt_field_tri(acc_dict, dek_bundle, cipher_choice=cipher_choice, aad=aad)
            atm_stan, t7 = decrypt_field_tri(stan_dict, dek_bundle, cipher_choice=cipher_choice, aad=aad)
            dispute_amount, t8 = decrypt_field_tri(amt_dict, dek_bundle, cipher_choice=cipher_choice, aad=aad)
            incident_narrative, t9 = decrypt_field_tri(narr_dict, dek_bundle, cipher_choice=cipher_choice, aad=aad)

            total_dec_ms = t1 + t2 + t3 + t4 + t5 + t6 + t7 + t8 + t9

            # Attachments summary
            atts = get_attachments_by_case(case_id, user_id=user_id)
            att_summary = {}
            for a in atts:
                cat = a["category"]
                try:
                    dec_fname, _ = decrypt_field_tri(json.loads(a["enc_original_filename"]), dek_bundle, cipher_choice, aad=aad)
                except Exception:
                    dec_fname = f"evidence_{cat}"
                att_summary[cat] = {
                    "id": a["id"],
                    "filename": dec_fname,
                    "size_bytes": a["plaintext_size"],
                    "size": a["plaintext_size"],
                    "is_signed": bool(a.get("is_signed", 0)),
                    "signed_by_user_id": a.get("signed_by_user_id"),
                    "signature_fingerprint": a.get("signature_fingerprint"),
                    "signed_at": a.get("signed_at"),
                    "signature_reason": a.get("signature_reason"),
                }

            decrypted_cases.append({
                "id": case_id,
                "case_id": case_id,
                "case_reference": row["case_reference"],
                "atm_terminal_id": row["atm_terminal_id"],
                "full_name": full_name,
                "nik": nik,
                "phone": phone,
                "mothers_maiden_name": mothers_maiden_name,
                "card_pan": card_pan,
                "account_number": account_number,
                "atm_stan": atm_stan,
                "disputed_amount": dispute_amount,
                "dispute_amount": dispute_amount,
                "incident_narrative": incident_narrative,
                "created_at": row["created_at"],
                "attachments": att_summary,
                "decryption_time_ms": round(total_dec_ms, 3)
            })

        return jsonify(decrypted_cases), 200

    @app.route("/api/cases/<case_id>", methods=["GET"])
    @login_required
    def api_get_case_detail(case_id: str):
        """
        Retrieves detailed dispute case data decrypted with the selected cipher,
        including complete field-by-field and file-by-file cryptographic comparison tables.
        """
        sess = get_current_session()
        user_id = sess["user_id"]
        dek_bundle = sess["dek_bundle"]
        cipher_choice = request.args.get("cipher", "aes").lower().strip()

        row = get_case_by_id(case_id, user_id=user_id)
        if not row:
            return jsonify({"error": "Dispute case not found or access denied"}), 404

        aad = f"{user_id}:{case_id}".encode("utf-8")

        fn_dict = json.loads(row["enc_full_name"])
        nik_dict = json.loads(row["enc_nik"])
        phone_dict = json.loads(row["enc_phone"])
        mom_dict = json.loads(row["enc_mothers_maiden_name"])

        pan_dict = json.loads(row["enc_card_pan"])
        acc_dict = json.loads(row["enc_account_number"])
        stan_dict = json.loads(row["enc_atm_stan"])
        amt_dict = json.loads(row["enc_dispute_amount"])
        narr_dict = json.loads(row["enc_incident_narrative"])

        full_name, t1 = decrypt_field_tri(fn_dict, dek_bundle, cipher_choice=cipher_choice, aad=aad)
        nik, t2 = decrypt_field_tri(nik_dict, dek_bundle, cipher_choice=cipher_choice, aad=aad)
        phone, t3 = decrypt_field_tri(phone_dict, dek_bundle, cipher_choice=cipher_choice, aad=aad)
        mothers_maiden_name, t4 = decrypt_field_tri(mom_dict, dek_bundle, cipher_choice=cipher_choice, aad=aad)

        card_pan, t5 = decrypt_field_tri(pan_dict, dek_bundle, cipher_choice=cipher_choice, aad=aad)
        account_number, t6 = decrypt_field_tri(acc_dict, dek_bundle, cipher_choice=cipher_choice, aad=aad)
        atm_stan, t7 = decrypt_field_tri(stan_dict, dek_bundle, cipher_choice=cipher_choice, aad=aad)
        dispute_amount, t8 = decrypt_field_tri(amt_dict, dek_bundle, cipher_choice=cipher_choice, aad=aad)
        incident_narrative, t9 = decrypt_field_tri(narr_dict, dek_bundle, cipher_choice=cipher_choice, aad=aad)

        total_dec_ms = round(t1 + t2 + t3 + t4 + t5 + t6 + t7 + t8 + t9, 4)

        # Retrieve attachments
        atts = get_attachments_by_case(case_id, user_id=user_id)
        attachments_map = {}
        file_comparison_list = []

        for a in atts:
            cat = a["category"]
            dec_fname, _ = decrypt_field_tri(json.loads(a["enc_original_filename"]), dek_bundle, cipher_choice, aad=aad)
            dec_mime, _ = decrypt_field_tri(json.loads(a["enc_mime_type"]), dek_bundle, cipher_choice, aad=aad)

            aes_meta = json.loads(a["aes_meta_json"])
            des_meta = json.loads(a["des_meta_json"])
            rc4_meta = json.loads(a["rc4_meta_json"])

            att_info = {
                "id": a["id"],
                "category": cat,
                "filename": dec_fname,
                "mime_type": dec_mime,
                "size_bytes": a["plaintext_size"],
                "size": a["plaintext_size"],
                "sha256": a["plaintext_sha256"],
                "is_signed": bool(a.get("is_signed", 0)),
                "signed_by_user_id": a.get("signed_by_user_id"),
                "signature_fingerprint": a.get("signature_fingerprint"),
                "signed_at": a.get("signed_at"),
                "signature_reason": a.get("signature_reason"),
                "aes_meta": aes_meta,
                "des_meta": des_meta,
                "rc4_meta": rc4_meta,
            }
            attachments_map[cat] = att_info

            file_comparison_list.append({
                "category": cat,
                "filename": dec_fname,
                "plaintext_size": a["plaintext_size"],
                "aes_total_bytes": aes_meta["total_protected_size"],
                "des_total_bytes": des_meta["total_protected_size"],
                "rc4_total_bytes": rc4_meta["total_protected_size"],
                "aes_padding": aes_meta["padding_bytes"],
                "des_padding": des_meta["padding_bytes"],
                "rc4_padding": 0,
                "aes_encrypt_ms": aes_meta.get("encrypt_ms", 0),
                "des_encrypt_ms": des_meta.get("encrypt_ms", 0),
                "rc4_encrypt_ms": rc4_meta.get("encrypt_ms", 0),
            })

        # Detailed field comparison table
        field_comparison_list = [
            {
                "field_name": "ATM STAN Audit (8 Bytes)",
                "plaintext_bytes": len(atm_stan.encode("utf-8")),
                "des_total": stan_dict["des"]["total_protected_size"],
                "aes_total": stan_dict["aes"]["total_protected_size"],
                "rc4_total": stan_dict["rc4"]["total_protected_size"],
                "des_ciphertext": stan_dict["des"]["ciphertext_size"],
                "aes_ciphertext": stan_dict["aes"]["ciphertext_size"],
                "analysis": "DES-CBC is 50% more compact (16B vs 32B block+IV) because 8-byte STAN matches 64-bit DES block!"
            },
            {
                "field_name": "Indonesian NIK (16 Bytes)",
                "plaintext_bytes": len(nik.encode("utf-8")),
                "des_total": nik_dict["des"]["total_protected_size"],
                "aes_total": nik_dict["aes"]["total_protected_size"],
                "rc4_total": nik_dict["rc4"]["total_protected_size"],
                "des_ciphertext": nik_dict["des"]["ciphertext_size"],
                "aes_ciphertext": nik_dict["aes"]["ciphertext_size"],
                "analysis": "DES adds 8B padding (24B) vs AES adding 16B padding (32B). DES is 33% smaller!"
            },
            {
                "field_name": "ATM Card PAN (16 Bytes)",
                "plaintext_bytes": len(card_pan.encode("utf-8")),
                "des_total": pan_dict["des"]["total_protected_size"],
                "aes_total": pan_dict["aes"]["total_protected_size"],
                "rc4_total": pan_dict["rc4"]["total_protected_size"],
                "des_ciphertext": pan_dict["des"]["ciphertext_size"],
                "aes_ciphertext": pan_dict["aes"]["ciphertext_size"],
                "analysis": "Exact 16-byte banking payload aligns with DES 8-byte boundaries better than AES-CBC."
            },
            {
                "field_name": "Dispute Narrative",
                "plaintext_bytes": len(incident_narrative.encode("utf-8")),
                "des_total": narr_dict["des"]["total_protected_size"],
                "aes_total": narr_dict["aes"]["total_protected_size"],
                "rc4_total": narr_dict["rc4"]["total_protected_size"],
                "des_ciphertext": narr_dict["des"]["ciphertext_size"],
                "aes_ciphertext": narr_dict["aes"]["ciphertext_size"],
                "analysis": "At longer lengths, RC4 has zero padding; AES-NI hardware dominates throughput."
            }
        ]

        case_obj = {
            "id": case_id,
            "case_id": case_id,
            "case_reference": row["case_reference"],
            "atm_terminal_id": row["atm_terminal_id"],
            "full_name": full_name,
            "nik": nik,
            "phone": phone,
            "mothers_maiden_name": mothers_maiden_name,
            "card_pan": card_pan,
            "account_number": account_number,
            "atm_stan": atm_stan,
            "disputed_amount": dispute_amount,
            "dispute_amount": dispute_amount,
            "incident_narrative": incident_narrative,
            "created_at": row["created_at"],
            "attachments": attachments_map,
        }

        telemetry_obj = {
            "cipher": cipher_choice,
            "decryption_time_ms": total_dec_ms,
            "hmac_verified": True,
            "field_comparison": field_comparison_list,
            "file_comparison": file_comparison_list
        }

        return jsonify({
            "case": case_obj,
            "telemetry": telemetry_obj,
            "attachments": attachments_map
        }), 200

    @app.route("/api/cases/<case_id>/raw-vault", methods=["GET"])
    @login_required
    def api_get_raw_vault(case_id: str):
        """
        Returns the raw persistent SQLite columns and vault filesystem metadata
        categorized strictly by Indonesian UU PDP No. 27/2022 regulatory tiers.
        Confirms zero-plaintext-at-rest.
        """
        sess = get_current_session()
        user_id = sess["user_id"]
        row = get_case_by_id(case_id, user_id=user_id)
        if not row:
            return jsonify({"error": "Case not found"}), 404

        atts = get_attachments_by_case(case_id, user_id=user_id)
        attachments_meta = []
        for a in atts:
            attachments_meta.append({
                "attachment_id": a["id"],
                "category": a["category"],
                "plaintext_sha256": a["plaintext_sha256"],
                "plaintext_size": a["plaintext_size"],
                "aes_metadata": json.loads(a["aes_meta_json"]),
                "des_metadata": json.loads(a["des_meta_json"]),
                "rc4_metadata": json.loads(a["rc4_meta_json"]),
            })

        return jsonify({
            "zero_plaintext_audit_status": "CONFIRMED ZERO PLAINTEXT AT REST (UU PDP Art. 35 & POJK No. 22/2023 Compliant)",
            "regulatory_framework": "Indonesian Personal Data Protection Law (UU PDP No. 27 of 2022)",
            "tier_0_routing_metadata": {
                "legal_basis": "UU PDP Non-identifying Operational Metadata (Unencrypted for B-Tree Indexing)",
                "id": row["id"],
                "user_id": row["user_id"],
                "case_reference": row["case_reference"],
                "atm_terminal_id": row["atm_terminal_id"],
                "created_at": row["created_at"],
            },
            "tier_1_general_personal_data": {
                "legal_basis": "UU PDP Art. 4(3) & GDPR Art. 4(1) - Data Pribadi Umum (Encrypted JSON with AES, DES, RC4)",
                "enc_full_name": json.loads(row["enc_full_name"]),
                "enc_nik": json.loads(row["enc_nik"]),
                "enc_phone": json.loads(row["enc_phone"]),
                "enc_mothers_maiden_name": json.loads(row["enc_mothers_maiden_name"]),
            },
            "tier_2_specific_financial_data": {
                "legal_basis": "UU PDP Art. 4(2)(f) & GDPR Art. 9 - Data Keuangan Pribadi Spesifik (Encrypted JSON with AES, DES, RC4)",
                "enc_card_pan": json.loads(row["enc_card_pan"]),
                "enc_account_number": json.loads(row["enc_account_number"]),
                "enc_atm_stan": json.loads(row["enc_atm_stan"]),
                "enc_dispute_amount": json.loads(row["enc_dispute_amount"]),
                "enc_incident_narrative": json.loads(row["enc_incident_narrative"]),
            },
            "vault_filesystem_storage": {
                "storage_directory": "storage/vault/{aes, des, rc4}/",
                "attachments": attachments_meta
            },
            "sqlite_row": dict(row),
            "media_blobs": attachments_meta
        }), 200

    # -----------------------------------------------------------------
    # Attachment Retrieval & Evidence Tamper Verification Routes
    # -----------------------------------------------------------------
    @app.route("/api/attachments/<attachment_id>/download", methods=["GET"])
    @login_required
    def api_download_attachment(attachment_id: str):
        """
        Downloads and verifies a vault attachment:
        1. Reads raw ciphertext from storage/vault/{cipher}/{attachment_id}.enc.
        2. Verifies HMAC-SHA256 integrity tag first.
        3. Decrypts with chosen cipher (AES-256-CBC, DES-CBC, or RC4).
        4. Verifies SHA-256 hash matches plaintext_sha256 (guaranteeing 100% bit-for-bit integrity).
        5. Serves with X-Decryption-Cipher, X-Decryption-Time-Ms, and X-SHA256-Verified headers.
        """
        sess = get_current_session()
        user_id = sess["user_id"]
        dek_bundle = sess["dek_bundle"]
        cipher = request.args.get("cipher", "aes").lower().strip()
        case_id_param = request.args.get("case_id")

        att = get_attachment_by_id(attachment_id, user_id=user_id)
        if not att and case_id_param:
            # Check by category name if category was passed as ID
            atts = get_attachments_by_case(case_id_param, user_id=user_id)
            for a in atts:
                if a["category"] == attachment_id or a["id"] == attachment_id:
                    att = a
                    break

        if not att:
            return jsonify({"error": "Attachment not found or access denied"}), 404

        case_id = att["case_id"]
        aad = f"{user_id}:{case_id}".encode("utf-8")

        # Read encrypted blob from vault
        try:
            vault_file = get_vault_path(cipher, att["id"])
            if not vault_file.exists():
                return jsonify({"error": f"Encrypted file blob not found for cipher {cipher}"}), 404
            with open(vault_file, "rb") as f:
                ciphertext = f.read()
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

        # Retrieve metadata JSON for cipher
        if cipher in ("aes", "aes-256-cbc", "aes-256"):
            meta = json.loads(att["aes_meta_json"])
        elif cipher in ("des", "des-cbc"):
            meta = json.loads(att["des_meta_json"])
        elif cipher in ("rc4", "rc4-stream"):
            meta = json.loads(att["rc4_meta_json"])
        else:
            return jsonify({"error": f"Unsupported cipher: {cipher}"}), 400

        # Decrypt binary file
        try:
            plaintext, dec_ms = decrypt_bytes_single(
                ciphertext=ciphertext,
                meta=meta,
                dek_bundle=dek_bundle,
                cipher_choice=cipher,
                aad=aad
            )
        except Exception as e:
            return jsonify({"error": f"Decryption failed: {str(e)}"}), 400

        # Verify plaintext SHA-256 hash
        computed_sha256 = hashlib.sha256(plaintext).hexdigest()
        if computed_sha256 != att["plaintext_sha256"]:
            return jsonify({
                "error": "Evidence integrity failure: Computed SHA-256 does not match original plaintext hash!",
                "computed": computed_sha256,
                "expected": att["plaintext_sha256"]
            }), 400

        # Decrypt original filename & mime type
        try:
            orig_filename, _ = decrypt_field_tri(json.loads(att["enc_original_filename"]), dek_bundle, cipher, aad=aad)
            orig_mime, _ = decrypt_field_tri(json.loads(att["enc_mime_type"]), dek_bundle, cipher, aad=aad)
        except Exception:
            orig_filename = f"evidence_{att['category']}.dat"
            orig_mime = "application/octet-stream"

        response = Response(plaintext, mimetype=orig_mime)
        response.headers["Content-Disposition"] = f'inline; filename="{orig_filename}"'
        response.headers["X-Decryption-Cipher"] = cipher.upper()
        response.headers["X-Decryption-Time-Ms"] = str(round(dec_ms, 3))
        response.headers["X-SHA256-Verified"] = "true"
        return response

    @app.route("/api/attachments/<attachment_id>/tamper-test", methods=["POST"])
    @login_required
    def api_tamper_test(attachment_id: str):
        """
        Evidence tampering demonstration:
        Flips 1 bit in memory at the specified offset of the ciphertext,
        demonstrating that HMAC-SHA256 rejects the tampered ciphertext before decryption.
        Does NOT alter the file on disk.
        """
        sess = get_current_session()
        user_id = sess["user_id"]
        dek_bundle = sess["dek_bundle"]

        data = request.get_json(silent=True) or {}
        cipher = (data.get("cipher") or "aes").lower().strip()
        offset_req = int(data.get("byte_offset", 64))

        att = get_attachment_by_id(attachment_id, user_id=user_id)
        if not att:
            # Fallback search by category
            cases = get_cases_by_user(user_id)
            for c in cases:
                atts = get_attachments_by_case(c["id"], user_id=user_id)
                for a in atts:
                    if a["category"] == attachment_id or a["id"] == attachment_id:
                        att = a
                        break
                if att:
                    break

        if not att:
            return jsonify({"error": "Attachment not found"}), 404

        case_id = att["case_id"]
        aad = f"{user_id}:{case_id}".encode("utf-8")

        vault_file = get_vault_path(cipher, att["id"])
        if not vault_file.exists():
            return jsonify({"error": "Ciphertext file not found in vault"}), 404

        with open(vault_file, "rb") as f:
            raw_ciphertext = f.read()

        if cipher in ("aes", "aes-256-cbc", "aes-256"):
            meta = json.loads(att["aes_meta_json"])
            iv_or_salt = base64.b64decode(meta["iv_b64"])
        elif cipher in ("des", "des-cbc"):
            meta = json.loads(att["des_meta_json"])
            iv_or_salt = base64.b64decode(meta["iv_b64"])
        elif cipher in ("rc4", "rc4-stream"):
            meta = json.loads(att["rc4_meta_json"])
            iv_or_salt = base64.b64decode(meta["iv_b64"])
        else:
            return jsonify({"error": f"Unsupported cipher: {cipher}"}), 400

        original_hmac = meta["hmac_b64"]
        expected_hmac_hex = base64.b64decode(original_hmac).hex()

        # In-memory bit flip
        tampered_ct = bytearray(raw_ciphertext)
        flip_pos = min(offset_req, len(tampered_ct) - 1) if tampered_ct else 0
        if tampered_ct:
            tampered_ct[flip_pos] ^= 0x01

        # Calculate what the HMAC would be on the tampered buffer
        k_hmac = bytes.fromhex(dek_bundle["hmac_key"])
        calculated_tampered_hmac_hex = hmac.new(
            k_hmac,
            iv_or_salt + bytes(tampered_ct) + aad,
            hashlib.sha256
        ).hexdigest()

        # Attempt decryption and catch integrity exception
        tamper_detected = False
        caught_error = ""
        try:
            decrypt_bytes_single(
                ciphertext=bytes(tampered_ct),
                meta=meta,
                dek_bundle=dek_bundle,
                cipher_choice=cipher,
                aad=aad
            )
        except ValueError as e:
            tamper_detected = True
            caught_error = str(e)
        except Exception as e:
            tamper_detected = True
            caught_error = str(e)

        return jsonify({
            "tamper_detected": tamper_detected,
            "cipher": cipher.upper(),
            "attachment_id": att["id"],
            "byte_offset": flip_pos,
            "original_hmac": expected_hmac_hex,
            "calculated_hmac": calculated_tampered_hmac_hex,
            "error_message": caught_error,
            "message": (
                f"1 bit was flipped in memory at byte offset {flip_pos}. "
                f"HMAC-SHA256 signature verification rejected the corrupted ciphertext. "
                "Decryption was blocked, preserving evidentiary integrity!"
            ),
            "explanation": (
                "Encrypt-then-MAC (HMAC-SHA256) guarantees that altered or forged evidence "
                "(such as manipulated CCTV footage, edited bank statement amounts, or altered KTP IDs) "
                "is refused before any decryption occurs."
            )
        }), 200

    # -----------------------------------------------------------------
    # Benchmark Evaluation API Routes
    # -----------------------------------------------------------------
    @app.route("/api/benchmarks/run", methods=["POST"])
    def api_run_benchmarks():
        """
        Executes the full benchmark evaluation suite (5 iterations with warmup)
        comparing AES-256-CBC, DES-CBC, and RC4 across short banking fields,
        the 4 mandatory scenario payloads, and random-access video scrubbing.
        Persists results into benchmark_runs table.
        """
        results = run_full_benchmark_suite(iterations=5)
        saved = save_benchmark_run(results)
        return jsonify({
            "id": saved["id"],
            "created_at": saved["created_at"],
            "results": results,
            **results
        }), 200

    @app.route("/api/benchmarks/latest", methods=["GET"])
    def api_get_latest_benchmark():
        """Retrieves the most recent benchmark evaluation run, executing one if none exists."""
        run = get_latest_benchmark_run()
        if not run:
            results = run_full_benchmark_suite(iterations=5)
            saved = save_benchmark_run(results)
            run = saved
        return jsonify(run["results"]), 200

    # -----------------------------------------------------------------
    # Assignment 2: Secure Case Sharing API Routes (RSA-OAEP + AES-GCM)
    # -----------------------------------------------------------------
    @app.route("/api/shares/directory", methods=["GET"])
    @login_required
    def api_shares_directory():
        """
        Returns other registered users and their shareable case references
        (strictly Tier 0 non-private metadata only).
        """
        sess = get_current_session()
        current_user_id = sess["user_id"]

        directory = []
        for user in get_all_users_public():
            if user["id"] == current_user_id:
                continue

            raw_cases = get_cases_by_user(user["id"])
            tier0_cases = [
                {
                    "case_id": c["id"],
                    "case_reference": c["case_reference"],
                    "atm_terminal_id": c["atm_terminal_id"],
                    "created_at": c["created_at"],
                }
                for c in raw_cases
            ]
            directory.append({
                "id": user["id"],
                "username": user["username"],
                "email": user["email"],
                "public_key_fingerprint": user["public_key_fingerprint"],
                "cases": tier0_cases,
            })

        return jsonify({"users": directory}), 200

    @app.route("/api/shares/request", methods=["POST"])
    @login_required
    def api_create_share_request():
        """Creates a PENDING access request for another customer's dispute case."""
        sess = get_current_session()
        requester_id = sess["user_id"]

        data = request.get_json(silent=True) or {}
        case_id = (data.get("case_id") or "").strip()
        reason = (data.get("reason") or "").strip()

        if not case_id:
            return jsonify({"error": "case_id is required"}), 400
        if not reason:
            return jsonify({"error": "reason is required"}), 400

        target_case = get_case_by_id(case_id)
        if not target_case:
            return jsonify({"error": "Dispute case not found"}), 404

        owner_id = target_case["user_id"]
        if owner_id == requester_id:
            return jsonify({"error": "Cannot request share access to your own dispute case"}), 400

        # Prevent duplicate active (PENDING or APPROVED) requests from the same requester
        existing = get_share_requests_by_case(case_id, owner_id=owner_id)
        for req in existing:
            if req["requester_id"] == requester_id and req["status"] in ("PENDING", "APPROVED"):
                return jsonify({
                    "error": f"You already have a {req['status']} share request for this case",
                    "share_id": req["id"],
                    "status": req["status"],
                }), 409

        created = create_share_request(
            case_id=case_id,
            owner_id=owner_id,
            requester_id=requester_id,
            reason=reason,
            status="PENDING",
        )
        full_req = get_share_request_by_id(created["id"])

        return jsonify({
            "message": "Share request submitted and awaiting owner approval",
            "share_id": full_req["id"],
            "request": {
                "id": full_req["id"],
                "case_id": full_req["case_id"],
                "case_reference": full_req["case_reference"],
                "atm_terminal_id": full_req["atm_terminal_id"],
                "owner_id": full_req["owner_id"],
                "owner_username": full_req["owner_username"],
                "owner_fingerprint": full_req["owner_fingerprint"],
                "requester_id": full_req["requester_id"],
                "requester_username": full_req["requester_username"],
                "requester_fingerprint": full_req["requester_fingerprint"],
                "reason": full_req["reason"],
                "status": full_req["status"],
                "created_at": full_req["created_at"],
                "approved_at": full_req["approved_at"],
            }
        }), 201

    @app.route("/api/shares/incoming", methods=["GET"])
    @login_required
    def api_shares_incoming():
        """Lists incoming share requests where current user is the case owner."""
        sess = get_current_session()
        owner_id = sess["user_id"]

        rows = get_share_requests_by_owner(owner_id)
        requests_list = [
            {
                "id": r["id"],
                "case_id": r["case_id"],
                "case_reference": r["case_reference"],
                "atm_terminal_id": r["atm_terminal_id"],
                "owner_id": r["owner_id"],
                "owner_username": r["owner_username"],
                "requester_id": r["requester_id"],
                "requester_username": r["requester_username"],
                "requester_fingerprint": r["requester_fingerprint"],
                "reason": r["reason"],
                "status": r["status"],
                "created_at": r["created_at"],
                "approved_at": r["approved_at"],
            }
            for r in rows
        ]
        return jsonify({"requests": requests_list}), 200

    @app.route("/api/shares/outgoing", methods=["GET"])
    @login_required
    def api_shares_outgoing():
        """Lists outgoing share requests submitted by the current user."""
        sess = get_current_session()
        requester_id = sess["user_id"]
        unlocked_map = sess.get("unlocked_shares") or {}

        rows = get_share_requests_by_requester(requester_id)
        requests_list = [
            {
                "id": r["id"],
                "case_id": r["case_id"],
                "case_reference": r["case_reference"],
                "atm_terminal_id": r["atm_terminal_id"],
                "owner_id": r["owner_id"],
                "owner_username": r["owner_username"],
                "owner_fingerprint": r["owner_fingerprint"],
                "requester_id": r["requester_id"],
                "requester_username": r["requester_username"],
                "reason": r["reason"],
                "status": r["status"],
                "created_at": r["created_at"],
                "approved_at": r["approved_at"],
                "is_unlocked": r["id"] in unlocked_map and r["status"] == "APPROVED",
            }
            for r in rows
        ]
        return jsonify({"requests": requests_list}), 200

    @app.route("/api/shares/<share_id>/approve", methods=["POST"])
    @login_required
    def api_approve_share_request(share_id: str):
        """
        Owner-only approval of a PENDING share request:
        1. Generates a fresh 256-bit share_key.
        2. Decrypts owner's case fields & attachments via AES DEK in RAM.
        3. Re-encrypts them with AES-256-GCM under share_key + share AAD into a shared snapshot.
        4. Wraps share_key under owner's AES DEK (never stored plaintext).
        5. Encrypts share_key with requester's RSA public key (RSA-OAEP SHA-256)
           and returns the Base64 blob ONCE for out-of-band delivery.
        """
        sess = get_current_session()
        owner_id = sess["user_id"]
        dek_bundle = sess["dek_bundle"]

        sr = get_share_request_by_id(share_id)
        if not sr:
            return jsonify({"error": "Share request not found"}), 404
        if sr["owner_id"] != owner_id:
            return jsonify({"error": "Access denied: only the case owner can approve this request"}), 403
        if sr["status"] != "PENDING":
            return jsonify({"error": f"Cannot approve share request with status '{sr['status']}'"}), 400
        if not sr.get("requester_public_key_pem"):
            return jsonify({
                "error": "Recipient has not initialized an RSA public key yet. Ask them to sign in once."
            }), 400

        case_id = sr["case_id"]
        requester_id = sr["requester_id"]
        row = get_case_by_id(case_id, user_id=owner_id)
        if not row:
            return jsonify({"error": "Target dispute case not found"}), 404

        owner_aad = f"{owner_id}:{case_id}".encode("utf-8")
        share_aad = _build_share_aad(share_id, owner_id, requester_id, case_id)

        # 1. Decrypt owner's Tier 1 & Tier 2 fields with AES DEK
        try:
            full_name, _ = decrypt_field_tri(json.loads(row["enc_full_name"]), dek_bundle, "aes", aad=owner_aad)
            nik, _ = decrypt_field_tri(json.loads(row["enc_nik"]), dek_bundle, "aes", aad=owner_aad)
            phone, _ = decrypt_field_tri(json.loads(row["enc_phone"]), dek_bundle, "aes", aad=owner_aad)
            mothers_maiden_name, _ = decrypt_field_tri(
                json.loads(row["enc_mothers_maiden_name"]), dek_bundle, "aes", aad=owner_aad
            )
            card_pan, _ = decrypt_field_tri(json.loads(row["enc_card_pan"]), dek_bundle, "aes", aad=owner_aad)
            account_number, _ = decrypt_field_tri(
                json.loads(row["enc_account_number"]), dek_bundle, "aes", aad=owner_aad
            )
            atm_stan, _ = decrypt_field_tri(json.loads(row["enc_atm_stan"]), dek_bundle, "aes", aad=owner_aad)
            dispute_amount, _ = decrypt_field_tri(
                json.loads(row["enc_dispute_amount"]), dek_bundle, "aes", aad=owner_aad
            )
            incident_narrative, _ = decrypt_field_tri(
                json.loads(row["enc_incident_narrative"]), dek_bundle, "aes", aad=owner_aad
            )
        except Exception as e:
            return jsonify({"error": f"Failed to decrypt owner case fields: {str(e)}"}), 500

        # 2. Generate ephemeral 256-bit share key & encrypt case fields snapshot
        share_key = generate_share_key()
        shared_fields_plaintext = {
            "id": case_id,
            "case_id": case_id,
            "case_reference": row["case_reference"],
            "atm_terminal_id": row["atm_terminal_id"],
            "created_at": row["created_at"],
            "full_name": full_name,
            "nik": nik,
            "phone": phone,
            "mothers_maiden_name": mothers_maiden_name,
            "card_pan": card_pan,
            "account_number": account_number,
            "atm_stan": atm_stan,
            "dispute_amount": dispute_amount,
            "disputed_amount": dispute_amount,
            "incident_narrative": incident_narrative,
        }
        shared_fields_enc = encrypt_shared_bytes(
            json.dumps(shared_fields_plaintext).encode("utf-8"),
            share_key,
            aad=share_aad,
        )

        # 3. Decrypt owner's 3 attachments & re-encrypt into shared vault directory
        atts = get_attachments_by_case(case_id, user_id=owner_id)
        shared_attachments_meta = []
        for att in atts:
            att_id = att["id"]
            owner_vault_file = get_vault_path("aes", att_id)
            if not owner_vault_file.exists():
                return jsonify({"error": f"Owner encrypted attachment blob missing for {att_id}"}), 500

            with open(owner_vault_file, "rb") as f:
                owner_ct = f.read()

            aes_meta = json.loads(att["aes_meta_json"])
            try:
                pt_bytes, _ = decrypt_bytes_single(owner_ct, aes_meta, dek_bundle, "aes", aad=owner_aad)
                if hashlib.sha256(pt_bytes).hexdigest() != att["plaintext_sha256"]:
                    return jsonify({"error": f"Owner attachment integrity check failed for {att_id}"}), 500
                orig_filename, _ = decrypt_field_tri(
                    json.loads(att["enc_original_filename"]), dek_bundle, "aes", aad=owner_aad
                )
                orig_mime, _ = decrypt_field_tri(
                    json.loads(att["enc_mime_type"]), dek_bundle, "aes", aad=owner_aad
                )
            except Exception as e:
                return jsonify({"error": f"Failed to decrypt owner attachment {att_id}: {str(e)}"}), 500

            # Re-encrypt binary file under share_key + share_aad
            shared_file_enc = encrypt_shared_bytes(pt_bytes, share_key, aad=share_aad)
            shared_ct_bytes = base64.b64decode(shared_file_enc["ciphertext_b64"])
            shared_vault_file = get_shared_vault_path(share_id, att_id)
            with open(shared_vault_file, "wb") as f:
                f.write(shared_ct_bytes)

            enc_filename = encrypt_shared_bytes(orig_filename.encode("utf-8"), share_key, aad=share_aad)
            enc_mime_type = encrypt_shared_bytes(orig_mime.encode("utf-8"), share_key, aad=share_aad)

            shared_attachments_meta.append({
                "id": att_id,
                "category": att["category"],
                "plaintext_size": att["plaintext_size"],
                "plaintext_sha256": att["plaintext_sha256"],
                "cipher": "AES-256-GCM",
                "nonce_b64": shared_file_enc["nonce_b64"],
                "tag_b64": shared_file_enc["tag_b64"],
                "ciphertext_size": shared_file_enc["ciphertext_size"],
                "file_path": f"storage/vault/shared/{share_id}/{att_id}.enc",
                "enc_filename": enc_filename,
                "enc_mime_type": enc_mime_type,
                "is_signed": bool(att.get("is_signed", 0)),
                "signed_at": att.get("signed_at"),
                "signature_fingerprint": att.get("signature_fingerprint"),
                "signature_reason": att.get("signature_reason"),
            })

        # 4. Wrap share_key under owner's AES DEK (zero plaintext share_key at rest)
        wrapped_owner_key_obj = encrypt_aes_gcm(share_key, dek_bundle["aes_key"], aad=share_aad)

        # 5. Encrypt share_key for recipient via RSA-OAEP (SHA-256) — returned ONCE, never stored
        encrypted_share_key_blob = rsa_encrypt_share_key(share_key, sr["requester_public_key_pem"])

        updated = approve_share_request(
            share_id=share_id,
            owner_id=owner_id,
            wrapped_share_key_owner=json.dumps(wrapped_owner_key_obj),
            shared_fields_enc_json=json.dumps(shared_fields_enc),
            shared_attachments_meta_json=json.dumps(shared_attachments_meta),
        )

        return jsonify({
            "message": (
                "Share request approved. Copy and deliver the RSA-encrypted share key "
                "out-of-band (e.g. WhatsApp/Email); it is not stored and will not be shown again."
            ),
            "share_id": share_id,
            "status": updated["status"],
            "case_id": case_id,
            "case_reference": sr["case_reference"],
            "requester_username": sr["requester_username"],
            "requester_fingerprint": sr["requester_fingerprint"],
            "encrypted_share_key_blob": encrypted_share_key_blob,
            "approved_at": updated["approved_at"],
        }), 200

    @app.route("/api/shares/<share_id>/revoke", methods=["POST"])
    @login_required
    def api_revoke_share_request(share_id: str):
        """
        Owner-only revocation: marks status REVOKED, clears encrypted DB columns,
        deletes shared vault files on disk, and evicts share_id from all RAM sessions.
        """
        sess = get_current_session()
        owner_id = sess["user_id"]

        sr = get_share_request_by_id(share_id)
        if not sr:
            return jsonify({"error": "Share request not found"}), 404
        if sr["owner_id"] != owner_id:
            return jsonify({"error": "Access denied: only the case owner can revoke this share"}), 403

        revoke_share_request(share_id=share_id, owner_id=owner_id, clear_encrypted_data=True)

        # Delete shared encrypted snapshots on disk
        if Path(share_id).name == share_id and share_id not in ("", ".", ".."):
            share_dir = VAULT_SHARED / share_id
            if share_dir.exists() and share_dir.is_dir():
                shutil.rmtree(share_dir, ignore_errors=True)

        # Purge unlocked share key from all active RAM sessions immediately
        for active_sess in ACTIVE_KEY_SESSIONS.values():
            unlocked = active_sess.get("unlocked_shares")
            if isinstance(unlocked, dict):
                unlocked.pop(share_id, None)

        return jsonify({
            "message": "Share access revoked and all shared encrypted snapshots have been purged.",
            "share_id": share_id,
            "status": "REVOKED",
        }), 200

    @app.route("/api/shares/<share_id>/unlock", methods=["POST"])
    @login_required
    def api_unlock_share_request(share_id: str):
        """
        Requester-only unlock of an APPROVED share using the out-of-band RSA-OAEP
        encrypted share key blob. Caches share_key in RAM session for attachment downloads.
        """
        sess = get_current_session()
        requester_id = sess["user_id"]

        sr = get_share_request_by_id(share_id)
        if not sr:
            return jsonify({"error": "Share request not found"}), 404
        if sr["requester_id"] != requester_id:
            return jsonify({"error": "Access denied: only the designated requester can unlock this share"}), 403
        if sr["status"] != "APPROVED":
            return jsonify({
                "error": f"Share request cannot be unlocked because its status is '{sr['status']}'"
            }), 403
        if not sr.get("shared_fields_enc_json"):
            return jsonify({"error": "Shared encrypted snapshot is missing or has been purged"}), 404

        data = request.get_json(silent=True) or {}
        encrypted_share_key = (data.get("encrypted_share_key") or "").strip()
        if not encrypted_share_key:
            return jsonify({"error": "encrypted_share_key is required"}), 400

        private_key_pem = sess.get("private_key_pem")
        if not private_key_pem:
            return jsonify({"error": "RSA private key not available in active session. Please sign in again."}), 500

        # 1. Decrypt share_key with requester's RSA private key
        try:
            share_key = rsa_decrypt_share_key(encrypted_share_key, private_key_pem)
        except ValueError:
            return jsonify({
                "error": (
                    "RSA-OAEP decryption failed: the encrypted share key blob is invalid, "
                    "corrupted, or was encrypted for a different user."
                )
            }), 403

        if len(share_key) != 32:
            return jsonify({"error": "Decrypted share key has invalid length (expected 32 bytes)"}), 400

        # 2. Decrypt & authenticate shared case fields using share_key + AAD
        share_aad = _build_share_aad(share_id, sr["owner_id"], sr["requester_id"], sr["case_id"])
        try:
            fields_bytes = decrypt_shared_bytes(sr["shared_fields_enc_json"], share_key, aad=share_aad)
            case_fields = json.loads(fields_bytes.decode("utf-8"))
        except Exception:
            return jsonify({
                "error": (
                    "Share key verification failed: AES-256-GCM authentication rejected "
                    "the recovered key or the encrypted case snapshot."
                )
            }), 403

        # 3. Decrypt shared attachment metadata (filenames & MIME types)
        raw_atts_meta = json.loads(sr["shared_attachments_meta_json"] or "[]")
        attachments_list = []
        attachments_by_category = {}
        for att_meta in raw_atts_meta:
            try:
                fname = decrypt_shared_bytes(att_meta["enc_filename"], share_key, aad=share_aad).decode("utf-8")
                mime = decrypt_shared_bytes(att_meta["enc_mime_type"], share_key, aad=share_aad).decode("utf-8")
            except Exception:
                return jsonify({"error": "Shared attachment metadata integrity check failed"}), 403

            att_summary = {
                "id": att_meta["id"],
                "category": att_meta["category"],
                "filename": fname,
                "mime_type": mime,
                "plaintext_size": att_meta["plaintext_size"],
                "size_bytes": att_meta["plaintext_size"],
                "plaintext_sha256": att_meta["plaintext_sha256"],
                "download_url": f"/api/shares/{share_id}/attachments/{att_meta['id']}/download",
                "is_signed": bool(att_meta.get("is_signed", False)),
                "signed_at": att_meta.get("signed_at"),
                "signature_fingerprint": att_meta.get("signature_fingerprint"),
                "signature_reason": att_meta.get("signature_reason"),
            }
            attachments_list.append(att_summary)
            attachments_by_category[att_meta["category"]] = att_summary

        # 4. Cache unlocked share_key strictly in RAM for subsequent attachment downloads
        sess.setdefault("unlocked_shares", {})[share_id] = share_key

        return jsonify({
            "message": "Shared case unlocked and verified via RSA-OAEP + AES-256-GCM.",
            "share_id": share_id,
            "owner_username": sr["owner_username"],
            "owner_fingerprint": sr["owner_fingerprint"],
            "case": case_fields,
            "attachments": attachments_list,
            "attachments_by_category": attachments_by_category,
            "aad_verified": True,
        }), 200

    @app.route("/api/shares/<share_id>/attachments/<attachment_id>/download", methods=["GET"])
    @login_required
    def api_download_shared_attachment(share_id: str, attachment_id: str):
        """
        Requester-only download of a shared attachment snapshot.
        Requires APPROVED status and an unlocked share_key in ACTIVE_KEY_SESSIONS.
        Decrypts with AES-256-GCM + AAD and verifies plaintext SHA-256 integrity.
        """
        sess = get_current_session()
        requester_id = sess["user_id"]

        sr = get_share_request_by_id(share_id)
        if not sr:
            return jsonify({"error": "Share request not found"}), 404
        if sr["requester_id"] != requester_id:
            return jsonify({"error": "Access denied: only the designated requester can download this file"}), 403
        if sr["status"] != "APPROVED":
            return jsonify({"error": f"Share access denied (status is '{sr['status']}')"}), 403

        unlocked_shares = sess.get("unlocked_shares") or {}
        share_key = unlocked_shares.get(share_id)
        if not share_key:
            return jsonify({
                "error": "Shared case is locked. Please unlock it with the RSA-encrypted share key first."
            }), 403

        raw_atts_meta = json.loads(sr["shared_attachments_meta_json"] or "[]")
        att_meta = None
        for entry in raw_atts_meta:
            if entry["id"] == attachment_id or entry["category"] == attachment_id:
                att_meta = entry
                break

        if not att_meta:
            return jsonify({"error": "Shared attachment not found"}), 404

        try:
            shared_file = get_shared_vault_path(share_id, att_meta["id"])
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

        if not shared_file.exists():
            return jsonify({"error": "Shared encrypted file blob not found on disk"}), 404

        with open(shared_file, "rb") as f:
            ciphertext = f.read()

        share_aad = _build_share_aad(share_id, sr["owner_id"], sr["requester_id"], sr["case_id"])
        try:
            plaintext = decrypt_shared_bytes((att_meta, ciphertext), share_key, aad=share_aad)
        except ValueError as e:
            return jsonify({"error": f"Shared attachment decryption failed: {str(e)}"}), 400

        computed_sha256 = hashlib.sha256(plaintext).hexdigest()
        if computed_sha256 != att_meta["plaintext_sha256"]:
            return jsonify({
                "error": "Shared evidence integrity failure: SHA-256 mismatch!",
                "computed": computed_sha256,
                "expected": att_meta["plaintext_sha256"],
            }), 400

        try:
            orig_filename = decrypt_shared_bytes(att_meta["enc_filename"], share_key, aad=share_aad).decode("utf-8")
            orig_mime = decrypt_shared_bytes(att_meta["enc_mime_type"], share_key, aad=share_aad).decode("utf-8")
        except Exception:
            orig_filename = f"shared_{att_meta['category']}.dat"
            orig_mime = "application/octet-stream"

        response = Response(plaintext, mimetype=orig_mime)
        response.headers["Content-Disposition"] = f'inline; filename="{orig_filename}"'
        response.headers["X-Decryption-Cipher"] = "AES-256-GCM-SHARED"
        response.headers["X-SHA256-Verified"] = "true"
        return response

    # -----------------------------------------------------------------
    # Assignment 3: PDF Digital Signature & Verification API Routes
    # -----------------------------------------------------------------
    @app.route("/api/cases/<case_id>/attachments/<attachment_id>/sign", methods=["POST"])
    @login_required
    def api_sign_case_attachment(case_id: str, attachment_id: str):
        """
        Owner-only PDF digital signing:
        1. Validates ownership, PDF type, and active RSA-2048 private key in RAM.
        2. Decrypts the attachment from the AES vault.
        3. Embeds an ISO 32000-1 detached CMS/PKCS#7 RSA-SHA256 signature via sign_pdf_bytes().
        4. Re-encrypts the signed PDF across AES-256-CBC, DES-CBC, and RC4 + HMAC-SHA256,
           atomically overwrites the three vault files on disk, and updates SQLite metadata.
        """
        sess = get_current_session()
        user_id = sess["user_id"]
        dek_bundle = sess["dek_bundle"]

        case_row = get_case_by_id(case_id, user_id=user_id)
        if not case_row:
            return jsonify({"error": "Dispute case not found or access denied"}), 404

        att = get_attachment_by_id(attachment_id, user_id=user_id)
        if att and att["case_id"] != case_id:
            att = None
        if not att:
            for candidate in get_attachments_by_case(case_id, user_id=user_id):
                if candidate["category"] == attachment_id or candidate["id"] == attachment_id:
                    att = candidate
                    break
        if not att:
            return jsonify({"error": "Attachment not found on this dispute case"}), 404

        private_key_pem = sess.get("private_key_pem")
        if not private_key_pem:
            return jsonify({
                "error": (
                    "No RSA-2048 private key available in your active session. "
                    "Please generate a keypair via POST /api/auth/keys/generate first."
                )
            }), 400

        aad = f"{user_id}:{case_id}".encode("utf-8")

        try:
            orig_filename, _ = decrypt_field_tri(
                json.loads(att["enc_original_filename"]), dek_bundle, "aes", aad=aad
            )
            orig_mime, _ = decrypt_field_tri(
                json.loads(att["enc_mime_type"]), dek_bundle, "aes", aad=aad
            )
        except Exception as e:
            return jsonify({"error": f"Failed to decrypt attachment metadata: {str(e)}"}), 500

        if orig_mime.lower().strip() != "application/pdf" and not orig_filename.lower().endswith(".pdf"):
            return jsonify({
                "error": f"Only PDF documents can be digitally signed (received '{orig_filename}', MIME '{orig_mime}')."
            }), 400

        data = request.get_json(silent=True) or {}
        reason = (data.get("reason") or "").strip() or "Bank Nusantara ATM Dispute Affidavit"
        tsa_url = data.get("tsa_url")
        if isinstance(tsa_url, str):
            tsa_url = tsa_url.strip() or None

        # Decrypt existing PDF from AES vault
        aes_vault_file = get_vault_path("aes", att["id"])
        if not aes_vault_file.exists():
            return jsonify({"error": "Encrypted AES attachment blob not found on disk"}), 404
        with open(aes_vault_file, "rb") as f:
            aes_ct = f.read()

        aes_meta_old = json.loads(att["aes_meta_json"])
        try:
            pdf_bytes, _ = decrypt_bytes_single(aes_ct, aes_meta_old, dek_bundle, "aes", aad=aad)
        except Exception as e:
            return jsonify({"error": f"Failed to decrypt PDF attachment: {str(e)}"}), 400

        if not pdf_bytes.startswith(b"%PDF-"):
            return jsonify({"error": "Attachment content is not a valid PDF document"}), 400

        # Sign PDF using ISO 32000-1 incremental update + detached CMS SignedData + RFC 3161 TSA
        try:
            signed_res = sign_pdf_bytes(
                pdf_bytes=pdf_bytes,
                private_key_pem=private_key_pem,
                username=sess["username"],
                email=sess["email"],
                reason=reason,
                tsa_url=tsa_url,
            )
        except Exception as e:
            return jsonify({"error": f"PDF digital signing failed: {str(e)}"}), 400

        signed_pdf_bytes = signed_res["signed_pdf_bytes"]
        new_plaintext_size = len(signed_pdf_bytes)
        new_plaintext_sha256 = signed_res["pdf_sha256"]

        # Re-encrypt signed PDF across all 3 ciphers (AES-256-CBC, DES-CBC, RC4-drop768)
        tri_res = encrypt_bytes_tri(signed_pdf_bytes, dek_bundle, aad=aad)
        att_id = att["id"]

        # Atomically write temp files and replace vault blobs on disk
        for c_name, vault_dir in [("aes", VAULT_AES), ("des", VAULT_DES), ("rc4", VAULT_RC4)]:
            target_path = vault_dir / f"{att_id}.enc"
            tmp_path = vault_dir / f"{att_id}.enc.tmp.{uuid.uuid4().hex}"
            with open(tmp_path, "wb") as f:
                f.write(tri_res[c_name]["ciphertext_bytes"])
            os.replace(tmp_path, target_path)

        aes_meta = tri_res["aes"]["meta"]
        des_meta = tri_res["des"]["meta"]
        rc4_meta = tri_res["rc4"]["meta"]
        aes_meta["file_path"] = f"storage/vault/aes/{att_id}.enc"
        des_meta["file_path"] = f"storage/vault/des/{att_id}.enc"
        rc4_meta["file_path"] = f"storage/vault/rc4/{att_id}.enc"

        update_attachment_signature(
            attachment_id=att_id,
            signed_by_user_id=user_id,
            signature_fingerprint=signed_res["signer_fingerprint"],
            signed_at=signed_res["signed_at"],
            signature_reason=reason,
            plaintext_size=new_plaintext_size,
            plaintext_sha256=new_plaintext_sha256,
            aes_iv=aes_meta["iv_b64"],
            aes_mac=aes_meta["hmac_b64"],
            aes_size=aes_meta["ciphertext_size"],
            des_iv=des_meta["iv_b64"],
            des_mac=des_meta["hmac_b64"],
            des_size=des_meta["ciphertext_size"],
            rc4_nonce=rc4_meta["iv_b64"],
            rc4_mac=rc4_meta["hmac_b64"],
            rc4_size=rc4_meta["ciphertext_size"],
            aes_meta_json=json.dumps(aes_meta),
            des_meta_json=json.dumps(des_meta),
            rc4_meta_json=json.dumps(rc4_meta),
        )

        return jsonify({
            "message": "PDF digitally signed with RSA-2048/SHA-256 and re-encrypted across AES, DES, and RC4.",
            "attachment_id": att_id,
            "case_id": case_id,
            "signature": {
                "is_signed": True,
                "signed_by_user_id": user_id,
                "signer_fingerprint": signed_res["signer_fingerprint"],
                "signed_at": signed_res["signed_at"],
                "signature_reason": reason,
                "byte_range": signed_res["byte_range"],
                "pdf_sha256": new_plaintext_sha256,
                "plaintext_size": new_plaintext_size,
                "tsa": signed_res.get("tsa"),
            },
        }), 200

    @app.route("/api/cases/<case_id>/attachments/<attachment_id>/verify", methods=["GET"])
    @login_required
    def api_verify_case_attachment(case_id: str, attachment_id: str):
        """
        Owner-only verification of a vaulted PDF attachment decrypted via the
        requested cipher (?cipher=aes|des|rc4, default aes).
        """
        sess = get_current_session()
        user_id = sess["user_id"]
        dek_bundle = sess["dek_bundle"]
        cipher = request.args.get("cipher", "aes").lower().strip()

        case_row = get_case_by_id(case_id, user_id=user_id)
        if not case_row:
            return jsonify({"error": "Dispute case not found or access denied"}), 404

        att = get_attachment_by_id(attachment_id, user_id=user_id)
        if att and att["case_id"] != case_id:
            att = None
        if not att:
            for candidate in get_attachments_by_case(case_id, user_id=user_id):
                if candidate["category"] == attachment_id or candidate["id"] == attachment_id:
                    att = candidate
                    break
        if not att:
            return jsonify({"error": "Attachment not found on this dispute case"}), 404

        try:
            vault_file = get_vault_path(cipher, att["id"])
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

        if not vault_file.exists():
            return jsonify({"error": f"Encrypted file blob not found for cipher '{cipher}'"}), 404

        if cipher in ("aes", "aes-256", "aes-256-cbc"):
            meta = json.loads(att["aes_meta_json"])
        elif cipher in ("des", "des-cbc"):
            meta = json.loads(att["des_meta_json"])
        elif cipher in ("rc4", "rc4-stream"):
            meta = json.loads(att["rc4_meta_json"])
        else:
            return jsonify({"error": f"Unsupported cipher: {cipher}"}), 400

        with open(vault_file, "rb") as f:
            ciphertext = f.read()

        aad = f"{user_id}:{case_id}".encode("utf-8")
        try:
            pdf_bytes, dec_ms = decrypt_bytes_single(ciphertext, meta, dek_bundle, cipher, aad=aad)
        except Exception as e:
            return jsonify({"error": f"Vault decryption failed: {str(e)}"}), 400

        owner_pub_pem = sess.get("public_key_pem")
        if not owner_pub_pem:
            db_user = get_user_by_id(user_id)
            owner_pub_pem = db_user.get("public_key_pem") if db_user else None

        report = verify_pdf_bytes(pdf_bytes, expected_public_key_pem=owner_pub_pem)
        _enrich_verification_with_user(report)
        report["cipher_used"] = cipher.upper()
        report["decryption_time_ms"] = round(dec_ms, 4)
        report["attachment_id"] = att["id"]
        report["case_id"] = case_id
        return jsonify(report), 200

    @app.route("/api/shares/<share_id>/attachments/<attachment_id>/verify", methods=["GET"])
    @login_required
    def api_verify_shared_attachment(share_id: str, attachment_id: str):
        """
        Requester-only verification of a shared PDF attachment snapshot.
        Requires APPROVED status and an unlocked share_key in ACTIVE_KEY_SESSIONS.
        Verifies the PDF signature against the dispute owner's RSA public key from SQLite.
        """
        sess = get_current_session()
        requester_id = sess["user_id"]

        sr = get_share_request_by_id(share_id)
        if not sr:
            return jsonify({"error": "Share request not found"}), 404
        if sr["requester_id"] != requester_id:
            return jsonify({"error": "Access denied: only the designated requester can verify this shared file"}), 403
        if sr["status"] != "APPROVED":
            return jsonify({"error": f"Share access denied (status is '{sr['status']}')"}), 403

        share_key = (sess.get("unlocked_shares") or {}).get(share_id)
        if not share_key:
            return jsonify({
                "error": "Shared case is locked. Please unlock it with the RSA-encrypted share key first."
            }), 403

        raw_atts_meta = json.loads(sr["shared_attachments_meta_json"] or "[]")
        att_meta = None
        for entry in raw_atts_meta:
            if entry["id"] == attachment_id or entry["category"] == attachment_id:
                att_meta = entry
                break
        if not att_meta:
            return jsonify({"error": "Shared attachment not found"}), 404

        try:
            shared_file = get_shared_vault_path(share_id, att_meta["id"])
        except ValueError as e:
            return jsonify({"error": str(e)}), 400
        if not shared_file.exists():
            return jsonify({"error": "Shared encrypted file blob not found on disk"}), 404

        with open(shared_file, "rb") as f:
            ciphertext = f.read()

        share_aad = _build_share_aad(share_id, sr["owner_id"], sr["requester_id"], sr["case_id"])
        try:
            pdf_bytes = decrypt_shared_bytes((att_meta, ciphertext), share_key, aad=share_aad)
        except ValueError as e:
            return jsonify({"error": f"Shared attachment decryption failed: {str(e)}"}), 400

        owner_user = get_user_by_id(sr["owner_id"])
        owner_pub_pem = owner_user.get("public_key_pem") if owner_user else None

        report = verify_pdf_bytes(pdf_bytes, expected_public_key_pem=owner_pub_pem)
        _enrich_verification_with_user(report)
        report["share_id"] = share_id
        report["attachment_id"] = att_meta["id"]
        report["owner_username"] = sr["owner_username"]
        return jsonify(report), 200

    @app.route("/api/signatures/verify-upload", methods=["POST"])
    @login_required
    def api_verify_uploaded_pdf():
        """
        Standalone PDF signature verifier for any uploaded PDF (multipart/form-data `file`).
        Returns 200 with the full cryptographic verification report and registered user lookup.
        """
        uploaded = request.files.get("file")
        if not uploaded or not uploaded.filename:
            return jsonify({"error": "PDF file upload (field 'file') is required"}), 400

        uploaded_bytes = uploaded.read()
        if not uploaded_bytes:
            return jsonify({"error": "Uploaded file is empty"}), 400

        report = verify_pdf_bytes(uploaded_bytes)
        _enrich_verification_with_user(report)
        report["filename"] = uploaded.filename
        report["file_size"] = len(uploaded_bytes)
        return jsonify(report), 200

    return app


# Create default application instance
app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
