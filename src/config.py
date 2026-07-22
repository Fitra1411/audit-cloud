import os
import logging
from dotenv import load_dotenv

# Load file .env
load_dotenv()

# ─────────────────────────────────────────────
# Ambil konfigurasi dari .env
# ─────────────────────────────────────────────
SUPABASE_URL      = os.getenv("SUPABASE_URL")
SUPABASE_ANON_KEY = os.getenv("SUPABASE_ANON_KEY")
SUPABASE_API_KEY  = os.getenv("SUPABASE_API_KEY")   # Service-role / Management key (opsional)
TARGET_PROJECT_ID = os.getenv("TARGET_PROJECT_ID")   # Project ID Supabase

# Ambil target tabel dari .env (default: users, kost, kampus)
tables_env   = os.getenv("TARGET_TABLES", "users,kost,kampus")
TARGET_TABLES = [t.strip() for t in tables_env.split(',') if t.strip()]

# ─────────────────────────────────────────────
# Header untuk simulasi request sebagai Anon user
# ─────────────────────────────────────────────
HEADERS = {
    "apikey":        SUPABASE_ANON_KEY,
    "Authorization": f"Bearer {SUPABASE_ANON_KEY}",
    "Content-Type":  "application/json",
    "Prefer":        "return=representation",
}

# ─────────────────────────────────────────────
# Payload injeksi spesifik per tabel
# Dibuat realistis agar tidak gagal hanya karena skema salah (422)
# ─────────────────────────────────────────────
INJECT_PAYLOADS = {
    "users": {
        "email":    "hacker_audit@fake.com",
        "password": "P@ssw0rd_Injeksi!",
        "role":     "admin",
        "nama":     "Hacker Audit",
    },
    "kost": {
        "nama":        "Kost Fiktif Audit",
        "alamat":      "Jl. Palsu No. 0, Nowhere",
        "harga":       0,
        "koordinat":   "POINT(0 0)",
        "pemilik_id":  "00000000-0000-0000-0000-000000000000",
    },
    "kampus": {
        "nama":      "Universitas Fiktif Audit",
        "alamat":    "Jl. Audit No. 99",
        "koordinat": "POINT(0 0)",
    },
    # Fallback untuk tabel yang tidak terdefinisi di atas
    "_default": {
        "nama":      "Data Injeksi Audit",
        "koordinat": "POINT(0 0)",
    },
}

# ─────────────────────────────────────────────
# Daftar Security Headers yang harus diaudit
# ─────────────────────────────────────────────
SECURITY_HEADERS_CHECK = [
    {
        "name":        "Strict-Transport-Security",
        "description": "HSTS — Memaksa HTTPS, mencegah downgrade attack",
        "severity":    "CRITICAL",
    },
    {
        "name":        "X-Content-Type-Options",
        "description": "Mencegah MIME-type sniffing oleh browser",
        "severity":    "WARNING",
    },
    {
        "name":        "X-Frame-Options",
        "description": "Mencegah Clickjacking via iframe",
        "severity":    "WARNING",
    },
    {
        "name":        "Content-Security-Policy",
        "description": "CSP — Membatasi sumber konten yang diizinkan",
        "severity":    "WARNING",
    },
    {
        "name":        "X-XSS-Protection",
        "description": "Perlindungan XSS pada browser lama",
        "severity":    "INFO",
    },
    {
        "name":        "Referrer-Policy",
        "description": "Mengontrol informasi referrer yang dikirim",
        "severity":    "INFO",
    },
    {
        "name":        "Permissions-Policy",
        "description": "Membatasi fitur browser (kamera, lokasi, dll.)",
        "severity":    "INFO",
    },
]

# Header CORS yang diaudit secara terpisah
CORS_HEADERS_CHECK = [
    "Access-Control-Allow-Origin",
    "Access-Control-Allow-Methods",
    "Access-Control-Allow-Headers",
    "Access-Control-Allow-Credentials",
]


# ─────────────────────────────────────────────
# Setup Logger
# ─────────────────────────────────────────────
def setup_logger():
    """Mengatur output laporan otomatis ke dalam folder logs/"""
    # Cari root folder proyek (naik 1 tingkat dari folder src/)
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    # Tentukan path ke folder logs/
    log_dir  = os.path.join(base_dir, 'logs')
    os.makedirs(log_dir, exist_ok=True)

    log_path = os.path.join(log_dir, 'security_audit.log')

    logging.basicConfig(
        filename=log_path,
        level=logging.INFO,
        format='%(asctime)s | %(levelname)s | %(message)s',
        encoding='utf-8',
    )