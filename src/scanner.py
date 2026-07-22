import sys
import io
import requests
import logging
from datetime import datetime

# Force UTF-8 output di terminal Windows
if sys.stdout.encoding != 'utf-8':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

from src.config import (
    SUPABASE_URL,
    TARGET_TABLES,
    HEADERS,
    INJECT_PAYLOADS,
    SECURITY_HEADERS_CHECK,
    CORS_HEADERS_CHECK,
)

# ═══════════════════════════════════════════════════════════════════════════════
#  WARNA TERMINAL (ANSI)
# ═══════════════════════════════════════════════════════════════════════════════
class C:
    RESET    = "\033[0m"
    BOLD     = "\033[1m"
    RED      = "\033[91m"
    GREEN    = "\033[92m"
    YELLOW   = "\033[93m"
    CYAN     = "\033[96m"
    WHITE    = "\033[97m"
    GREY     = "\033[90m"


# ═══════════════════════════════════════════════════════════════════════════════
#  AUDITOR UTAMA
# ═══════════════════════════════════════════════════════════════════════════════
class CloudSecurityAuditor:

    def __init__(self):
        # Penghitung temuan untuk ringkasan akhir
        self._count = {"CRITICAL": 0, "WARNING": 0, "SECURE": 0, "ERROR": 0}

    # ─────────────────────────────────────────
    # Helper: cetak + log + hitung temuan
    # ─────────────────────────────────────────
    def _log(self, level: str, message: str):
        """Cetak ke terminal dengan warna, dan tulis ke file log."""
        color_map = {
            "INFO":     C.CYAN,
            "SECURE":   C.GREEN,
            "WARNING":  C.YELLOW,
            "CRITICAL": C.RED,
            "ERROR":    C.RED,
        }
        color = color_map.get(level, C.WHITE)
        print(f"{color}{message}{C.RESET}")

        # Hitung temuan
        if level in self._count:
            self._count[level] += 1

        # Tulis ke file log
        log_level = level if level in ("INFO", "WARNING") else "CRITICAL" if level in ("CRITICAL", "ERROR") else "INFO"
        getattr(logging, log_level.lower(), logging.info)(message.strip())

    def _divider(self, char="-", width=78):
        self._log("INFO", C.GREY + char * width + C.RESET)

    # ═══════════════════════════════════════════════════════════════════════════
    # UJI 1 — RLS READ VULNERABILITY
    # ═══════════════════════════════════════════════════════════════════════════
    def test_rls_read(self):
        """Uji apakah tabel bisa dibaca tanpa autentikasi (Anon Key)."""
        self._log("INFO", f"\n{C.BOLD}{'='*78}")
        self._log("INFO", f"  UJI 1 -- AKSES BACA ILEGAL (RLS Read Vulnerability)")
        self._log("INFO", f"{'='*78}{C.RESET}")
        self._log("INFO", f"{C.GREY}  Simulasi: Peretas anonim mencoba GET seluruh data dari setiap tabel.\n{C.RESET}")

        for table in TARGET_TABLES:
            self._log("INFO", f"  [🔍] Tabel: {C.BOLD}'{table}'{C.RESET}")
            endpoint = f"{SUPABASE_URL}/rest/v1/{table}?select=*"
            try:
                response = requests.get(endpoint, headers=HEADERS, timeout=10)
                status   = response.status_code

                if status == 200:
                    data = response.json()
                    row_count = len(data) if isinstance(data, list) else 1

                    if row_count > 0:
                        self._log("CRITICAL", f"     ❌ [CRITICAL] DATA BOCOR! {row_count} baris terbaca dari '{table}'.")
                        # Tampilkan sample 1 baris pertama sebagai bukti
                        sample = str(data[0])[:200] if isinstance(data, list) else str(data)[:200]
                        self._log("WARNING", f"     📋 Sample data: {sample}")
                    else:
                        self._log("SECURE",  f"     ✅ [AMAN] Respons 200 tapi RLS aktif — 0 baris dikembalikan.")

                elif status in (401, 403):
                    self._log("SECURE", f"     ✅ [AMAN] Akses ditolak oleh server (HTTP {status}).")

                elif status == 406:
                    self._log("WARNING", f"     ⚠️ [WARNING] HTTP 406 — Header Accept tidak cocok, tapi endpoint terbuka.")

                else:
                    self._log("WARNING", f"     ⚠️ [WARNING] Status tidak terduga: HTTP {status} — {response.text[:100]}")

            except requests.exceptions.ConnectionError:
                self._log("ERROR", f"     ❌ [ERROR] Tidak dapat terhubung ke server.")
            except Exception as e:
                self._log("ERROR", f"     ❌ [ERROR] Exception: {e}")

    # ═══════════════════════════════════════════════════════════════════════════
    # UJI 2 — RLS INSERT VULNERABILITY
    # ═══════════════════════════════════════════════════════════════════════════
    def test_rls_insert(self):
        """Uji apakah data palsu bisa diinjeksikan ke setiap tabel."""
        self._log("INFO", f"\n{C.BOLD}{'='*78}")
        self._log("INFO", f"  UJI 2 -- INJEKSI DATA PALSU (RLS Insert Vulnerability)")
        self._log("INFO", f"{'='*78}{C.RESET}")
        self._log("INFO", f"{C.GREY}  Simulasi: Peretas anonim mencoba POST data palsu ke setiap tabel.\n{C.RESET}")

        for table in TARGET_TABLES:
            self._log("INFO", f"  [🔍] Tabel: {C.BOLD}'{table}'{C.RESET}")
            endpoint = f"{SUPABASE_URL}/rest/v1/{table}"

            # Ambil payload spesifik per tabel, fallback ke _default
            payload = INJECT_PAYLOADS.get(table, INJECT_PAYLOADS["_default"])
            self._log("INFO", f"     📦 Payload: {payload}")

            try:
                response = requests.post(endpoint, headers=HEADERS, json=payload, timeout=10)
                status   = response.status_code

                if status == 201:
                    self._log("CRITICAL", f"     ❌ [CRITICAL] INJEKSI BERHASIL! RLS gagal memblokir INSERT ke '{table}'.")
                    self._log("WARNING",  f"     📋 Respons: {response.text[:200]}")

                elif status in (401, 403):
                    self._log("SECURE", f"     ✅ [AMAN] Injeksi ditolak — RLS berfungsi (HTTP {status}).")

                elif status == 400:
                    self._log("SECURE", f"     ✅ [AMAN] Ditolak dengan HTTP 400 (Bad Request / constraint violation).")

                elif status == 422:
                    # 422 berarti skema tidak cocok — BUKAN bukti keamanan RLS
                    self._log("WARNING", f"     ⚠️ [WARNING] HTTP 422 — Payload ditolak karena skema tidak cocok,")
                    self._log("WARNING", f"              bukan karena RLS. Perlu uji ulang dengan payload yang benar.")
                    self._log("INFO",    f"              Detail: {response.text[:150]}")

                else:
                    self._log("WARNING", f"     ⚠️ [WARNING] Status tidak terduga: HTTP {status} — {response.text[:100]}")

            except requests.exceptions.ConnectionError:
                self._log("ERROR", f"     ❌ [ERROR] Tidak dapat terhubung ke server.")
            except Exception as e:
                self._log("ERROR", f"     ❌ [ERROR] Exception: {e}")

    # ═══════════════════════════════════════════════════════════════════════════
    # UJI 3 — STORAGE EXPOSURE
    # ═══════════════════════════════════════════════════════════════════════════
    def test_storage_exposure(self):
        """Uji apakah bucket storage Supabase bisa diakses secara publik."""
        self._log("INFO", f"\n{C.BOLD}{'='*78}")
        self._log("INFO", f"  UJI 3 -- KEBOCORAN PENYIMPANAN (Storage Bucket Exposure)")
        self._log("INFO", f"{'='*78}{C.RESET}")
        self._log("INFO", f"{C.GREY}  Simulasi: Akses langsung URL bucket tanpa autentikasi.\n{C.RESET}")

        target_buckets = ["avatars", "public", "berkas", "uploads", "images"]

        for bucket in target_buckets:
            self._log("INFO", f"  [🔍] Bucket: {C.BOLD}'{bucket}'{C.RESET}")

            # Uji 1: Akses URL publik bucket (tanpa autentikasi)
            pub_url = f"{SUPABASE_URL}/storage/v1/object/public/{bucket}/"
            # Uji 2: Coba list isi bucket via API
            list_url = f"{SUPABASE_URL}/storage/v1/bucket/{bucket}/list"

            try:
                # — Cek URL publik —
                r_pub = requests.get(pub_url, timeout=10, allow_redirects=True)
                pub_status = r_pub.status_code

                # Bucket publik terekspos HANYA jika respons 200
                if pub_status == 200:
                    self._log("CRITICAL", f"     ❌ [CRITICAL] Bucket '{bucket}' TERBUKA PUBLIK! URL dapat diakses tanpa login.")
                    self._log("WARNING",  f"              URL: {pub_url}")
                elif pub_status in (400, 404):
                    self._log("SECURE",  f"     ✅ [AMAN] Bucket '{bucket}' tidak publik atau tidak ada (HTTP {pub_status}).")
                elif pub_status == 403:
                    self._log("SECURE",  f"     ✅ [AMAN] Akses bucket '{bucket}' ditolak (HTTP 403 Forbidden).")
                else:
                    self._log("WARNING", f"     ⚠️ [WARNING] HTTP {pub_status} tidak terduga dari bucket '{bucket}'.")

                # — Cek list isi bucket (perlu autentikasi, tapi coba quand même) —
                r_list = requests.get(list_url, headers=HEADERS, timeout=10)
                if r_list.status_code == 200:
                    files = r_list.json()
                    count = len(files) if isinstance(files, list) else "?"
                    self._log("CRITICAL", f"     ❌ [CRITICAL] List isi bucket '{bucket}' berhasil! {count} objek terlihat.")
                elif r_list.status_code in (401, 403):
                    self._log("SECURE",  f"     ✅ [AMAN] List bucket '{bucket}' ditolak (HTTP {r_list.status_code}).")

            except requests.exceptions.ConnectionError:
                self._log("ERROR", f"     ❌ [ERROR] Tidak dapat terhubung ke server.")
            except Exception as e:
                self._log("ERROR", f"     ❌ [ERROR] Exception: {e}")

    # ═══════════════════════════════════════════════════════════════════════════
    # UJI 4 — SECURITY HEADERS & CORS
    # ═══════════════════════════════════════════════════════════════════════════
    def check_security_headers(self):
        """Uji kelengkapan HTTP Security Headers dan konfigurasi CORS."""
        self._log("INFO", f"\n{C.BOLD}{'='*78}")
        self._log("INFO", f"  UJI 4 -- KEAMANAN JARINGAN (Security Headers & CORS)")
        self._log("INFO", f"{'='*78}{C.RESET}")
        self._log("INFO", f"{C.GREY}  Memindai response headers dari endpoint REST API Supabase.\n{C.RESET}")

        # Gunakan endpoint REST (bukan base URL) agar headers lebih representatif
        rest_endpoint = f"{SUPABASE_URL}/rest/v1/"

        try:
            # OPTIONS request untuk memicu CORS headers
            r_options = requests.options(rest_endpoint, headers={"Origin": "https://evil.com"}, timeout=10)
            # GET request untuk mendapatkan semua response headers
            r_get     = requests.get(rest_endpoint, headers=HEADERS, timeout=10)

            resp_headers = {k.lower(): v for k, v in r_get.headers.items()}

            # ── 4a. Security Headers ──────────────────────────────────────────
            self._log("INFO", f"\n  {C.BOLD}[4a] Pemindaian Security Headers:{C.RESET}")
            for hdr in SECURITY_HEADERS_CHECK:
                name     = hdr["name"]
                severity = hdr["severity"]
                desc     = hdr["description"]

                if name.lower() in resp_headers:
                    value = resp_headers[name.lower()]
                    self._log("SECURE",  f"     ✅ [ADA]    {name}")
                    self._log("INFO",    f"              Nilai: {value[:80]}")
                else:
                    if severity == "CRITICAL":
                        self._log("CRITICAL", f"     ❌ [KRITIS] {name} — TIDAK DITEMUKAN!")
                        self._log("INFO",     f"              Risiko: {desc}")
                    else:
                        self._log("WARNING",  f"     ⚠️ [HILANG]  {name} — tidak ditemukan.")
                        self._log("INFO",     f"              Keterangan: {desc}")

            # ── 4b. CORS Headers ──────────────────────────────────────────────
            self._log("INFO", f"\n  {C.BOLD}[4b] Pemindaian CORS Headers (terhadap origin: https://evil.com):{C.RESET}")
            cors_headers = {k.lower(): v for k, v in r_options.headers.items()}

            acao = cors_headers.get("access-control-allow-origin", None)
            if acao:
                self._log("INFO", f"     Access-Control-Allow-Origin: {C.BOLD}{acao}{C.RESET}")
                if acao == "*":
                    self._log("CRITICAL", "     ❌ [CRITICAL] CORS terbuka untuk SEMUA ORIGIN (wildcard *)!")
                    self._log("WARNING",  "              Semua website bisa membuat request ke API ini.")
                elif "evil.com" in acao:
                    self._log("CRITICAL", "     ❌ [CRITICAL] Server merefleksikan origin berbahaya!")
                else:
                    self._log("SECURE",   f"     ✅ [AMAN] CORS dibatasi hanya untuk origin tertentu.")
            else:
                self._log("SECURE", "     ✅ [AMAN] Tidak ada header CORS untuk origin asing — akses lintas-origin diblokir.")

            for hdr_name in CORS_HEADERS_CHECK[1:]:  # skip ACAO yang sudah diproses
                val = cors_headers.get(hdr_name.lower())
                if val:
                    self._log("INFO", f"     {hdr_name}: {val[:80]}")

            # ── 4c. Tampilkan semua headers mentah ────────────────────────────
            self._log("INFO", f"\n  {C.BOLD}[4c] Semua Response Headers (mentah):{C.RESET}")
            for k, v in r_get.headers.items():
                self._log("INFO", f"     {C.GREY}{k}: {v}{C.RESET}")

        except requests.exceptions.ConnectionError:
            self._log("ERROR", "     ❌ [ERROR] Tidak dapat terhubung ke server Supabase.")
        except Exception as e:
            self._log("ERROR", f"     ❌ [ERROR] Exception: {e}")

    # ═══════════════════════════════════════════════════════════════════════════
    # RINGKASAN AKHIR
    # ═══════════════════════════════════════════════════════════════════════════
    def _print_summary(self):
        """Cetak ringkasan statistik temuan keamanan."""
        c = self._count
        total_issues = c["CRITICAL"] + c["WARNING"]

        self._log("INFO", f"\n{'='*78}")
        self._log("INFO", f"  [*] RINGKASAN HASIL AUDIT")
        self._log("INFO", f"{'='*78}")
        self._log("INFO",     f"  [OK]  AMAN        : {c['SECURE']}")
        self._log("WARNING",  f"  [!!]  PERINGATAN  : {c['WARNING']}")
        self._log("CRITICAL", f"  [XX]  KRITIS      : {c['CRITICAL']}")
        self._log("INFO",     f"  [--]  ERROR       : {c['ERROR']}")
        self._log("INFO",     f"{'-'*78}")

        if c["CRITICAL"] > 0:
            self._log("CRITICAL", f"  [!!!] SISTEM MEMILIKI {c['CRITICAL']} CELAH KRITIS -- PERLU TINDAKAN SEGERA!")
        elif c["WARNING"] > 0:
            self._log("WARNING",  f"  [!!]  Ditemukan {c['WARNING']} peringatan. Perlu evaluasi lebih lanjut.")
        else:
            self._log("SECURE",   f"  [OK]  Tidak ditemukan celah kritis. Sistem dalam kondisi baik.")

        self._log("INFO", f"{'='*78}\n")

    # ═══════════════════════════════════════════════════════════════════════════
    # ENTRY POINT
    # ═══════════════════════════════════════════════════════════════════════════
    def run(self):
        """Menjalankan seluruh sesi audit keamanan cloud."""
        now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        print(f"\n{C.BOLD}{C.WHITE}{'='*78}")
        print(f"  [*] CLOUD SECURITY AUDITOR -- GeoKost Supabase")
        print(f"  Waktu Mulai : {now}")
        print(f"  Target URL  : {SUPABASE_URL}")
        print(f"  Tabel Uji   : {', '.join(TARGET_TABLES)}")
        print(f"{'='*78}{C.RESET}\n")

        logging.info("=" * 78)
        logging.info(f"MEMULAI AUDIT KEAMANAN CLOUD: {now}")
        logging.info(f"Target: {SUPABASE_URL} | Tabel: {TARGET_TABLES}")
        logging.info("=" * 78)

        if not SUPABASE_URL or not HEADERS.get("apikey"):
            self._log("CRITICAL", "[ERROR] File .env belum diatur atau SUPABASE_URL / SUPABASE_ANON_KEY kosong!")
            return

        # ── Jalankan 4 Uji Utama ─────────────────────────────────────────────
        self.test_rls_read()
        self.test_rls_insert()
        self.test_storage_exposure()
        self.check_security_headers()

        # ── Ringkasan ─────────────────────────────────────────────────────────
        self._print_summary()

        self._log("INFO", f"[*] Audit Selesai. Laporan tersimpan di: logs/security_audit.log")
        logging.info("AUDIT SELESAI.")