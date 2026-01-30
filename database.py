import sqlite3
import datetime
from werkzeug.security import generate_password_hash, check_password_hash

DB_NAME = "scanner_app.db"

def setup_database():
    """Membuat tabel-tabel jika belum ada."""
    conn = sqlite3.connect(DB_NAME, timeout=10)
    cursor = conn.cursor()

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            target_url TEXT NOT NULL,
            scan_timestamp DATETIME NOT NULL,
            overall_score INTEGER DEFAULT 0,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            vulnerability TEXT NOT NULL,
            affected_url TEXT NOT NULL,
            details TEXT,
            risk TEXT,
            score INTEGER,
            FOREIGN KEY (scan_id) REFERENCES scans (id)
        )
    ''')
    
    # Tabel mitigasi dan log ditambahkan di sini untuk konsistensi
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS mitigation (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER,
            vuln_name TEXT NOT NULL,
            severity TEXT,
            recommendation TEXT,
            FOREIGN KEY (scan_id) REFERENCES scans (id)
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS log_db (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            level TEXT NOT NULL,
            message TEXT NOT NULL,
            details TEXT,
            FOREIGN KEY (scan_id) REFERENCES scans (id)
        )
    ''')

    # Add payload column to findings table if it doesn't exist
    cursor.execute("PRAGMA table_info(findings)")
    columns = [column[1] for column in cursor.fetchall()]
    if 'payload' not in columns:
        cursor.execute("ALTER TABLE findings ADD COLUMN payload TEXT")

    conn.commit()
    conn.close()

def register_user(username, password):
    """Mendaftarkan user baru dengan password yang di-hash."""
    conn = sqlite3.connect(DB_NAME, timeout=10)
    try:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, generate_password_hash(password))
        )
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()

def login_user(username, password):
    """Memverifikasi login user dan mengembalikan user ID jika berhasil."""
    conn = sqlite3.connect(DB_NAME, timeout=10)
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT id, password_hash FROM users WHERE username = ?", (username,))
        user_data = cursor.fetchone()
    finally:
        conn.close()

    if user_data and check_password_hash(user_data[1], password):
        return user_data[0]
    return None

def _insert_mitigation_with_cursor(cursor, scan_id, vuln_name, severity, recommendation):
    """Memasukkan baris mitigasi menggunakan cursor yang ada (helper internal)."""
    cursor.execute(
        """INSERT INTO mitigation (scan_id, vuln_name, severity, recommendation)
           VALUES (?, ?, ?, ?)""", (scan_id, vuln_name, severity, recommendation)
    )
    return cursor.lastrowid

def save_scan_to_history(user_id, scan_data, cvss_calculator):
    """Menyimpan hasil scan lengkap dan mitigasinya ke database dalam satu transaksi."""
    # Logika skor diubah dari penjumlahan sederhana menjadi skor CVSS tertinggi.
    # `cvss_calculator` adalah fungsi yang di-pass dari gui.py (get_cvss_details)
    highest_cvss_score = 0.0

    conn = sqlite3.connect(DB_NAME, timeout=10)
    try:
        cursor = conn.cursor()
        
        # 1. Simpan ringkasan scan
        cursor.execute(
            "INSERT INTO scans (user_id, target_url, scan_timestamp) VALUES (?, ?, ?)",
            (user_id, scan_data['target_url'], scan_data['scan_time'])
        )
        scan_id = cursor.lastrowid

        # 2. Simpan setiap temuan (finding), hitung skor, dan simpan mitigasi
        for finding in scan_data['findings']:
            # Dapatkan skor CVSS untuk temuan ini
            cvss_score, _, _ = cvss_calculator(finding['vulnerability'])
            if cvss_score > highest_cvss_score:
                highest_cvss_score = cvss_score

            risk = finding.get('risk', 'Rendah')
            
            cursor.execute(
                '''INSERT INTO findings 
                   (scan_id, vulnerability, affected_url, details, risk, score, payload)
                   VALUES (?, ?, ?, ?, ?, ?, ?)''',
                (scan_id, finding['vulnerability'], finding['affected_url'], finding['details'], risk, cvss_score, finding.get('payload'))
            )

            # Dapatkan dan simpan rekomendasi mitigasi menggunakan cursor yang sama
            recommendation = suggest_recommendation_by_name(finding['vulnerability'])
            _insert_mitigation_with_cursor(cursor, scan_id, finding['vulnerability'], finding.get('risk', 'Info'), recommendation)

        # 3. Update total skor di tabel scans dengan skor CVSS tertinggi
        cursor.execute("UPDATE scans SET overall_score = ? WHERE id = ?", (highest_cvss_score, scan_id))

        conn.commit()
    finally:
        conn.close()

def get_scans_by_user(user_id):
    """Mengambil semua ringkasan scan milik seorang pengguna, termasuk username."""
    conn = sqlite3.connect(DB_NAME, timeout=10)
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT s.id, u.username, s.target_url, s.scan_timestamp, s.overall_score
            FROM scans s
            JOIN users u ON s.user_id = u.id
            WHERE s.user_id = ?
            ORDER BY s.scan_timestamp DESC
            """,
            (user_id,)
        )
        history = cursor.fetchall()
        return history
    finally:
        conn.close()

def get_findings_by_scan_id(scan_id):
    """Mengambil semua temuan (findings) untuk scan_id tertentu."""
    conn = sqlite3.connect(DB_NAME, timeout=10)
    try:
        cursor = conn.cursor()
        # Menggunakan dictionary cursor untuk hasil yang lebih mudah diakses
        cursor.row_factory = sqlite3.Row
        cursor.execute(
            "SELECT vulnerability, affected_url, details, risk, score, payload FROM findings WHERE scan_id = ? ORDER BY score DESC",
            (scan_id,)
        )
        findings = cursor.fetchall()
        return [dict(row) for row in findings] # Konversi ke list of dicts
    finally:
        conn.close()

# --- FUNGSI BARU UNTUK INTEGRASI ---

def add_log(level, message, details="", scan_id=None):
    """Menambahkan entri log ke tabel log_db."""
    conn = sqlite3.connect(DB_NAME, timeout=10)
    try:
        cursor = conn.cursor()
        cursor.execute(
            """INSERT INTO log_db (scan_id, level, message, details)
               VALUES (?, ?, ?, ?)""",
            (scan_id, level, message, details)
        )
        conn.commit()
    finally:
        conn.close()

def check_activation_key(key):
    """Memeriksa apakah kunci aktivasi valid, aktif, dan belum kedaluwarsa."""
    conn = sqlite3.connect(DB_NAME, timeout=10)
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT active, expires_at FROM activation_key WHERE key = ?", (key,)
        )
        result = cursor.fetchone()
    finally:
        conn.close()

    if not result:
        return False  # Kunci tidak ditemukan

    is_active, expires_at_str = result
    if not is_active:
        return False # Kunci tidak aktif

    # Periksa kedaluwarsa
    if expires_at_str:
        try:
            expires_at = datetime.datetime.strptime(expires_at_str, '%Y-%m-%d %H:%M:%S')
            if datetime.datetime.now() > expires_at:
                return False # Kunci sudah kedaluwarsa
        except ValueError:
            pass # Abaikan jika format tanggal salah

    return True # Kunci valid

def insert_mitigation(scan_id, vuln_name, severity, recommendation):
    """Memasukkan baris mitigasi ke tabel mitigation (koneksi terpisah)."""
    conn = sqlite3.connect(DB_NAME, timeout=10)
    try:
        cursor = conn.cursor()
        _insert_mitigation_with_cursor(cursor, scan_id, vuln_name, severity, recommendation)
        conn.commit()
        return cursor.lastrowid
    finally:
        conn.close()

def suggest_recommendation_by_name(vuln_name):
    """Berikan rekomendasi mitigasi sederhana berdasar nama kerentanan."""
    name = (vuln_name or '').lower()
    if 'xss' in name or 'cross-site' in name:
        return 'Validasi dan escape output pada sisi server; gunakan Content-Security-Policy; lakukan sanitasi input.'
    if 'csrf' in name:
        return 'Terapkan token CSRF pada form, verifikasi origin, dan gunakan metode POST untuk aksi sensitif.'
    if 'sql' in name:
        return 'Gunakan prepared statements / parameterized queries; hindari interpolasi string; batasi hak DB.'
    if 'dir' in name or 'path' in name:
        return 'Normalisasi dan validasi jalur file; batasi akses direktori; gunakan white-listing.'
    if 'rce' in name or 'remote code' in name:
        return 'Hentikan eksekusi input pengguna, validasi input; jalankan sandboxing; batasi hak akses proses.'
    # default fallback
    return 'Tinjau input yang terkait, batasi hak akses, perbarui dependensi, dan implementasikan validasi/escaping.'
