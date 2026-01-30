# modules/sensitive_files.py
import requests
from urllib.parse import urljoin

def check(url, settings):
    """
    Memeriksa keberadaan file-file sensitif yang umum di server.
    Mengembalikan sebuah LIST berisi dictionary untuk setiap file yang ditemukan.
    """
    # List ini akan menampung semua temuan
    findings = []
    common_files = [
        'robots.txt', 
        '.env', 
        '.env.example',
        'config.js',
        'wp-config.php',
        '.git/config'
    ]
    
    for file_path in common_files:
        test_url = urljoin(url, file_path)
        try:
            # Menggunakan metode HEAD untuk efisiensi, hanya memeriksa header
            response = requests.head(test_url, **settings, verify=False, allow_redirects=True)
            
            if response.status_code == 200:
                # Temuan! Tambahkan dictionary ke list temuan.
                findings.append({
                    "affected_url": test_url,
                    "vulnerability": "Sensitive File Exposed",
                    "details": f"File '{file_path}' kemungkinan dapat diakses secara publik.",
                    "risk": "Sedang",
                    "payload": file_path
                })
        except requests.RequestException:
            # Abaikan jika koneksi gagal, lanjut ke file berikutnya.
            continue
            
    # Kembalikan list yang berisi semua temuan.
    # Jika tidak ada yang ditemukan, list ini akan kosong.
    return findings