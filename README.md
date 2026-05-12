# WebAppScanner V.3.1

Aplikasi **WebAppScanner** adalah alat pemindai keamanan web otomatis berbasis GUI yang modern. Aplikasi ini dirancang untuk mendeteksi berbagai kerentanan keamanan pada situs web target, memudahkan peneliti keamanan dan pengembang untuk mengidentifikasi celah sebelum dieksploitasi oleh pihak yang tidak bertanggung jawab.

## Fitur Utama

- **Antarmuka Modern**: Menggunakan `CustomTkinter` dengan tema **Dark Grey** dan aksen **Neon Blue** yang futuristik.
- **Pemindaian Komprehensif**: Mendukung deteksi untuk:
    - SQL Injection
    - Command Injection
    - Directory Traversal
    - Cross-Site Scripting (XSS) pada form
    - Sensitive Files (file backup, config, dll.)
    - Security Headers yang hilang
- **Crawler Terintegrasi**: Menjelajahi halaman website secara otomatis untuk cakupan scan yang lebih luas.
- **Otentikasi**: Mendukung pemindaian halaman yang membutuhkan login menggunakan Session Cookie.
- **Reporting**: Menghasilkan laporan hasil scan dalam format HTML yang profesional.
- **Riwayat Scan**: Menyimpan riwayat pemindaian dan temuan sebelumnya.
- **Skor CVSS**: Kalkulasi otomatis skor risiko berdasarkan standar CVSS v3.1.

## Persyaratan Sistem

- **OS**: Windows 10/11
- **Python**: Versi 3.8 atau lebih baru (jika menjalankan dari source code)
- **Koneksi Internet**: Diperlukan untuk melakukan pemindaian ke target eksternal.

## Cara Instalasi dan Menjalankan

### Opsi 1: Menggunakan File Executable (.exe)
Jika Anda memiliki file `Main.exe` atau `WebAppScanner.exe`:
1.  Klik ganda file `.exe` tersebut.
2.  Aplikasi akan langsung berjalan tanpa perlu instalasi Python.

### Opsi 2: Menjalankan dari Source Code
1.  Pastikan Python sudah terinstal.
2.  Install dependensi yang diperlukan:
    ```bash
    pip install -r requirements.txt
    ```
3.  Jalankan aplikasi utama:
    ```bash
    python main.py
    ```

## Panduan Penggunaan

1.  **Aktivasi**: Saat pertama kali dibuka, masukkan kunci aktivasi (untuk versi demo/dev, kunci bisa dikonfigurasi di database atau kode).
2.  **Login/Register**: Buat akun baru atau login dengan akun yang sudah ada.
3.  **Memulai Scan**:
    - Masukkan URL target lengkap (contoh: `http://testphp.vulnweb.com/`).
    - Atur opsi **Crawl** (aktifkan untuk memindai banyak halaman) dan jumlah **Max Pages**.
    - Beri centang pada modul kerentanan yang ingin diuji (SQLi, XSS, dll.).
    - Klik tombol **🚀 Mulai Scan**.
4.  **Melihat Log**: Proses scan akan berjalan dan menampilkan log berwarna (Merah = Risiko Tinggi, Oranye = Sedang, Hijau = Rendah).
5.  **Laporan**:
    - Setelah scan selesai, klik **Download Laporan** untuk menyimpan hasil dalam format HTML.
    - Anda juga bisa melihat detail temuan di tab **Riwayat Scan**.

## Struktur Folder (Untuk Pengembang)
- `main.py`: Entry point aplikasi.
- `gui/`: Berisi kode antarmuka pengguna (`main_window.py`, `scan_detail_window.py`, dll).
- `core/`: Logika inti seperti `crawler.py`.
- `modules/`: Modul-modul deteksi kerentanan spesifik.
- `scanner_app.db`: Database SQLite lokal untuk menyimpan user dan riwayat.

---
**Disclaimer**: Aplikasi ini dibuat untuk tujuan edukasi dan pengujian keamanan secara legal (Ethical Hacking). Penulis tidak bertanggung jawab atas penyalahgunaan alat ini untuk menyerang sistem tanpa izin.
**Credit by Hendryck Permana**
