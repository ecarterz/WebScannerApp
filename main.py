import tkinter as tk
from tkinter import simpledialog, messagebox
import customtkinter as ctk
import database
from login_gui import LoginWindow
from gui import WebScannerGUI

# Set global appearance before creating any window
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("dark-blue")

def main():
    # 1. Pastikan database dan tabel sudah ada
    database.setup_database()
    # Panggil juga init_db untuk memastikan tabel tambahan ada
    # (Ini perlu diimpor jika Anda ingin menjalankannya dari sini)
    # import init_db
    # init_db.main()

    # 2. Tambahkan log bahwa aplikasi dimulai
    database.add_log("INFO", "Aplikasi dimulai.")

    # 3. Minta dan periksa kunci aktivasi
    # Gunakan root CTk sementara untuk dialog agar tema sesuai
    temp_root = ctk.CTk()
    temp_root.withdraw()
    
    # Untuk pengujian, Anda bisa membuat file untuk menyimpan kunci agar tidak perlu input terus-menerus
    key = simpledialog.askstring("Aktivasi Produk", "Masukkan Kunci Aktivasi Anda:", show='*', parent=temp_root)
    temp_root.destroy()
    
    if not key or not database.check_activation_key(key):
        messagebox.showerror("Aktivasi Gagal", "Kunci aktivasi tidak valid atau sudah kedaluwarsa.")
        database.add_log("CRITICAL", "Aktivasi gagal, aplikasi ditutup.")
        return # Hentikan aplikasi

    # Jika kunci valid, lanjutkan ke login
    messagebox.showinfo("Aktivasi Berhasil", "Aktivasi berhasil. Silakan login.")
    
    # 4. Tampilkan jendela login
    # Gunakan CTk untuk root login
    login_root = ctk.CTk()
    login_app = LoginWindow(login_root)
    login_root.mainloop() # Aplikasi akan berhenti di sini sampai jendela login ditutup

    # 5. Cek apakah login berhasil (user_id tidak None)
    if login_app.user_id:
        # 6. Jika berhasil, baru tampilkan jendela utama scanner
        main_app_root = ctk.CTk()
        # Teruskan user_id ke aplikasi utama
        main_app = WebScannerGUI(main_app_root, user_id=login_app.user_id)
        main_app_root.mainloop()
    else:
        database.add_log("INFO", "Aplikasi ditutup setelah jendela login.")

if __name__ == "__main__":
    main()
