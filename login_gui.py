import tkinter as tk
from tkinter import messagebox
import customtkinter as ctk
from PIL import Image, ImageTk
import database # Impor file database kita

# Set default theme
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("dark-blue")

# Custom Colors
NEON_BLUE = "#00E5FF"
DARK_GREY = "#222831"

class LoginWindow:
    def __init__(self, master):
        self.master = master
        self.master.title("Login Pengguna")
        self.master.geometry("350x450")
        
        # If master is a CTk instance, we can configure it directly.
        # But usually in login_gui usage, 'master' is a Tk or CTk root.
        # For full styling, the root should be CTk.
        
        self.user_id = None

        # Main container with some padding
        self.frame = ctk.CTkFrame(master, corner_radius=15, fg_color=DARK_GREY)
        self.frame.pack(fill="both", expand=True, padx=20, pady=20)

        # Title
        title_label = ctk.CTkLabel(self.frame, text="WEB SCANNER", font=("Roboto Medium", 24), text_color=NEON_BLUE)
        title_label.pack(pady=(40, 10))
        
        subtitle_label = ctk.CTkLabel(self.frame, text="Login to continue", font=("Roboto", 14), text_color="gray")
        subtitle_label.pack(pady=(0, 30))

        # Username
        self.username_entry = ctk.CTkEntry(self.frame,  placeholder_text="Username", width=250, height=40)
        self.username_entry.pack(pady=10)

        # Password
        self.password_entry = ctk.CTkEntry(self.frame, placeholder_text="Password", show="*", width=250, height=40)
        self.password_entry.pack(pady=10)

        # Login Key binding (Enter key)
        self.password_entry.bind("<Return>", lambda event: self.handle_login())

        # Buttons
        self.login_btn = ctk.CTkButton(self.frame, text="LOGIN", command=self.handle_login, width=250, height=40, font=("Roboto Bold", 14), fg_color=NEON_BLUE, text_color="black", hover_color="#00B8CC")
        self.login_btn.pack(pady=(30, 10))

        self.register_btn = ctk.CTkButton(self.frame, text="Create Account", command=self.handle_register, width=250, height=30, fg_color="transparent", text_color=NEON_BLUE, hover_color="#2D333B")
        self.register_btn.pack(pady=5)

    def handle_login(self):
        username = self.username_entry.get()
        password = self.password_entry.get()
        user_id = database.login_user(username, password)
        
        if user_id:
            self.user_id = user_id
            database.add_log("INFO", f"User '{username}' berhasil login.")
            self.master.destroy() # Tutup jendela login jika berhasil
        else:
            database.add_log("WARNING", f"Percobaan login gagal untuk user '{username}'.")
            messagebox.showerror("Login Gagal", "Username atau password salah.")

    def handle_register(self):
        username = self.username_entry.get()
        password = self.password_entry.get()
        
        if not username or not password:
            messagebox.showwarning("Input Kosong", "Username dan password tidak boleh kosong.")
            return

        if database.register_user(username, password):
            messagebox.showinfo("Sukses", "Registrasi berhasil! Silakan login.")
        else:
            messagebox.showerror("Registrasi Gagal", "Username sudah digunakan.")