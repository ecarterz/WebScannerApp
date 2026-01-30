
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import customtkinter as ctk
from PIL import Image, ImageTk
import threading
import os
import queue
import datetime
import concurrent.futures
import database
from urllib.parse import urlparse
from jinja2 import Environment, FileSystemLoader

# Impor fungsionalitas yang sudah dipisah
from core import crawler
from modules import security_headers, sensitive_files, directory_traversal, form_scanner, command_injection, sql_injection
from .scan_detail_window import ScanDetailWindow
from .cvss_utils import get_cvss_data, get_cvss_details, translate_cvss_vector

# Colors
NEON_BLUE = "#00E5FF"
DARK_GREY = "#222831"
LIGHT_GREY = "#393E46"

class WebScannerGUI:
    def __init__(self, master, user_id):
        self.master = master
        self.user_id = user_id
        master.title(f"Web Scanner (User ID: {self.user_id})")
        master.geometry("1100x800")

        self.setup_treeview_style()

        self.scan_results = []
        self.unique_findings = set()
        self.result_queue = queue.Queue()
        self.stop_event = threading.Event()
        
        # Main Layout
        self.tabview = ctk.CTkTabview(master, corner_radius=10, fg_color=DARK_GREY)
        self.tabview.pack(fill="both", expand=True, padx=20, pady=20)

        # Create Tabs
        self.scanner_tab = self.tabview.add("Scanner")
        self.history_tab = self.tabview.add("Riwayat Scan")
        self.settings_tab = self.tabview.add("Settings")
        self.about_tab = self.tabview.add("Tentang Aplikasi")
        
        self.setup_scanner_tab(self.scanner_tab)
        self.setup_settings_tab(self.settings_tab)
        self.setup_history_tab(self.history_tab)
        self.setup_about_tab(self.about_tab)
        self.master.after(100, self.process_queue)

    def setup_treeview_style(self):
        style = ttk.Style()
        style.theme_use("default")
        
        # Configure Treeview colors to match dark theme
        style.configure("Treeview", 
                        background=LIGHT_GREY, 
                        foreground="white", 
                        fieldbackground=LIGHT_GREY, 
                        borderwidth=0,
                        font=("Roboto", 10))
        
        style.map("Treeview", 
                  background=[("selected", NEON_BLUE)], 
                  foreground=[("selected", "black")])
        
        style.configure("Treeview.Heading", 
                        background=DARK_GREY, 
                        foreground="white", 
                        relief="flat",
                        font=("Roboto", 10, "bold"))
        
        style.map("Treeview.Heading", 
                  background=[("active", DARK_GREY)])

    def setup_scanner_tab(self, parent_frame):
        # -- Top Control Panel --
        control_frame = ctk.CTkFrame(parent_frame, fg_color="transparent")
        control_frame.pack(fill="x", pady=(0, 10))

        # Target Input
        input_frame = ctk.CTkFrame(control_frame, fg_color=LIGHT_GREY, corner_radius=10)
        input_frame.pack(side="left", fill="both", expand=True, padx=(0, 10))
        
        ctk.CTkLabel(input_frame, text="Target URL:", font=("Roboto", 12, "bold")).pack(side="left", padx=10, pady=10)
        
        self.url_entry = ctk.CTkEntry(input_frame, placeholder_text="http://example.com", width=300)
        self.url_entry.pack(side="left", fill="x", expand=True, padx=10, pady=10)
        self.url_entry.insert(0, "http://testphp.vulnweb.com/")
        
        self.scan_button = ctk.CTkButton(input_frame, text="🚀 Mulai Scan", command=self.start_scan_thread, fg_color=NEON_BLUE, text_color="black", hover_color="#00B8CC")
        self.scan_button.pack(side="left", padx=10)
        
        self.stop_button = ctk.CTkButton(input_frame, text="⏹️ Stop", command=self.stop_scan, state='disabled', fg_color="#FF5252", hover_color="#C62828")
        self.stop_button.pack(side="left", padx=10)

        # Crawler Settings
        crawl_frame = ctk.CTkFrame(control_frame, fg_color=LIGHT_GREY, corner_radius=10)
        crawl_frame.pack(side="left", fill="both")
        
        self.enable_crawler_var = ctk.BooleanVar(value=True)
        self.enable_crawler_check = ctk.CTkCheckBox(crawl_frame, text="Crawl", variable=self.enable_crawler_var, text_color="white", fg_color=NEON_BLUE)
        self.enable_crawler_check.pack(side="left", padx=10, pady=10)
        
        ctk.CTkLabel(crawl_frame, text="Max Pages:").pack(side="left", padx=(0, 5))
        self.max_pages_entry = ctk.CTkEntry(crawl_frame, width=50)
        self.max_pages_entry.pack(side="left", padx=(0, 10))
        self.max_pages_entry.insert(0, "5")

        # -- Scan Options --
        options_frame = ctk.CTkFrame(parent_frame, fg_color=LIGHT_GREY, corner_radius=10)
        options_frame.pack(fill="x", pady=(0, 10))
        
        ctk.CTkLabel(options_frame, text="Jenis Scan:", font=("Roboto", 12, "bold")).pack(side="left", padx=10, pady=10)
        
        self.security_headers_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(options_frame, text="Sec Headers", variable=self.security_headers_var, fg_color=NEON_BLUE).pack(side="left", padx=5)
        
        self.sensitive_files_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(options_frame, text="Sens Files", variable=self.sensitive_files_var, fg_color=NEON_BLUE).pack(side="left", padx=5)

        self.directory_traversal_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(options_frame, text="Dir Traversal", variable=self.directory_traversal_var, fg_color=NEON_BLUE).pack(side="left", padx=5)

        self.form_scanner_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(options_frame, text="Forms", variable=self.form_scanner_var, fg_color=NEON_BLUE).pack(side="left", padx=5)

        self.command_injection_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(options_frame, text="Cmd Injection", variable=self.command_injection_var, fg_color=NEON_BLUE).pack(side="left", padx=5)

        self.sql_injection_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(options_frame, text="SQLi", variable=self.sql_injection_var, fg_color=NEON_BLUE).pack(side="left", padx=5)


        # -- Results Area --
        results_frame = ctk.CTkFrame(parent_frame, fg_color="transparent")
        results_frame.pack(fill="both", expand=True)

        ctk.CTkLabel(results_frame, text="Log Hasil Pemindaian", font=("Roboto", 14, "bold"), text_color="white").pack(anchor="w", pady=(0, 5))

        # Using CTkTextbox (modern replacement for ScrolledText)
        self.results_text = ctk.CTkTextbox(results_frame, font=("Consolas", 12), text_color="#E0E0E0", fg_color="black")
        self.results_text.pack(fill="both", expand=True)
        self.results_text.configure(state="disabled")

        # -- Bottom Bar --
        bottom_frame = ctk.CTkFrame(parent_frame, fg_color="transparent")
        bottom_frame.pack(fill="x", pady=(10, 0))

        # Progress Bar
        self.progress_bar = ctk.CTkProgressBar(bottom_frame, orientation="horizontal", progress_color=NEON_BLUE)
        self.progress_bar.pack(side="left", fill="x", expand=True, padx=(0, 10))
        self.progress_bar.set(0)
        
        self.progress_label = ctk.CTkLabel(bottom_frame, text="0%", width=40)
        self.progress_label.pack(side="left")

        report_button = ctk.CTkButton(bottom_frame, text="Download Laporan", command=self.generate_report, fg_color=NEON_BLUE, text_color="black")
        report_button.pack(side="right")

    def setup_settings_tab(self, parent_frame):
        frame = ctk.CTkFrame(parent_frame, fg_color="transparent")
        frame.pack(fill="both", expand=True, padx=20, pady=20)
        
        # Grid config
        frame.columnconfigure(1, weight=1)

        ctk.CTkLabel(frame, text="Request Timeout (s):").grid(row=0, column=0, sticky="w", pady=10)
        self.timeout_entry = ctk.CTkEntry(frame)
        self.timeout_entry.grid(row=0, column=1, sticky="ew", padx=10)
        self.timeout_entry.insert(0, "10")

        ctk.CTkLabel(frame, text="User-Agent:").grid(row=1, column=0, sticky="w", pady=10)
        self.user_agent_entry = ctk.CTkEntry(frame)
        self.user_agent_entry.grid(row=1, column=1, sticky="ew", padx=10)
        self.user_agent_entry.insert(0, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

        ctk.CTkLabel(frame, text="Session Cookie:").grid(row=2, column=0, sticky="w", pady=10)
        self.cookie_entry = ctk.CTkEntry(frame)
        self.cookie_entry.grid(row=2, column=1, sticky="ew", padx=10)
        self.cookie_entry.insert(0, "PHPSESSID=a1b2c3d4e5; security=low")


        # CVSS Info Table (using Treeview styled earlier)
        ctk.CTkLabel(frame, text="Informasi Skor CVSS", font=("Roboto", 14, "bold")).grid(row=3, column=0, columnspan=2, sticky="w", pady=(20, 10))

        tree_frame = ctk.CTkFrame(frame, fg_color="transparent")
        tree_frame.grid(row=4, column=0, columnspan=2, sticky="nsew")
        frame.rowconfigure(4, weight=1)

        columns = ('vulnerability', 'score', 'level', 'vector')
        self.cvss_tree = ttk.Treeview(tree_frame, columns=columns, show='headings')
        self.cvss_tree.heading('vulnerability', text='Kerentanan')
        self.cvss_tree.heading('score', text='Skor')
        self.cvss_tree.heading('level', text='Level')
        self.cvss_tree.heading('vector', text='Vektor CVSS')

        self.cvss_tree.column('vulnerability', width=200)
        self.cvss_tree.column('score', width=50, anchor='center')
        self.cvss_tree.column('level', width=80, anchor='center')
        self.cvss_tree.column('vector', width=400)
        
        # Scrollbar for treeview
        vsb = ttk.Scrollbar(tree_frame, orient="vertical", command=self.cvss_tree.yview)
        self.cvss_tree.configure(yscrollcommand=vsb.set)
        
        self.cvss_tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        self.populate_cvss_info()

    def populate_cvss_info(self):       
        cvss_data = get_cvss_data()
        for vulnerability, details in cvss_data.items():
            self.cvss_tree.insert('', tk.END, values=(vulnerability, details['score'], details['level'], details['vector']))



    def setup_about_tab(self, parent_frame):
        about_content = """Aplikasi Pemindai Keamanan Web
================================

Deskripsi Umum:
Aplikasi ini adalah pemindai kerentanan keamanan web yang dirancang untuk mengotomatisasi proses identifikasi kerentanan umum pada situs web. Dibangun dengan Python dan antarmuka grafis (GUI) Tkinter, aplikasi ini bersifat modular, multi-threading, dan dilengkapi dengan fitur pelaporan profesional.

--------------------------------

Fitur Utama:

• Antarmuka Grafis (GUI): Mudah digunakan dengan tampilan berbasis tab untuk navigasi yang jelas.
• Mesin Pemindai Paralel: Mempercepat proses pemindaian dengan menjalankan beberapa tes secara bersamaan.
• Web Crawler: Menemukan halaman baru secara otomatis dalam domain target.
• Dukungan Otentikasi: Mampu memindai halaman yang memerlukan login menggunakan session cookie.
• Modul Deteksi Kerentanan:
  - SQL Injection
  - Command Injection
  - Directory Traversal
  - Cross-Site Scripting (XSS) pada form
  - Pencarian File Sensitif
  - Pemeriksaan Security Headers
• Pelaporan HTML: Menghasilkan laporan profesional yang mudah dibaca.
• Riwayat Scan & Skor CVSS: Menyimpan setiap hasil scan dan menilainya menggunakan standar CVSS v3.1.

--------------------------------

Cara Menggunakan Aplikasi:

1. Masukkan URL Target: Pada tab 'Scanner', masukkan URL lengkap dari situs web yang ingin Anda pindai.

2. Konfigurasi Scan:
   - Atur pengaturan crawler jika diperlukan (misalnya, jumlah maksimal halaman).
   - Pilih jenis-jenis kerentanan yang ingin diuji dengan mencentang kotak yang tersedia.
   - Pada tab 'Settings', Anda dapat menyesuaikan timeout, User-Agent, dan session cookie.

3. Mulai Pemindaian: Klik tombol "🚀 Mulai Scan" untuk memulai proses. Anda dapat memantau progresnya pada log di bawah.

4. Lihat Hasil: Setelah pemindaian selesai, Anda dapat melihat ringkasan temuan di log.

5. Buat Laporan atau Lihat Riwayat:
   - Klik "Generate Laporan HTML" untuk menyimpan laporan lengkap.
   - Buka tab "Riwayat Scan" untuk melihat daftar semua pemindaian yang pernah Anda lakukan. Klik dua kali pada salah satu item untuk melihat detailnya.

--------------------------------

Dibuat oleh: Hendryck Permana
"""
        # Using CTkTextbox for read-only about content
        about_text = ctk.CTkTextbox(parent_frame, wrap="word", font=("Roboto", 12), text_color="#E0E0E0", fg_color="transparent")
        about_text.pack(fill="both", expand=True, padx=20, pady=20)
        about_text.insert("0.0", about_content)
        about_text.configure(state="disabled")

    def setup_history_tab(self, parent_frame):
        top_frame = ctk.CTkFrame(parent_frame, fg_color="transparent")
        top_frame.pack(fill="x", pady=5)
        
        refresh_button = ctk.CTkButton(top_frame, text="🔄 Muat Ulang Riwayat", command=self.populate_history_view, fg_color=NEON_BLUE, text_color="black")
        refresh_button.pack(side="left")
        
        info_label = ctk.CTkLabel(top_frame, text="Klik dua kali pada item untuk melihat detail.", font=('Roboto', 10, 'italic'), text_color="gray")
        info_label.pack(side="right", padx=10)
        
        # History Table - Using Treeview with custom style
        columns = ('id', 'username', 'target', 'timestamp', 'score')
        self.history_tree = ttk.Treeview(parent_frame, columns=columns, show='headings')
        self.history_tree.heading('id', text='ID')
        self.history_tree.heading('username', text='User')
        self.history_tree.heading('target', text='URL Target')
        self.history_tree.heading('timestamp', text='Tanggal Scan')
        self.history_tree.heading('score', text='Skor Kerentanan')
        self.history_tree.column('id', width=50, anchor='center')
        self.history_tree.column('username', width=100, anchor='center')
        self.history_tree.column('score', width=120, anchor='center')
        
        self.history_tree.pack(fill="both", expand=True, pady=5)
        self.history_tree.bind("<Double-1>", self.show_scan_details)
        self.populate_history_view()

    def populate_history_view(self):
        for item in self.history_tree.get_children():
            self.history_tree.delete(item)
        history_data = database.get_scans_by_user(self.user_id)
        for row in history_data:
            self.history_tree.insert('', tk.END, values=row)

    def show_scan_details(self, event):
        selected_item = self.history_tree.focus()
        if not selected_item: return
        item_values = self.history_tree.item(selected_item, 'values')
        scan_id, target_url = item_values[0], item_values[2]
        findings = database.get_findings_by_scan_id(scan_id)
        if not findings:
            messagebox.showinfo("Info", f"Tidak ada temuan untuk Scan ID: {scan_id}")
            return
        ScanDetailWindow(self.master, scan_id, target_url, findings)

    def setup_tags(self):
        # Access internal Tkinter Text widget to support fonts
        # Colors: Green (Low), Orange (Medium), Red + Bold (High)
        try:
            # High Risk: Red + Bold
            self.results_text._textbox.tag_config("risk_high", foreground="#FF1744", font=("Consolas", 12, "bold"))
            
            # Medium Risk: Orange
            self.results_text._textbox.tag_config("risk_medium", foreground="#FF9100", font=("Consolas", 12, "bold"))
            
            # Low Risk: Green
            self.results_text._textbox.tag_config("risk_low", foreground="#00E676", font=("Consolas", 12, "bold"))
            
            # Info/Other
            self.results_text._textbox.tag_config("info", foreground="#40C4FF")
            self.results_text._textbox.tag_config("header", foreground="#B388FF", font=("Consolas", 12, "bold", "underline"))
            self.results_text._textbox.tag_config("vuln", foreground="#FF5252") # Generic vuln error
            self.results_text._textbox.tag_config("success", foreground="#69F0AE", font=("Consolas", 12, "bold"))
            
        except Exception as e:
            print(f"Error configuring tags: {e}")

    def log_message(self, message, tag=None):
        self.results_text.configure(state='normal')
        # Insert with tag
        # Note: CTkTextbox.insert signature is (index, text, tags=None)
        # But let's be safe and pass it as a 3rd arg if supported, or verify `insert` wrapper.
        # CTkTextbox.insert(self, index, text, tags=None)
        if tag:
            self.results_text.insert("end", message + "\n", tag)
        else:
            self.results_text.insert("end", message + "\n")
            
        self.results_text.configure(state='disabled')
        self.results_text.see("end")

    def process_queue(self):
        try:
            message, tag = self.result_queue.get_nowait()
            self.log_message(message, tag)
        except queue.Empty:
            pass
        finally:
            if hasattr(self, 'scan_thread') and self.scan_thread.is_alive():
                self.master.after(100, self.process_queue)
            else:
                if hasattr(self, 'scan_button'): self.scan_button.configure(state='normal')
                if hasattr(self, 'stop_button'): self.stop_button.configure(state='disabled')

    def start_scan_thread(self):
        url = self.url_entry.get().strip()
        if not url: return
        try:
            settings = {'timeout': int(self.timeout_entry.get()), 'headers': {'User-Agent': self.user_agent_entry.get()}}
            cookie_string = self.cookie_entry.get().strip()
            if cookie_string:
                try:
                    settings['cookies'] = dict(item.strip().split('=', 1) for item in cookie_string.split(';'))
                except ValueError:
                    messagebox.showerror("Error", "Format cookie salah. Gunakan 'key=value; key2=value2'.")
                    return
            enable_crawler = self.enable_crawler_var.get()
            max_pages = int(self.max_pages_entry.get()) if enable_crawler else 1
        except ValueError:
            messagebox.showerror("Error", "Timeout dan Maks. Halaman harus berupa angka."); return

        self.scan_results.clear(); self.unique_findings.clear()
        self.results_text.configure(state='normal')
        
        # CTkTextbox delete
        self.results_text.delete("0.0", "end") 
        self.setup_tags() # Re-configure tags if needed after delete/clear or just ensures init
        
        self.results_text.configure(state='disabled')
        self.stop_event.clear()
        self.scan_button.configure(state='disabled')
        self.stop_button.configure(state='normal')
        
        # CTkProgressBar uses 0.0 to 1.0
        self.progress_bar.set(0)
        self.progress_bar_val = 0 # Track value manually since we can't read .get() as easy for max
        self.max_pages = max_pages
        
        self.progress_label.configure(text="0%")

        self.scan_thread = threading.Thread(target=self.run_scans, args=(url, settings, enable_crawler, max_pages))
        self.scan_thread.daemon = True
        self.scan_thread.start()
        self.process_queue()

    def stop_scan(self):
        if hasattr(self, 'scan_thread') and self.scan_thread.is_alive():
            self.stop_event.set()
            self.result_queue.put(("[INFO] Proses scan dihentikan oleh pengguna.", 'info'))
            self.stop_button.configure(state='disabled')

    def run_scans(self, start_url, settings, enable_crawler, max_pages):
        database.add_log("INFO", f"Pemindaian dimulai untuk target: {start_url}")
        if not enable_crawler:
            self.progress_bar.set(0)
            self.result_queue.put((f"\n{'='*15} Memindai Halaman Tunggal: {start_url} {'='*15}", 'header'))
            self.scan_single_page(start_url, settings)
            self.progress_bar.set(1.0)
            self.progress_label.configure(text=f"{100} %")
        else:
            urls_to_visit = {start_url}
            visited_urls = set()
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
                while urls_to_visit and len(visited_urls) < max_pages and not self.stop_event.is_set():
                    current_urls = list(urls_to_visit)
                    urls_to_visit.clear()
                    future_to_url = {executor.submit(self.scan_and_discover, url, settings): url for url in current_urls}
                    for future in concurrent.futures.as_completed(future_to_url):
                        url = future_to_url[future]
                        if url in visited_urls: continue
                        # Logic flow correction: if we have visited max pages
                        if len(visited_urls) >= max_pages:
                            continue
                        visited_urls.add(url)
                        
                        current_value = len(visited_urls)
                        
                        # Calculate progress for CTk (0.0 - 1.0)
                        percentage = current_value / max_pages
                        self.progress_bar.set(percentage)
                        self.progress_label.configure(text=f"{min(percentage * 100, 100):.0f}%")
                        
                        try:
                            newly_discovered_links = future.result()
                            for link in newly_discovered_links:
                                if link not in visited_urls: urls_to_visit.add(link)
                        except Exception as exc:
                            self.result_queue.put((f"[ERROR] Terjadi masalah saat memindai {url}: {exc}", 'vuln'))

        if self.scan_results:
            scan_data = {"target_url": start_url, "scan_time": datetime.datetime.now(), "findings": self.scan_results}
            try:
                database.save_scan_to_history(self.user_id, scan_data, get_cvss_details)
                self.result_queue.put(("[INFO] Hasil pemindaian berhasil disimpan ke riwayat.", 'info'))
                last_scan_id = database.get_scans_by_user(self.user_id)[0][0]
                database.add_log("INFO", f"Pemindaian selesai untuk target: {start_url}", scan_id=last_scan_id)
            except Exception as e:
                self.result_queue.put((f"[ERROR] Gagal menyimpan riwayat: {e}", 'vuln'))
                database.add_log("ERROR", f"Gagal menyimpan riwayat scan untuk {start_url}: {e}")
        else:
            database.add_log("INFO", f"Pemindaian selesai tanpa temuan signifikan untuk: {start_url}")
        self.progress_bar.set(1.0)
        self.progress_label.configure(text="100%")
        self.result_queue.put(("\n--- PEMINDAIAN SELESAI ---", 'success'))

    def scan_and_discover(self, url, settings):
        self.result_queue.put((f"\n{'='*15} Memindai Halaman: {url} {'='*15}", 'header'))
        self.scan_single_page(url, settings)
        original_domain = urlparse(self.url_entry.get().strip()).netloc
        return crawler.discover_links(url, original_domain, settings)

    def scan_single_page(self, url, settings):
        if self.stop_event.is_set(): return

        scanners_to_run = [
            (self.security_headers_var, security_headers),
            (self.sensitive_files_var, sensitive_files),
            (self.directory_traversal_var, directory_traversal),
            (self.form_scanner_var, form_scanner),
            (self.command_injection_var, command_injection),
            (self.sql_injection_var, sql_injection)
        ]

        for var, scanner_module in scanners_to_run:
            if self.stop_event.is_set(): return
            if var.get():
                module_name = scanner_module.__name__.split('.')[-1]
                self.result_queue.put((f"  -> Menjalankan modul: {module_name}...", 'info'))
                try:
                    results = scanner_module.check(url, settings)
                    if not results: continue
                    if not isinstance(results, list): results = [results]
                    for finding in results:
                        if finding:
                            finding_tuple = tuple(sorted(finding.items()))
                            if finding_tuple not in self.unique_findings:
                                self.unique_findings.add(finding_tuple)
                                self.scan_results.append(finding)
                                risk_tag_map = {
                                    'Tinggi': 'risk_high',
                                    'Sedang': 'risk_medium',
                                    'Rendah': 'risk_low'
                                }
                                risk = finding.get('risk', 'Rendah')
                                tag = risk_tag_map.get(risk, 'info')
                                # Menggunakan affected_url jika ada, jika tidak, kembali ke url
                                affected_url = finding.get('affected_url') or finding.get('url', url)
                                log_message = f"  [{risk.upper()}] {finding['vulnerability']} di {affected_url}"
                                self.result_queue.put((log_message, tag))
                except Exception as e:
                    self.result_queue.put((f"  [ERROR] Gagal menjalankan modul {module_name}: {e}", 'vuln'))

    def generate_report(self):
        if not self.scan_results:
            messagebox.showinfo("Info", "Tidak ada hasil untuk dibuat laporan. Jalankan scan terlebih dahulu.")
            return
        filepath = filedialog.asksaveasfilename(defaultextension=".html", filetypes=[("HTML Files", "*.html")], title="Simpan Laporan HTML")
        if not filepath: return
        
        report_findings = []
        for f in self.scan_results:
            finding_data = dict(f)
            finding_data['mitigation'] = database.suggest_recommendation_by_name(f['vulnerability'])
            cvss_score, cvss_level, cvss_vector = get_cvss_details(f['vulnerability'])
            finding_data['cvss_score'] = cvss_score
            finding_data['cvss_level'] = cvss_level
            finding_data['cvss_vector'] = cvss_vector
            finding_data['cvss_explanation'] = translate_cvss_vector(cvss_vector)
            report_findings.append(finding_data)

        env = Environment(loader=FileSystemLoader('.'))
        template = env.get_template("template.html")
        template_data = {
            "target_url": self.url_entry.get(),
            "scan_time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "findings": report_findings
        }
        html_output = template.render(template_data)
        try:
            with open(filepath, 'w', encoding='utf-8') as f: f.write(html_output)
            messagebox.showinfo("Sukses", f"Laporan berhasil disimpan di:\n{filepath}")
        except Exception as e:
            messagebox.showerror("Error", f"Gagal menyimpan laporan: {e}")
