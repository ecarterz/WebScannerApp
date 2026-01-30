
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import customtkinter as ctk
import datetime
from jinja2 import Environment, FileSystemLoader
import database
from .cvss_utils import get_cvss_details, translate_cvss_vector

# Colors
NEON_BLUE = "#00E5FF"
DARK_GREY = "#222831"
LIGHT_GREY = "#393E46"

class ScanDetailWindow(ctk.CTkToplevel):
    def __init__(self, master, scan_id, target_url, findings):
        super().__init__(master)
        self.title(f"Detail Scan #{scan_id} - {target_url}")
        self.geometry("900x700")
        self.findings = findings
        self.target_url = target_url
        
        # Bring window to front
        self.after(100, self.lift)

        main_frame = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        main_frame.pack(fill="both", expand=True, padx=20, pady=20)

        # -- Toolbar --
        button_frame = ctk.CTkFrame(main_frame, fg_color="transparent")
        button_frame.pack(pady=(0, 10), fill="x")
        
        score_button = ctk.CTkButton(button_frame, text="Tampilkan Kalkulasi Skor", command=self.show_score_calculation, fg_color=NEON_BLUE, text_color="black")
        score_button.pack(side="left", padx=(0, 10))
        
        report_button = ctk.CTkButton(button_frame, text="Generate Laporan HTML", command=self.generate_report, fg_color="#4CAF50", hover_color="#388E3C")
        report_button.pack(side="left")

        # -- Findings List (Treeview) --
        ctk.CTkLabel(main_frame, text="Temuan Kerentanan", font=("Roboto", 14, "bold")).pack(anchor="w", pady=(10, 5))
        
        findings_frame = ctk.CTkFrame(main_frame, fg_color="transparent")
        findings_frame.pack(fill="both", expand=True, pady=(0, 10))

        columns = ('risk', 'vulnerability', 'url')
        self.findings_tree = ttk.Treeview(findings_frame, columns=columns, show='headings')
        self.findings_tree.heading('risk', text='Risiko')
        self.findings_tree.heading('vulnerability', text='Kerentanan')
        self.findings_tree.heading('url', text='URL Terkena')
        self.findings_tree.column('risk', width=80, anchor='center')
        self.findings_tree.column('vulnerability', width=250)
        self.findings_tree.column('url', width=350)
        
        # Scrollbar
        vsb = ttk.Scrollbar(findings_frame, orient="vertical", command=self.findings_tree.yview)
        self.findings_tree.configure(yscrollcommand=vsb.set)
        
        self.findings_tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        
        self.findings_tree.bind("<<TreeviewSelect>>", self.show_finding_details)


        # -- Details Pane --
        ctk.CTkLabel(main_frame, text="Detail dan Rekomendasi Mitigasi", font=("Roboto", 14, "bold")).pack(anchor="w", pady=(10, 5))
        
        self.detail_text = ctk.CTkTextbox(main_frame, wrap="word", font=("Consolas", 12), text_color="#E0E0E0", fg_color="black", height=200)
        self.detail_text.pack(fill="both", expand=True)
        self.detail_text.configure(state="disabled")
        
        self.populate_findings_tree()
        # self.grab_set() # Optional: Modal behavior

    def populate_findings_tree(self):
        # We don't have tags in styling the same way, but Treeview tags support colors manually via tag_configure
        # Since we set global style, we need to ensure these specific tags work
        risk_colors = {'Tinggi': '#FF5252', 'Sedang': "#FFD740", 'Rendah': '#69F0AE'}
        
        for i, finding in enumerate(self.findings):
            risk = finding['risk']
            tag_name = f'risk_{risk.lower()}'
            # For treeview, we can still use tag_configure on the instance!
            # Note: bg color might conflict with selection, check visual.
            # Using foreground color is safer for dark theme.
            self.findings_tree.tag_configure(tag_name, foreground=risk_colors.get(risk, "white"))
            self.findings_tree.insert('', tk.END, values=(risk, finding['vulnerability'], finding['affected_url']), iid=i, tags=(tag_name,))

    def show_finding_details(self, event):
        selected_item_iid = self.findings_tree.focus()
        if not selected_item_iid: return
        
        finding = self.findings[int(selected_item_iid)]
        recommendation = database.suggest_recommendation_by_name(finding['vulnerability'])
        
        details_content = f"""KERENTANAN:
{finding['vulnerability']}

RISIKO:
{finding['risk']}

URL:
{finding['affected_url']}

DETAIL TEKNIS:
{finding['details']}

PAYLOAD:
{finding.get('payload', 'N/A')}

========================================

REKOMENDASI MITIGASI:
{recommendation}
"""
        self.detail_text.configure(state='normal')
        self.detail_text.delete("0.0", "end")
        self.detail_text.insert("0.0", details_content)
        self.detail_text.configure(state='disabled')

    def show_score_calculation(self):
        highest_score = 0.0
        highest_level = 'None'
        
        calculation_text = "KALKULASI SKOR KERENTANAN (BERDASARKAN CVSS v3.1)\n"
        calculation_text += "=======================================================\n\n"
        
        for finding in self.findings:
            vulnerability_name = finding.get('vulnerability', 'Unknown')
            cvss_score, cvss_level, _ = get_cvss_details(vulnerability_name)
            
            if cvss_score > highest_score:
                highest_score = cvss_score
                highest_level = cvss_level
            
            calculation_text += f"- {vulnerability_name} ({cvss_level}): {cvss_score}\n"
            
        calculation_text += "\n=======================================================\n"
        calculation_text += f"SKOR CVSS KESELURUHAN: {highest_score} ({highest_level})\n"
        calculation_text += "(Skor keseluruhan diambil dari skor kerentanan tertinggi yang ditemukan)"

        self.detail_text.configure(state='normal')
        self.detail_text.delete("0.0", "end")
        self.detail_text.insert("0.0", calculation_text)
        self.detail_text.configure(state='disabled')

    def generate_report(self):
        if not self.findings:
            messagebox.showinfo("Info", "Tidak ada hasil untuk dibuat laporan.")
            return
        filepath = filedialog.asksaveasfilename(defaultextension=".html", filetypes=[("HTML Files", "*.html")], title="Simpan Laporan HTML")
        if not filepath: return
        
        # Extract unique findings from the list of dictionaries
        unique_findings_list = []
        seen_findings = set()
        for finding in self.findings:
            # Create a frozenset of items to make it hashable
            finding_tuple = tuple(sorted(finding.items()))
            if finding_tuple not in seen_findings:
                seen_findings.add(finding_tuple)
                unique_findings_list.append(finding)

        report_findings = []
        for f in unique_findings_list:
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
            "target_url": self.target_url,
            "scan_time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "findings": report_findings
        }
        html_output = template.render(template_data)
        try:
            with open(filepath, 'w', encoding='utf-8') as f: f.write(html_output)
            messagebox.showinfo("Sukses", f"Laporan berhasil disimpan di:\n{filepath}")
        except Exception as e:
            messagebox.showerror("Error", f"Gagal menyimpan laporan: {e}")
