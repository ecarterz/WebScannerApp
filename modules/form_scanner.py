# modules/form_scanner.py
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin
import database

def get_form_details(form):
    """Mengekstrak detail dari sebuah tag form HTML. Fungsi ini tidak perlu diubah."""
    details = {}
    details["action"] = form.attrs.get("action", "").lower()
    details["method"] = form.attrs.get("method", "get").lower()
    details["inputs"] = []
    for input_tag in form.find_all(["input", "textarea"]):
        input_type = input_tag.attrs.get("type", "text")
        input_name = input_tag.attrs.get("name")
        input_value = input_tag.attrs.get("value", "")
        details["inputs"].append({"type": input_type, "name": input_name, "value": input_value})
    return details

def check(url, settings, scan_id=None):
    """
    Memindai semua formulir di halaman untuk XSS dan SQLi.
    Mengembalikan sebuah LIST berisi dictionary untuk setiap kerentanan yang ditemukan.
    """
    # List ini akan menampung semua dictionary kerentanan yang kita temukan.
    vulnerability_findings = []
    
    try:
        response = requests.get(url, **settings, verify=False)
        soup = BeautifulSoup(response.content, "lxml")
        forms = soup.find_all("form")
    except requests.RequestException:
        # Jika halaman tidak bisa diakses, kita tidak bisa scan form.
        return []

    # Iterasi melalui setiap formulir yang ditemukan di halaman
    for form in forms:
        form_details = get_form_details(form)
        action_url = urljoin(url, form_details["action"])
        method = form_details["method"]
        inputs = form_details["inputs"]

        # --- Test untuk SQL Injection ---
        sqli_payload = "' OR '1'='1"
        data_to_submit = {}
        for inp in inputs:
            if inp.get("name"):
                if inp["type"] in ["text", "search", "email", "password", "textarea"]:
                    data_to_submit[inp["name"]] = sqli_payload
                else:
                    data_to_submit[inp["name"]] = inp.get("value", "test")
        
        try:
            res_sqli = requests.post(action_url, data=data_to_submit, **settings) if method == "post" else requests.get(action_url, params=data_to_submit, **settings)
            sql_errors = ["you have an error in your sql syntax", "unclosed quotation mark", "supplied argument is not a valid mysql"]
            if any(error in res_sqli.text.lower() for error in sql_errors):
                # Temuan! Tambahkan dictionary ke list kita.
                vulnerability_findings.append({
                    "affected_url": action_url,
                    "vulnerability": "SQL Injection (Form-Based)",
                    "details": f"Formulir yang mengirim ke '{action_url}' menunjukkan pesan error SQL.",
                    "risk": "Tinggi",
                    "payload": sqli_payload
                })
        except requests.RequestException:
            # Abaikan jika ada error koneksi saat submit form
            pass

        # --- Test untuk Cross-Site Scripting (XSS) ---
        xss_payload = "<script>alert('PenTestTool')</script>"
        data_to_submit_xss = {}
        for inp in inputs:
             if inp.get("name"):
                if inp["type"] in ["text", "search", "email", "password", "textarea"]:
                    data_to_submit_xss[inp["name"]] = xss_payload
                else:
                    data_to_submit_xss[inp["name"]] = inp.get("value", "test")
        
        try:
            res_xss = requests.post(action_url, data=data_to_submit_xss, **settings) if method == "post" else requests.get(action_url, params=data_to_submit_xss, **settings)
            if xss_payload in res_xss.text:
                # Temuan! Tambahkan dictionary ke list kita.
                vulnerability_findings.append({
                    "affected_url": action_url,
                    "vulnerability": "Cross-Site Scripting (XSS)",
                    "details": f"Formulir yang mengirim ke '{action_url}' memantulkan payload XSS.",
                    "risk": "Sedang",
                    "payload": xss_payload
                })
                # Auto-save mitigation recommendation to DB
                try:
                    rec = database.suggest_recommendation_by_name("Cross-Site Scripting (XSS)")
                    database.insert_mitigation(None, "Cross-Site Scripting (XSS)", "Sedang", rec)
                except Exception:
                    pass
        except requests.RequestException:
            # Abaikan jika ada error koneksi saat submit form
            pass

    # Kembalikan list yang berisi semua temuan dari semua form.
    # --- Auto-save mitigations for findings (added by assistant) ---
    try:
        for vf in vulnerability_findings:
            name = vf.get('vulnerability') or vf.get('name') or 'Unknown'
            risk = vf.get('risk') or vf.get('risk_level') or 'Medium'
            rec = database.suggest_recommendation_by_name(name)
            # scan_id may be provided by caller; pass it through so mitigations link to the scan
            database.insert_mitigation(scan_id, name, risk, rec)
    except Exception:
        pass

        return vulnerability_findings