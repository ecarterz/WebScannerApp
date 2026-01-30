# modules/security_headers.py
import requests

def check(url, settings):
    """
    Memeriksa header keamanan.
    Mengembalikan sebuah LIST berisi dictionary untuk setiap kerentanan yang ditemukan.
    """
    findings = []
    try:
        response = requests.get(url, **settings, verify=False)
        headers = response.headers

        # Check for missing security headers
        important_headers = {
            'Content-Security-Policy': headers.get('Content-Security-Policy'),
            'X-Content-Type-Options': headers.get('X-Content-Type-Options'),
            'X-Frame-Options': headers.get('X-Frame-Options'),
            'Strict-Transport-Security': headers.get('Strict-Transport-Security'),
        }
        
        missing = [h for h, found in important_headers.items() if not found]
        
        if missing:
            findings.append({
                "affected_url": url,
                "vulnerability": "Missing Security Headers",
                "details": f"Header penting berikut tidak ditemukan: {', '.join(missing)}",
                "risk": "Sedang",
                "payload": ", ".join(missing)
            })

        # Check for Server header
        if 'Server' in headers:
            findings.append({
                "affected_url": url,
                "vulnerability": "Server Header Exposed",
                "details": f"Header 'Server' terekspos: {headers['Server']}",
                "risk": "Rendah",
                "payload": headers['Server']
            })
            
    except requests.RequestException:
        return []
        
    return findings