# modules/command_injection.py
import requests
import time
from urllib.parse import urlparse, parse_qs, urlencode

def check(url, settings):
    """
    Mencoba melakukan serangan Command Injection dasar berbasis waktu.
    Mengembalikan sebuah dictionary jika kerentanan ditemukan, atau None jika tidak.
    """
    payloads = {
        "| ping -n 6 127.0.0.1": 5, # Windows
        "&& ping -n 6 127.0.0.1": 5, # Windows
        "; sleep 5": 5, # Linux/Unix
        "| sleep 5": 5, # Linux/Unix
    }
    
    parsed_url = urlparse(url)
    query_params = parse_qs(parsed_url.query)

    if not query_params:
        return None
        
    for param in query_params:
        original_value = query_params[param][0]
        
        for payload, delay in payloads.items():
            test_params = query_params.copy()
            test_params[param] = original_value + payload
            test_url = parsed_url._replace(query=urlencode(test_params, doseq=True)).geturl()
            
            # Blok try...except harus berada di dalam loop ini
            try:
                request_settings = settings.copy()
                request_settings['timeout'] = delay + 5
                
                start_time = time.time()
                requests.get(test_url, **request_settings)
                end_time = time.time()
                
                if (end_time - start_time) >= delay:
                    return {
                        "affected_url": url,
                        "vulnerability": "Command Injection",
                        "details": f"Parameter '{param}' berpotensi rentan. Aplikasi mengalami delay setelah disuntik payload: '{payload}'",
                        "risk": "Tinggi",
                        "payload": payload
                    }
            except requests.exceptions.RequestException:
                # 'continue' harus berada di sini, di dalam loop
                continue
            
    # return None harus berada di luar semua loop, di akhir fungsi
    return None