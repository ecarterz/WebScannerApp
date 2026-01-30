
def get_cvss_data():
    """Mengembalikan data CVSS terpusat."""
    return {
        'SQL Injection': {'score': 9.8, 'level': 'Critical', 'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'},
        'Command Injection': {'score': 9.8, 'level': 'Critical', 'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'},
        'Directory Traversal': {'score': 7.5, 'level': 'High', 'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'},
        'XSS in form': {'score': 8.8, 'level': 'High', 'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H'},
        'Sensitive File Exposed': {'score': 5.3, 'level': 'Medium', 'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N'},
        'Missing Security Header': {'score': 5.3, 'level': 'Medium', 'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N'},
        'Insecure Cookie Flags': {'score': 3.1, 'level': 'Low', 'vector': 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N'},
        'Weak HSTS Policy': {'score': 3.7, 'level': 'Low', 'vector': 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N'},
    }

def get_cvss_details(vulnerability_name):
    """
    Mencari detail CVSS untuk nama kerentanan tertentu.
    Fungsi ini melakukan pencocokan parsial (case-insensitive).
    """
    cvss_data = get_cvss_data()
    
    # Pencocokan nama yang lebih fleksibel
    name_lower = vulnerability_name.lower()
    
    # Coba pencocokan langsung terlebih dahulu
    if vulnerability_name in cvss_data:
        details = cvss_data[vulnerability_name]
        return details['score'], details['level'], details['vector']
        
    # Jika tidak, coba pencocokan parsial
    for key, details in cvss_data.items():
        if key.lower() in name_lower:
            return details['score'], details['level'], details['vector']
            
    # Fallback jika tidak ada yang cocok
    return 0.0, 'None', 'N/A'

def translate_cvss_vector(vector_string):
    """Menerjemahkan string vektor CVSS menjadi deskripsi yang mudah dibaca."""
    if not vector_string or vector_string == 'N/A':
        return "Informasi vektor tidak tersedia."

    # Kamus frasa untuk membangun kalimat naratif
    phrases = {
        'AV': {
            'N': 'Kerentanan dapat dieksploitasi dari jarak jauh melalui jaringan',
            'A': 'Penyerang harus berada di jaringan yang berdekatan (misalnya, LAN atau WiFi yang sama) untuk mengeksploitasi kerentanan ini',
            'L': 'Penyerang memerlukan akses lokal ke sistem (misalnya, dari keyboard atau konsol) untuk mengeksploitasi kerentanan ini',
            'P': 'Penyerang memerlukan akses fisik ke komponen yang rentan untuk melakukan eksploitasi'
        },
        'AC': {
            'L': ', dengan kompleksitas serangan yang rendah (mudah dieksploitasi)',
            'H': ', namun kompleksitas serangannya tinggi (sulit dieksploitasi karena memerlukan kondisi khusus)'
        },
        'PR': {
            'N': ', tanpa memerlukan hak akses (autentikasi) apa pun',
            'L': ' dan memerlukan hak akses tingkat rendah (sebagai pengguna biasa)',
            'H': ' dan memerlukan hak akses tingkat tinggi (sebagai administrator)'
        },
        'UI': {
            'N': '. Tidak diperlukan interaksi dari pengguna lain',
            'R': '. Eksploitasi ini memerlukan interaksi dari pengguna lain (misalnya, mengklik tautan berbahaya)'
        },
        'S': {
            'U': 'Dampak dari eksploitasi ini terbatas pada komponen yang rentan itu sendiri',
            'C': 'Eksploitasi ini dapat memengaruhi komponen lain di luar lingkup keamanan komponen yang rentan'
        },
        'C': {'H': 'sepenuhnya mengambil data (kerahasiaan tinggi)', 'L': 'mengambil sebagian data (kerahasiaan rendah)', 'N': None},
        'I': {'H': 'sepenuhnya mengubah data (integritas tinggi)', 'L': 'mengubah sebagian data (integritas rendah)', 'N': None},
        'A': {'H': 'membuat sistem tidak tersedia (ketersediaan tinggi)', 'L': 'mengurangi performa atau mengganggu ketersediaan sistem (ketersediaan rendah)', 'N': None}
    }

    # Parsing vektor
    parts = vector_string.split('/')
    if "CVSS:3.1" in parts[0]:
        parts = parts[1:]

    metrics = {}
    for part in parts:
        try:
            key, value = part.split(':')
            metrics[key] = value
        except ValueError:
            continue

    # Membangun kalimat
    sentence = []
    sentence.append(phrases['AV'].get(metrics.get('AV'), ''))
    sentence.append(phrases['AC'].get(metrics.get('AC'), ''))
    sentence.append(phrases['PR'].get(metrics.get('PR'), ''))
    sentence.append(phrases['UI'].get(metrics.get('UI'), ''))
    
    # Menggabungkan dampak (Confidentiality, Integrity, Availability)
    impacts = [
        phrases['C'].get(metrics.get('C')),
        phrases['I'].get(metrics.get('I')),
        phrases['A'].get(metrics.get('A'))
    ]
    valid_impacts = [i for i in impacts if i]

    if valid_impacts:
        impact_string = ", ".join(valid_impacts)
        sentence.append(f". Jika berhasil, penyerang dapat {impact_string}.")
    else:
        sentence.append(". Eksploitasi ini tidak memiliki dampak langsung pada kerahasiaan, integritas, atau ketersediaan data.")

    return ''.join(sentence).replace(" ,", ",").replace(" .", ".").strip()
