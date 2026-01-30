# core/crawler.py
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse

def discover_links(url, original_domain, settings):
    """Mengambil semua link dari halaman yang berada dalam scope domain."""
    links = set()
    try:
        response = requests.get(url, **settings, verify=False)
        soup = BeautifulSoup(response.content, "lxml")
        for a_tag in soup.find_all("a", href=True):
            href = a_tag['href']
            if not href or href.startswith("#") or href.startswith("mailto:"):
                continue
            
            absolute_link = urljoin(url, href)
            
            if urlparse(absolute_link).netloc == original_domain:
                links.add(absolute_link)
    except requests.RequestException:
        # Gagal mengambil link bisa diabaikan secara diam-diam
        pass
    return links