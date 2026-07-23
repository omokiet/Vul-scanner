import os
import json
import httpx
from bs4 import BeautifulSoup

FINGERPRINTS_FILE = os.path.join(os.path.dirname(__file__), "..", "data", "fingerprints.json")

def load_fingerprints():
    if os.path.exists(FINGERPRINTS_FILE):
        with open(FINGERPRINTS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {
        "cms": {"WordPress": ["wp-content"], "Joomla": ["Joomla!"], "Drupal": ["Drupal"]},
        "frameworks": {"Laravel": ["laravel_session"], "Django": ["csrftoken"], "React": ["react"]}
    }

async def get_fingerprint(target_url: str):
    if not target_url.startswith('http'):
        target_url = 'http://' + target_url

    detected = set()
    server_header = "Unknown"
    patterns = load_fingerprints()

    try:
        async with httpx.AsyncClient(verify=False, follow_redirects=True, timeout=5.0) as client:
            response = await client.get(target_url)
            headers = response.headers
            html_content = response.text.lower()
            soup = BeautifulSoup(response.text, 'html.parser')

        if 'Server' in headers:
            server_header = headers['Server']
            detected.add(f"Server: {server_header}")

        if 'X-Powered-By' in headers:
            detected.add(f"X-Powered-By: {headers['X-Powered-By']}")

        generator_meta = soup.find('meta', attrs={'name': lambda x: x and x.lower() == 'generator'})
        if generator_meta and generator_meta.get('content'):
            detected.add(f"Generator: {generator_meta['content']}")

        # Match CMS patterns
        for cms_name, cms_sigs in patterns.get("cms", {}).items():
            if any(sig.lower() in html_content for sig in cms_sigs):
                detected.add(f"CMS: {cms_name}")

        # Match Framework patterns
        for fw_name, fw_sigs in patterns.get("frameworks", {}).items():
            if any(sig.lower() in html_content or sig.lower() in str(headers).lower() for sig in fw_sigs):
                detected.add(f"Framework: {fw_name}")

        return {
            "target": target_url,
            "server_header": server_header,
            "technologies": list(detected)
        }
    except Exception as e:
        return {"error": f"Lỗi nhận diện công nghệ: {str(e)}"}
