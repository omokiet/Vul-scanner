import httpx
from bs4 import BeautifulSoup

async def get_fingerprint(target_url: str):
    if not target_url.startswith('http'):
        target_url = 'http://' + target_url

    detected = set()
    server_header = "Unknown"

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

        # Meta generator check
        generator_meta = soup.find('meta', attrs={'name': lambda x: x and x.lower() == 'generator'})
        if generator_meta and generator_meta.get('content'):
            detected.add(f"Generator: {generator_meta['content']}")

        # HTML Signature checks
        if 'wp-content' in html_content or 'wp-includes' in html_content:
            detected.add("CMS: WordPress")
        if 'Joomla!' in response.text or 'option=com_' in html_content:
            detected.add("CMS: Joomla")
        if 'Drupal' in response.text or 'sites/all' in html_content:
            detected.add("CMS: Drupal")
        if 'laravel_session' in response.headers.get('Set-Cookie', ''):
            detected.add("Framework: Laravel")
        if 'csrftoken' in response.headers.get('Set-Cookie', ''):
            detected.add("Framework: Django")
        if 'react' in html_content or 'data-reactroot' in html_content:
            detected.add("Frontend: React")
        if 'vue' in html_content or 'data-v-' in html_content:
            detected.add("Frontend: Vue.js")

        return {
            "target": target_url,
            "server_header": server_header,
            "technologies": list(detected)
        }
    except Exception as e:
        return {"error": f"Lỗi nhận diện công nghệ: {str(e)}"}
