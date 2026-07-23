import os
import httpx
import asyncio
from scanner.utils import resolve_target_url

WORDLIST_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "wordlists", "directories.txt")

def load_wordlist():
    if os.path.exists(WORDLIST_PATH):
        with open(WORDLIST_PATH, "r", encoding="utf-8") as f:
            return [line.strip() for line in f if line.strip()]
    return ['admin', 'login', 'dashboard', 'uploads', 'images', 'backup', 'db', 'api', 'v1', 'v2', 'test', 'config.php', 'wp-admin', '.env', '.git', 'phpmyadmin', 'robots.txt']

async def check_security_headers(target_url: str):
    security_headers = [
        "Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options",
        "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"
    ]

    try:
        async with httpx.AsyncClient(verify=False, follow_redirects=True, timeout=6.0) as client:
            url = await resolve_target_url(client, target_url)
            response = await client.get(url)
            response_headers = response.headers

        present = []
        missing = []

        for header in security_headers:
            if header in response_headers:
                present.append(f"{header}: {response_headers[header]}")
            else:
                missing.append(header)

        return {
            "target": url,
            "present_headers": present,
            "missing_headers": missing,
            "total_missing": len(missing)
        }
    except httpx.ReadTimeout:
        return {"error": "Mục tiêu mở cổng nhưng bỏ rơi request HTTP (Timeout / Firewall Block)"}
    except Exception as e:
        return {"error": f"Không thể kết nối đến mục tiêu: {str(e)}"}

async def check_directory(client: httpx.AsyncClient, semaphore: asyncio.Semaphore, base_url: str, directory: str):
    url = f"{base_url}/{directory}"
    async with semaphore:
        try:
            response = await client.get(url)
            if response.status_code in [200, 301, 302, 403]:
                return {"path": url, "status": response.status_code}
        except Exception:
            pass
        return None

async def enumerate_directories(target_url: str):
    wordlist = load_wordlist()
    found_directories = []
    semaphore = asyncio.Semaphore(10)

    async with httpx.AsyncClient(verify=False, follow_redirects=True, timeout=5.0) as client:
        base_url = (await resolve_target_url(client, target_url)).rstrip('/')
        tasks = [check_directory(client, semaphore, base_url, d) for d in wordlist]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for res in results:
            if isinstance(res, dict) and res is not None:
                found_directories.append(res)

    return found_directories
