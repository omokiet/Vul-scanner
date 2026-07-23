import os
import socket
import httpx
import asyncio

WORDLIST_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "wordlists", "subdomains.txt")

def load_subdomain_wordlist():
    if os.path.exists(WORDLIST_PATH):
        with open(WORDLIST_PATH, "r", encoding="utf-8") as f:
            return [line.strip() for line in f if line.strip()]
    return ['www', 'mail', 'remote', 'blog', 'webmail', 'server', 'ns1', 'ns2', 'smtp', 'vpn', 'api', 'dev']

async def fetch_crt_sh(client: httpx.AsyncClient, domain: str) -> set:
    subdomains = set()
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        resp = await client.get(url, timeout=5.0)
        if resp.status_code == 200:
            for entry in resp.json():
                name = entry.get('name_value', '')
                for line in name.split('\n'):
                    if '*' not in line and line.endswith(domain):
                        subdomains.add(line.strip())
    except Exception:
        pass
    return subdomains

async def fetch_hackertarget(client: httpx.AsyncClient, domain: str) -> set:
    subdomains = set()
    url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
    try:
        resp = await client.get(url, timeout=5.0)
        if resp.status_code == 200 and "error" not in resp.text:
            for line in resp.text.split('\n'):
                parts = line.split(',')
                if len(parts) > 0 and parts[0].endswith(domain):
                    subdomains.add(parts[0].strip())
    except Exception:
        pass
    return subdomains

async def dns_bruteforce_single(semaphore: asyncio.Semaphore, sub: str, domain: str) -> str | None:
    full_domain = f"{sub}.{domain}"
    async with semaphore:
        try:
            await asyncio.to_thread(socket.gethostbyname, full_domain)
            return full_domain
        except Exception:
            return None

async def enumerate_subdomains(domain: str):
    clean_domain = domain.replace("https://", "").replace("http://", "").split("/")[0]
    
    async with httpx.AsyncClient(verify=False) as client:
        crt_task = fetch_crt_sh(client, clean_domain)
        ht_task = fetch_hackertarget(client, clean_domain)
        
        wordlist = load_subdomain_wordlist()
        semaphore = asyncio.Semaphore(20)
        brute_tasks = [dns_bruteforce_single(semaphore, w, clean_domain) for w in wordlist]
        
        results = await asyncio.gather(crt_task, ht_task, *brute_tasks, return_exceptions=True)

    all_subdomains = set()
    for res in results:
        if isinstance(res, set):
            all_subdomains.update(res)
        elif isinstance(res, str) and res is not None:
            all_subdomains.add(res)

    return {
        "domain": clean_domain,
        "total": len(all_subdomains),
        "subdomains": list(all_subdomains)
    }
