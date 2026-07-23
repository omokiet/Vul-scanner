import httpx

async def resolve_target_url(client: httpx.AsyncClient, target: str) -> str:
    if target.startswith("http://") or target.startswith("https://"):
        return target
    
    https_url = f"https://{target}"
    try:
        resp = await client.head(https_url, timeout=3.0)
        if resp.status_code < 500:
            return https_url
    except Exception:
        pass

    return f"http://{target}"
