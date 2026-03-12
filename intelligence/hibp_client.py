import os
import requests
from typing import Dict, Any

API_KEY = os.getenv("HIBP_API_KEY")
BASE = "https://haveibeenpwned.com/api/v3"
HEADERS = {"hibp-api-key": API_KEY} if API_KEY else {}


def breach_count(domain: str) -> Dict[str, Any]:
    if not API_KEY:
        return {"error": "HIBP_API_KEY not set"}
    try:
        resp = requests.get(f"{BASE}/breachedaccount/{domain}", headers=HEADERS, params={"truncateResponse": "true"}, timeout=8)
        if resp.status_code == 404:
            return {"breaches": []}
        resp.raise_for_status()
        data = resp.json()
        return {"breaches": data, "count": len(data)}
    except Exception as exc:
        return {"error": str(exc)}
