import os
import requests
from typing import List, Dict, Any

API_KEY = os.getenv("SHODAN_API_KEY")
BASE = "https://api.shodan.io"


def shodan_lookup(target: str) -> Dict[str, Any]:
    if not API_KEY:
        return {"error": "SHODAN_API_KEY not set"}
    try:
        resp = requests.get(f"{BASE}/shodan/host/{target}", params={"key": API_KEY}, timeout=8)
        if resp.status_code != 200:
            return {"error": resp.text}
        data = resp.json()
        services = [s.get("port") for s in data.get("data", [])]
        vulns = data.get("vulns", []) or []
        return {
            "ip": data.get("ip_str"),
            "ports": services,
            "vulns": vulns,
        }
    except Exception as exc:
        return {"error": str(exc)}
