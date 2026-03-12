import requests
from typing import List

CRT_URL = "https://crt.sh/?q=%25.{domain}&output=json"


def passive_subdomains(domain: str) -> List[str]:
    try:
        resp = requests.get(CRT_URL.format(domain=domain), timeout=10)
        if resp.status_code != 200:
            return []
        data = resp.json()
        names = set()
        for entry in data:
            name = entry.get("name_value", "")
            for part in name.split("\n"):
                if part.startswith("*"):
                    part = part[2:]
                if domain in part:
                    names.add(part.strip())
        return sorted(names)
    except Exception:
        return []
