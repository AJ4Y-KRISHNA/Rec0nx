import requests
from typing import List, Tuple

CHECKS = [
    {"path": "/", "header": "X-Debug", "label": "Debug header"},
    {"path": "/.git/HEAD", "label": "Exposed .git"},
    {"path": "/uploads/", "label": "Directory listing"},
]


def detect_misconfig(base_url: str) -> List[Tuple[str, str]]:
    findings = []
    url = base_url if base_url.startswith("http") else f"http://{base_url}"
    for check in CHECKS:
        try:
            resp = requests.get(url + check.get("path", "/"), timeout=5, allow_redirects=True)
            label = check.get("label", "misconfig")
            if check.get("header") and resp.headers.get(check["header"]):
                findings.append((label, f"Header present: {check['header']}"))
            if "directory listing" in resp.text.lower():
                findings.append(("Directory listing", check.get("path", "/")))
            if resp.status_code == 200 and ".git" in check.get("path", "") and "ref:" in resp.text:
                findings.append(("Exposed .git", check.get("path")))
        except Exception:
            continue
    return findings
