import requests
from typing import Optional, Tuple


SIGNATURES = {
    "cloudflare": ["cf-ray", "cf-cache-status"],
    "akamai": ["akamaighost", "akamai"],
    "imperva": ["incapsula", "visid_incap"],
    "aws_waf": ["x-amzn-waf", "awsalb"],
}


def detect_waf(target: str) -> Tuple[Optional[str], Optional[str]]:
    url = target if target.startswith("http") else f"http://{target}"
    try:
        resp = requests.get(url, timeout=5, allow_redirects=True)
    except Exception as exc:
        return None, f"request failed: {exc}"

    headers = {k.lower(): v for k, v in resp.headers.items()}
    for vendor, markers in SIGNATURES.items():
        for marker in markers:
            for key, value in headers.items():
                if marker in key or marker in value.lower():
                    return vendor, f"Matched {marker} in header {key}"
    return None, None
