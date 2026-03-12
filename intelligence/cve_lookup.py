import requests
from typing import List, Tuple

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def search_cve(keyword: str, limit: int = 5) -> List[Tuple[str, float, str]]:
    """Return list of (cve_id, cvss, description)."""
    try:
        resp = requests.get(NVD_URL, params={"keywordSearch": keyword, "resultsPerPage": limit}, timeout=8)
        resp.raise_for_status()
        data = resp.json()
    except Exception as exc:
        print(f"[!] CVE lookup failed for {keyword}: {exc}")
        return []

    out: List[Tuple[str, float, str]] = []
    for item in data.get("vulnerabilities", []):
        cve_id = item.get("cve", {}).get("id")
        description = item.get("cve", {}).get("descriptions", [{}])[0].get("value", "")
        metrics = item.get("cve", {}).get("metrics", {})
        # Prefer CVSS v3.1, fallback to v2
        score = None
        for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            if key in metrics and metrics[key]:
                score = metrics[key][0].get("cvssData", {}).get("baseScore")
                break
        if cve_id:
            out.append((cve_id, score or 0.0, description))
    return out
