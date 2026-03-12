import dns.resolver
from concurrent.futures import ThreadPoolExecutor
from typing import Iterable, List


COMMON_SUBDOMAINS = [
    "www",
    "mail",
    "ftp",
    "dev",
    "test",
    "api",
    "admin",
    "vpn",
    "portal",
    "staging",
    "beta",
    "cdn",
]


def _resolve(subdomain: str) -> bool:
    try:
        dns.resolver.resolve(subdomain, "A", lifetime=3)
        return True
    except Exception:
        return False


def find_subdomains(domain: str, wordlist: Iterable[str] = None, workers: int = 10) -> List[str]:
    """Brute-force lightweight subdomain discovery."""
    candidates = list(wordlist) if wordlist else COMMON_SUBDOMAINS
    targets = [f"{sub}.{domain}" for sub in candidates]
    found: List[str] = []

    with ThreadPoolExecutor(max_workers=workers) as executor:
        for subdomain, is_alive in zip(targets, executor.map(_resolve, targets)):
            if is_alive:
                found.append(subdomain)
    return found
