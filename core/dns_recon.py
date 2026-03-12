import dns.resolver
from typing import Dict, List


def dns_lookup(domain: str) -> Dict[str, List[str]]:
    """Collect basic DNS records for a domain."""
    resolver = dns.resolver.Resolver()
    record_types = ["A", "AAAA", "MX", "TXT", "NS"]
    results: Dict[str, List[str]] = {}

    for record in record_types:
        try:
            answers = resolver.resolve(domain, record, lifetime=5)
            results[record] = [answer.to_text() for answer in answers]
        except Exception:
            results[record] = []
    return results
