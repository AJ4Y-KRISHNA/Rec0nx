from typing import List, Tuple


def detect_honeypot(open_ports: List[int], banners: List[str]) -> Tuple[str, str]:
    # Simple heuristic: if many high ports with generic banners or very sparse common ports, flag low/medium likelihood.
    unusual = [p for p in open_ports if p >= 10000]
    common = [22, 80, 443, 21, 25, 3389]
    common_present = any(p in open_ports for p in common)
    if len(unusual) > 8 and not common_present:
        return "medium", "Many high, uncommon ports without common services"
    if "Cowrie" in " ".join(banners):
        return "high", "Banner hints at Cowrie honeypot"
    return "low", "No strong honeypot indicators"
