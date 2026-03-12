from typing import Tuple

# AI-inspired vulnerability prioritization and overall risk scoring helpers.


def priority_score(cvss: float, is_internet_exposed: bool = True, exploit_available: bool = True, ssl_issue: bool = False) -> Tuple[int, str]:
    """Return a 0-100 priority and label based on simple weighted signals."""
    score = (cvss or 0) * 8  # CVSS weight
    if is_internet_exposed:
        score += 10
    if exploit_available:
        score += 15
    if ssl_issue:
        score += 5
    score = max(0, min(100, int(round(score))))
    if score >= 80:
        label = "critical"
    elif score >= 60:
        label = "high"
    elif score >= 40:
        label = "medium"
    else:
        label = "low"
    return score, label


def risk_score(cvss_avg: float, open_ports: int, vuln_count: int) -> Tuple[float, str]:
    """Risk scoring per target using LinkedIn-worthy formula."""
    score = (cvss_avg * 0.5) + (open_ports * 0.2) + (vuln_count * 0.3)
    score = round(score, 2)
    if score >= 8:
        level = "HIGH"
    elif score >= 5:
        level = "MEDIUM"
    else:
        level = "LOW"
    return score, level
