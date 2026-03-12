from typing import Dict, List, Tuple

# Mapping of finding category to compliance controls.
CONTROL_MAP: Dict[str, Dict[str, List[str]]] = {
    "PCI-DSS": {
        "tls": ["4.1"],
        "vulnerability": ["6.1", "6.2"],
        "waf": ["6.6"],
        "logging": ["10.2"],
    },
    "HIPAA": {
        "tls": ["164.312(e)(1)"],
        "vulnerability": ["164.308(a)(1)(ii)(A)"],
        "logging": ["164.312(b)"],
    },
    "NIST": {
        "tls": ["SC-8"],
        "vulnerability": ["RA-5"],
        "waf": ["SI-10"],
        "logging": ["AU-6"],
    },
}


def assess(category: str, detail: str = "") -> List[Tuple[str, str, str]]:
    findings: List[Tuple[str, str, str]] = []
    for framework, controls in CONTROL_MAP.items():
        for control in controls.get(category, []):
            findings.append((framework, control, detail or "fail"))
    return findings
