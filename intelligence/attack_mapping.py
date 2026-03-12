from typing import Dict, Optional

# Minimal technique mapping by service keywords.
SERVICE_TO_TECHNIQUE: Dict[str, str] = {
    "ftp": "T1048",
    "ssh": "T1021",
    "http": "T1190",
    "https": "T1190",
    "smtp": "T1071",
    "rdp": "T1021",
    "smb": "T1021",
}


def map_service_to_mitre(service: str) -> Optional[str]:
    service = (service or "").lower()
    for key, technique in SERVICE_TO_TECHNIQUE.items():
        if key in service:
            return technique
    return None
