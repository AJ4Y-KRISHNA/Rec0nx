from typing import Optional


def classify_asset(name: str, ports: Optional[list] = None) -> str:
    n = (name or "").lower()
    ports = ports or []
    if "api" in n:
        return "API Server"
    if "mail" in n or 25 in ports or 587 in ports:
        return "Mail Server"
    if "dev" in n or "staging" in n:
        return "Development Server"
    if "www" in n or 80 in ports or 443 in ports:
        return "Web Server"
    if "db" in n or 3306 in ports:
        return "Database Server"
    return "Host"
