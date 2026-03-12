import ssl
import socket
from datetime import datetime, timedelta
from typing import List, Tuple


def _fetch_cert(domain: str) -> dict:
    ctx = ssl.create_default_context()
    with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
        s.settimeout(5)
        s.connect((domain, 443))
        return s.getpeercert()


def check_ssl(domain: str) -> List[Tuple[str, str]]:
    """Return list of (issue, details). Empty list means no obvious issue."""
    issues: List[Tuple[str, str]] = []
    try:
        cert = _fetch_cert(domain)
    except Exception as exc:
        return [("ssl_handshake_failed", str(exc))]

    not_after = cert.get("notAfter")
    if not_after:
        expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        if expiry < datetime.utcnow():
            issues.append(("certificate_expired", f"Expired on {expiry}"))
        elif expiry - datetime.utcnow() < timedelta(days=30):
            issues.append(("certificate_expires_soon", f"Expires on {expiry}"))

    issuer = cert.get("issuer")
    subject = cert.get("subject")
    if issuer == subject:
        issues.append(("self_signed", "Issuer matches subject"))

    # Attempt legacy protocol check: try TLSv1 and TLSv1_1
    for version, label in [(ssl.PROTOCOL_TLSv1, "TLS1.0"), (ssl.PROTOCOL_TLSv1_1, "TLS1.1")]:
        try:
            ctx = ssl.SSLContext(version)
            with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
                s.settimeout(5)
                s.connect((domain, 443))
                issues.append(("legacy_protocol_supported", f"{label} accepted"))
                break
        except Exception:
            continue

    return issues
