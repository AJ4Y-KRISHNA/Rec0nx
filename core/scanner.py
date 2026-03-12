import nmap
from typing import List, Tuple


DEFAULT_ARGS = "-sV -O -Pn --top-ports 1000"


def scan_target(target: str, args: str = DEFAULT_ARGS) -> List[Tuple[int, str, str, str, str, str]]:
    """
    Run nmap service detection against a single host.
    Returns tuples of (port, proto, service, product, state, reason).
    """
    nm = nmap.PortScanner()
    print(f"[+] Scanning target {target} with args: {args}")
    try:
        nm.scan(target, arguments=args)
    except Exception as exc:
        print(f"[!] Nmap scan failed for {target}: {exc}")
        return []

    results: List[Tuple[int, str, str, str, str, str]] = []
    for host in nm.all_hosts():
        for proto in nm[host].all_protocols():
            for port, port_data in nm[host][proto].items():
                service = port_data.get("name", "")
                product = port_data.get("product", "")
                state = port_data.get("state", "")
                reason = port_data.get("reason", "")
                results.append((int(port), proto, service, product, state, reason))
    return results
