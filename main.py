import argparse
import os
import json
from datetime import datetime
from typing import Iterable, List, Tuple

from core.dns_recon import dns_lookup
from core.subdomain_finder import find_subdomains
from core.ssl_checker import check_ssl
from core.scanner import scan_target
from core.waf_detector import detect_waf
from core.nikto_scan import run_nikto
from database.db import Rec0nxDB
from intelligence.cve_lookup import search_cve
from intelligence.attack_mapping import map_service_to_mitre
from intelligence.exploit_suggester import suggest
from intelligence.prioritizer import priority_score, risk_score
from intelligence.shodan_client import shodan_lookup
from intelligence.hibp_client import breach_count
from intelligence.passive_recon import passive_subdomains
from intelligence.misconfig_detector import detect_misconfig
from intelligence.honeypot_detector import detect_honeypot
from intelligence.asset_classifier import classify_asset
from visualization.attack_graph import build_attack_graph, show_attack_graph, export_graph_json
from compliance.mapping import assess

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
GRAPH_PATH = os.path.join(BASE_DIR, "web", "static", "last_graph.json")
SURFACE_PATH = os.path.join(BASE_DIR, "web", "static", "attack_surface.json")
TIMELINE_PATH = os.path.join(BASE_DIR, "reports", "timeline.json")


def severity_from_cvss(score: float) -> str:
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def analyze_target(target: str, db: Rec0nxDB, nmap_args: str, show_graph: bool = False, with_nikto: bool = False, offline: bool = False) -> Tuple[int, int, float, dict]:
    print(f"\n==== Recon for {target} ====")
    target_id = db.upsert_target(target)

    passive_subs = passive_subdomains(target) if not offline else []

    dns_records = dns_lookup(target)
    subdomains = sorted(set(passive_subs + find_subdomains(target)))
    if subdomains:
        print(f"Subdomains found ({len(subdomains)}): {', '.join(subdomains)}")

    ssl_issues = check_ssl(target)
    waf_vendor, evidence = detect_waf(target)
    if with_nikto and not offline:
        run_nikto(target)

    port_records = scan_target(target, args=nmap_args)

    shodan_data = shodan_lookup(target) if not offline else {}
    hibp_data = breach_count(target) if not offline else {}

    vuln_rows: List[Tuple[int, str, float, str, str, str]] = []
    exploit_rows: List[Tuple[int, str, str, str]] = []
    edges: List[Tuple[str, str]] = []
    banners: List[str] = []
    cvss_scores: List[float] = []

    for port, proto, service, product, state, reason in port_records:
        service_label = product or service or proto
        node_label = f"{service_label}:{port}"
        edges.append((target, node_label))
        banners.append(service_label or "")
        cve_results = search_cve(service_label) if not offline else []
        for cve_id, cvss, description in cve_results:
            severity = severity_from_cvss(cvss)
            mitre = map_service_to_mitre(service_label)
            prio_score, prio_label = priority_score(cvss, is_internet_exposed=True, exploit_available=True, ssl_issue=bool(ssl_issues))
            desc_with_prio = f"{description} [Priority {prio_score}/100 {prio_label}]"
            vuln_rows.append((port, cve_id, cvss, severity, desc_with_prio, mitre))
            edges.append((node_label, cve_id))
            if mitre:
                edges.append((cve_id, mitre))
            for hint, ref in suggest(service_label, cve_id):
                exploit_rows.append((port, cve_id, hint, ref))
            if cvss:
                cvss_scores.append(cvss)

    db.save_ports(target_id, port_records)
    db.save_vulns(target_id, vuln_rows)
    db.save_exploits(target_id, exploit_rows)
    db.save_ssl_issues(target_id, ssl_issues)
    db.save_waf(target_id, waf_vendor, evidence)

    compliance_rows = []
    if ssl_issues:
        compliance_rows.extend([(fw, ctrl, "fail", "TLS weakness") for fw, ctrl, _ in assess("tls")])
    if vuln_rows:
        compliance_rows.extend([(fw, ctrl, "fail", "Open vulnerability") for fw, ctrl, _ in assess("vulnerability")])
    if waf_vendor:
        compliance_rows.extend([(fw, ctrl, "pass", "WAF detected") for fw, ctrl, _ in assess("waf")])
    db.save_compliance(target_id, compliance_rows)

    misconfigs = detect_misconfig(target) if not offline else []
    honeypot_level, honeypot_note = detect_honeypot([p for p, *_ in port_records], banners)

    if edges:
        try:
            export_graph_json(edges, GRAPH_PATH)
        except Exception as exc:
            print("[!] Failed to export graph JSON:", exc)
    if show_graph and edges:
        graph = build_attack_graph(edges)
        show_attack_graph(graph)

    vuln_count = len(vuln_rows)
    open_ports = len(port_records)
    avg_cvss = round(sum(cvss_scores) / len(cvss_scores), 2) if cvss_scores else 0.0
    risk, risk_level = risk_score(avg_cvss, open_ports, vuln_count)

    assets = []
    assets.append({"name": target, "type": classify_asset(target), "ports": [p for p, *_ in port_records]})
    for sub in subdomains:
        assets.append({"name": sub, "type": classify_asset(sub), "ports": []})
    surface = {"target": target, "assets": assets, "services": list({(product or service or proto) for _, proto, service, product, *_ in port_records}), "subdomains": subdomains}
    os.makedirs(os.path.join(BASE_DIR, "web", "static"), exist_ok=True)
    try:
        with open(SURFACE_PATH, "w", encoding="utf-8") as f:
            json.dump(surface, f, indent=2)
    except Exception as exc:
        print("[!] Could not write attack surface file:", exc)

    os.makedirs(os.path.join(BASE_DIR, "reports"), exist_ok=True)
    timeline = []
    if os.path.exists(TIMELINE_PATH):
        try:
            timeline = json.load(open(TIMELINE_PATH, "r", encoding="utf-8"))
        except Exception:
            timeline = []
    timeline.append({"ts": datetime.utcnow().isoformat(), "target": target, "open_ports": open_ports, "vulns": vuln_count})
    json.dump(timeline, open(TIMELINE_PATH, "w", encoding="utf-8"), indent=2)

    result = {
        "target": target,
        "open_ports": open_ports,
        "vuln_count": vuln_count,
        "avg_cvss": avg_cvss,
        "risk_score": risk,
        "risk_level": risk_level,
        "shodan": shodan_data,
        "hibp": hibp_data,
        "misconfig": misconfigs,
        "honeypot": {"level": honeypot_level, "note": honeypot_note},
        "subdomains": subdomains,
        "assets": assets,
    }
    return open_ports, vuln_count, avg_cvss, result


def run_pipeline_for_targets(targets: Iterable[str], nmap_args: str = "-sV -O -Pn --top-ports 1000", show_graph: bool = False, with_nikto: bool = False, offline: bool = False) -> List[dict]:
    db = Rec0nxDB()
    results = []
    for target in targets:
        _, _, _, result = analyze_target(target, db, nmap_args, show_graph=show_graph, with_nikto=with_nikto, offline=offline)
        results.append(result)
    return results


def parse_args():
    parser = argparse.ArgumentParser(description="Rec0nx Reconnaissance Toolkit")
    parser.add_argument("--targets", help="Comma-separated target list")
    parser.add_argument("--target-file", help="Path to file with targets (one per line)")
    parser.add_argument("--nmap-args", default="-sV -O -Pn --top-ports 1000", help="Custom nmap arguments")
    parser.add_argument("--show-graph", action="store_true", help="Display attack path graph")
    parser.add_argument("--gui", action="store_true", help="Launch PyQt5 dashboard instead of CLI")
    parser.add_argument("--with-nikto", action="store_true", help="Run Nikto web scan per target")
    parser.add_argument("--offline", action="store_true", help="Skip external intel (NVD/Shodan/HIBP) to speed up scans")
    return parser.parse_args()


def main():
    args = parse_args()
    if args.gui:
        from ui.app import launch

        launch()
        return

    targets: List[str] = []
    if args.targets:
        targets.extend([t.strip() for t in args.targets.split(",") if t.strip()])
    if args.target_file:
        with open(args.target_file, "r", encoding="utf-8") as f:
            targets.extend([line.strip() for line in f if line.strip()])

    if not targets:
        print("No targets supplied. Use --targets or --target-file")
        return

    run_pipeline_for_targets(targets, nmap_args=args.nmap_args, show_graph=args.show_graph, with_nikto=args.with_nikto, offline=args.offline)


if __name__ == "__main__":
    main()
