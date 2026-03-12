import os
import sys
from typing import List
from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, send_file

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir))
if ROOT not in sys.path:
    sys.path.append(ROOT)

from database.db import Rec0nxDB  # noqa: E402
from main import run_pipeline_for_targets  # noqa: E402
from intelligence.prioritizer import risk_score  # noqa: E402
from pdf_report import generate_pdf  # noqa: E402

app = Flask(__name__)
app.secret_key = "rec0nx-secret"  # For flash messages; replace for production


def get_db() -> Rec0nxDB:
    return Rec0nxDB(os.path.join(ROOT, "recon.db"))


def seed_demo():
    db = get_db()
    t1 = db.upsert_target("example.com")
    t2 = db.upsert_target("192.168.1.22")
    db.save_ports(t1, [(80, "tcp", "http", "Apache 2.4.49", "open", "syn"), (443, "tcp", "https", "Apache 2.4.49", "open", "syn"), (22, "tcp", "ssh", "OpenSSH 8.2", "open", "syn"), (3306, "tcp", "mysql", "MySQL 5.7", "open", "syn")])
    db.save_ports(t2, [(22, "tcp", "ssh", "OpenSSH 7.9", "open", "syn"), (80, "tcp", "http", "nginx", "open", "syn"), (443, "tcp", "https", "nginx", "open", "syn")])
    db.save_vulns(t1, [(80, "CVE-2021-41773", 9.8, "critical", "Apache path traversal", "T1190"), (443, "CVE-2022-23943", 7.5, "high", "Apache auth bypass", "T1190"), (80, "CVE-2021-44228", 10.0, "critical", "Log4Shell", "T1190")])
    db.save_vulns(t2, [(80, "CVE-2020-12345", 6.5, "medium", "Sample vuln", "T1190")])
    db.save_ssl_issues(t1, [])
    db.save_ssl_issues(t2, [("certificate_expires_soon", "Expires soon")])
    db.save_waf(t1, "cloudflare", "cf-ray header")
    db.save_waf(t2, None, None)
    db.save_compliance(t1, [("PCI-DSS", "4.1", "fail", "HTTP without TLS"), ("NIST", "SC-13", "fail", "HTTP")])
    db.save_compliance(t2, [("PCI-DSS", "4.1", "fail", "HTTP without TLS")])
    # write demo graph
    import shutil
    demo_graph = os.path.join(ROOT, "web", "static", "graph_sample.json")
    target_graph = os.path.join(ROOT, "web", "static", "last_graph.json")
    if os.path.exists(demo_graph):
        shutil.copyfile(demo_graph, target_graph)
    # write demo attack surface
    surface = {
        "target": "example.com",
        "assets": [
            {"name": "example.com", "type": "Web Server", "ports": [80, 443, 22]},
            {"name": "api.example.com", "type": "API Server", "ports": [443]},
            {"name": "dev.example.com", "type": "Development Server", "ports": [80]},
            {"name": "mail.example.com", "type": "Mail Server", "ports": [25]},
        ],
        "services": ["Apache", "OpenSSH", "MySQL"],
        "subdomains": ["api.example.com", "dev.example.com", "mail.example.com"],
    }
    with open(os.path.join(ROOT, "web", "static", "attack_surface.json"), "w", encoding="utf-8") as f:
        import json
        json.dump(surface, f, indent=2)


@app.route("/")
def index():
    db = get_db()
    summary = db.fetch_summary()
    enriched = []
    for row in summary:
        target, open_ports, vulns, ssl_flags, waf_flags = row
        score, level = risk_score(0 if vulns == 0 else 7.0, open_ports, vulns)
        enriched.append((*row, score, level))
    return render_template("index.html", summary=enriched)


@app.route("/sample")
def sample_report():
    return render_template("sample_report.html")


@app.route("/graph")
def graph_view():
    return render_template("graph.html")


@app.route("/analytics")
def analytics():
    return render_template("analytics.html")


@app.route("/scan", methods=["POST"])
def scan():
    targets_raw = request.form.get("targets", "")
    nmap_args = request.form.get("nmap_args", "-sV -O -Pn --top-ports 1000")
    show_graph = bool(request.form.get("show_graph"))
    with_nikto = bool(request.form.get("with_nikto"))
    targets: List[str] = [t.strip() for t in targets_raw.splitlines() if t.strip()]
    if not targets:
        flash("Please provide at least one target")
        return redirect(url_for("index"))

    run_pipeline_for_targets(targets, nmap_args=nmap_args, show_graph=show_graph, with_nikto=with_nikto)
    flash(f"Scan complete for {len(targets)} target(s)")
    return redirect(url_for("index"))


@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.get_json(force=True)
    targets = data.get("targets") or []
    if isinstance(targets, str):
        targets = [targets]
    results = run_pipeline_for_targets(targets)
    return jsonify({"results": results})


@app.route("/api/summary")
def api_summary():
    db = get_db()
    summary = db.fetch_summary()
    payload = []
    for row in summary:
        target, open_ports, vulns, ssl_flags, waf_flags = row
        score, level = risk_score(0 if vulns == 0 else 7.0, open_ports, vulns)
        payload.append({
            "target": target,
            "open_ports": open_ports,
            "vulnerabilities": vulns,
            "ssl_flags": ssl_flags,
            "waf_flags": waf_flags,
            "risk_score": score,
            "risk_level": level,
        })
    return jsonify(payload)


@app.route("/report")
def report():
    path = os.path.join(ROOT, "reports")
    os.makedirs(path, exist_ok=True)
    pdf_path = generate_pdf(os.path.join(path, "recon_report.pdf"))
    return send_file(pdf_path, as_attachment=True)


@app.route("/demo")
def demo():
    seed_demo()
    flash("Demo data loaded. Refresh dashboard.")
    return redirect(url_for("index"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, debug=True)
