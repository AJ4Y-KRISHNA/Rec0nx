from fpdf import FPDF
from database.db import Rec0nxDB
from intelligence.prioritizer import risk_score


def generate_pdf(output_path: str = "reports/recon_report.pdf") -> str:
    db = Rec0nxDB()
    summary = db.fetch_summary()
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", "B", 14)
    pdf.cell(0, 10, "Rec0nx Security Report", ln=1)
    pdf.set_font("Arial", size=11)

    for row in summary:
        target, open_ports, vulns, ssl_flags, waf_flags = row
        score, level = risk_score(0 if vulns == 0 else 7.0, open_ports, vulns)
        pdf.cell(0, 8, f"Target: {target} | Open Ports: {open_ports} | Vulns: {vulns} | SSL Flags: {ssl_flags} | WAF: {waf_flags}", ln=1)
        pdf.cell(0, 8, f"Risk Score: {score}/10 Level: {level}", ln=1)
        pdf.ln(2)

    pdf.output(output_path)
    return output_path
