"""Security assessment report built with ReportLab."""
from datetime import datetime
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from ai_engine.assistant import recommendations
from config.settings import APP_NAME, RESPONSIBLE_USE, VERSION


def build_report(audits: list, router=None, events=None, source: str = "demo", lab=None) -> bytes:
    """audits: [{'network': dict, 'result': dict}]. Returns PDF bytes."""
    styles = getSampleStyleSheet()
    body = styles["BodyText"]

    def p(text, style=body):
        return Paragraph(escape(str(text)), style)  # SSIDs are untrusted input

    def table(rows, widths):
        t = Table([[p(c) for c in row] for row in rows], colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#d7f5ef")),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        return t

    story = [p(f"{APP_NAME} Security Assessment", styles["Title"]),
             p(f"Generated {datetime.now():%Y-%m-%d %H:%M} | version {VERSION} | data source: {source}")]
    if source == "demo":
        story.append(p("DEMO DATA: these networks are synthetic and describe no real environment."))
    story += [Spacer(1, 4 * mm), p(RESPONSIBLE_USE), p("Network summary", styles["Heading2"])]

    if not audits:
        story.append(p("No networks were audited."))
    else:
        rows = [["SSID", "BSSID", "Security", "Score", "Grade"]]
        for a in audits:
            n, r = a["network"], a["result"]
            rows.append([n["ssid"], n["bssid"], n["security"], r["score"], r["grade"]])
        story.append(table(rows, [50 * mm, 45 * mm, 33 * mm, 18 * mm, 18 * mm]))

    all_findings = []
    for a in audits:
        n, r = a["network"], a["result"]
        story.append(p(f"{n['ssid']} ({n['bssid']})", styles["Heading2"]))
        if r["unverified"]:
            story.append(p(f"Not observable by this scan: {', '.join(r['unverified'])}."))
        if not r["findings"]:
            story.append(p("No configuration weaknesses detected in the observable settings."))
            continue
        all_findings += r["findings"]
        story.append(table([["Severity", "Finding", "Recommendation"]] +
                           [[f["severity"], f["title"], f["recommendation"]] for f in r["findings"]],
                           [22 * mm, 67 * mm, 75 * mm]))

    if router:
        story.append(p(f"Router self-assessment: {router['score']}/100 ({router['grade']})",
                       styles["Heading2"]))
        all_findings += router["findings"]
        if router["findings"]:
            story.append(table([["Severity", "Item", "Action"]] +
                               [[f["severity"], f["title"], f["recommendation"]]
                                for f in router["findings"]], [22 * mm, 67 * mm, 75 * mm]))

    if lab:
        story.append(p("Password resistance (simulated WPA2 networks)", styles["Heading2"]))
        story.append(table([["Network", "Password type", "Verdict", "Result", "Guesses"]] +
                           [[r["network"], r["password type"], r["verdict"], r["result"],
                             r["guesses"]] for r in lab],
                           [32 * mm, 55 * mm, 24 * mm, 27 * mm, 26 * mm]))

    story.append(p("Priority actions", styles["Heading2"]))
    for rec in recommendations(all_findings):
        story.append(p(f"{rec['priority']}. [{rec['severity']}] {rec['action']}"))

    if events:
        story.append(p("Recent audit events", styles["Heading2"]))
        story.append(table([["Time (UTC)", "Severity", "Event"]] +
                           [[e["ts"][:19], e["severity"], e["message"]] for e in events[:25]],
                           [38 * mm, 22 * mm, 104 * mm]))

    story += [p("Limitations", styles["Heading2"]),
              p("Scores come from fixed rules applied to observable settings and self-reported "
                "answers. This report is not a certification or a full penetration test.")]
    buffer = BytesIO()
    SimpleDocTemplate(buffer, pagesize=A4, title=f"{APP_NAME} report", leftMargin=18 * mm,
                      rightMargin=18 * mm).build(story)
    return buffer.getvalue()
