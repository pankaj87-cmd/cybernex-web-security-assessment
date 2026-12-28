"""Flask dashboard for passive headers and imported ZAP report review."""

import io
import json
import os
import secrets

from flask import Flask, abort, flash, redirect, render_template, request, send_file, url_for
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from xml.sax.saxutils import escape

from app.analyzer import HeaderInputError, analyze_headers
from app.report_import import ReportImportError, parse_zap_report, validate_local_target
from app.storage import get_assessment, initialize, list_assessments, save_assessment


def _risk(findings: list) -> tuple:
    score = min(100, sum(item.get("points", 0) for item in findings))
    rank = {"Informational": 0, "Info": 0, "Low": 1, "Medium": 2, "Moderate": 2, "High": 3, "Critical": 4}
    highest = max((item.get("severity", "Informational") for item in findings), key=lambda value: rank.get(value, 0), default="Low")
    score_level = "Critical" if score >= 70 else "High" if score >= 40 else "Moderate" if score >= 16 else "Low"
    level = max((highest, score_level), key=lambda value: rank.get(value, 0))
    level = {"Informational": "Low", "Info": "Low", "Medium": "Moderate"}.get(level, level)
    return score, level


def _authorized_target(form) -> str:
    if form.get("authorized") != "yes":
        raise ValueError("Confirm that you are authorized to assess this local lab target.")
    return validate_local_target(form.get("target_url", ""))


def create_app(test_config=None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("CYBERNEX_SECRET_KEY") or os.environ.get("SIGNAL_SECRET_KEY") or secrets.token_hex(32),
        DATABASE=os.path.join(app.instance_path, "security_assessments.sqlite3"),
        MAX_CONTENT_LENGTH=2_100_000,
    )
    if test_config:
        app.config.update(test_config)
    os.makedirs(app.instance_path, exist_ok=True)
    initialize(app.config["DATABASE"])

    @app.get("/")
    def dashboard():
        selected = None
        selected_id = request.args.get("assessment", type=int)
        if selected_id:
            selected = get_assessment(app.config["DATABASE"], selected_id)
            if selected:
                selected["findings"] = json.loads(selected.pop("findings_json"))
        history = list_assessments(app.config["DATABASE"])
        for item in history:
            item["findings"] = json.loads(item["findings_json"])
        return render_template("index.html", history=history, selected=selected)

    @app.post("/assess-headers")
    def assess_headers():
        try:
            target = _authorized_target(request.form)
            report = analyze_headers(request.form.get("headers", ""), request.form.get("assessment_name", "Header review"))
        except (ValueError, HeaderInputError) as exc:
            flash(str(exc), "error")
            return redirect(url_for("dashboard"))
        assessment_id = save_assessment(
            app.config["DATABASE"], report["assessment_name"], target, "Pasted response headers",
            report["risk_level"], report["score"], report["findings"],
        )
        flash("Header review saved to local history.", "success")
        return redirect(url_for("dashboard", assessment=assessment_id))

    @app.post("/import-zap")
    def import_zap():
        try:
            target = _authorized_target(request.form)
            upload = request.files.get("report")
            if upload is None or not upload.filename:
                raise ReportImportError("Choose a ZAP JSON or XML report to import.")
            report_bytes = upload.stream.read(2_000_001)
            findings = parse_zap_report(upload.filename, report_bytes)
        except (ValueError, ReportImportError) as exc:
            flash(str(exc), "error")
            return redirect(url_for("dashboard"))
        score, level = _risk(findings)
        label = request.form.get("assessment_name", "Imported ZAP report").strip()[:120] or "Imported ZAP report"
        assessment_id = save_assessment(
            app.config["DATABASE"], label, target, "Imported ZAP report (scan run separately)",
            level, score, findings,
        )
        flash("ZAP report imported and saved. This dashboard did not run a scan.", "success")
        return redirect(url_for("dashboard", assessment=assessment_id))

    @app.get("/assessment/<int:assessment_id>/pdf")
    def download_pdf(assessment_id: int):
        row = get_assessment(app.config["DATABASE"], assessment_id)
        if row is None:
            abort(404)
        findings = json.loads(row["findings_json"])
        buffer = io.BytesIO()
        styles = getSampleStyleSheet()
        story = [Paragraph(escape(row["assessment_name"]), styles["Title"]),
                 Paragraph("Authorized local assessment report", styles["Heading2"]),
                 Spacer(1, 0.15 * inch),
                 Paragraph("Target scope: {}".format(escape(row["target_url"])), styles["BodyText"]),
                 Paragraph("Source: {} | Risk: {} | Priority score: {}/100".format(
                     escape(row["source"]), escape(row["risk_level"]), row["score"]), styles["BodyText"]),
                 Paragraph("Created: {}".format(escape(row["created_at"])), styles["BodyText"]),
                 Spacer(1, 0.2 * inch)]
        table_data = [["Severity", "Finding", "Evidence", "Remediation"]]
        for item in findings:
            detail = item.get("solution", item.get("remediation", ""))
            evidence = item.get("evidence", item.get("description", ""))
            table_data.append([
                Paragraph(escape(str(item.get("severity", "Info"))), styles["BodyText"]),
                Paragraph(escape(str(item.get("title", "Finding"))), styles["BodyText"]),
                Paragraph(escape(str(evidence)[:900]), styles["BodyText"]),
                Paragraph(escape(str(detail)[:900]), styles["BodyText"]),
            ])
        if len(table_data) == 1:
            table_data.append(["Info", "No findings", "No evidence provided", "No remediation required"])
        table = Table(table_data, colWidths=[0.7 * inch, 1.5 * inch, 2.25 * inch, 2.4 * inch], repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#173c32")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cdd9d2")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.extend([table, Spacer(1, 0.15 * inch), Paragraph(
            "This report is a triage aid, not proof of exploitability, compliance, or a complete security audit. Imported report data is user-supplied.",
            styles["Italic"],
        )])
        SimpleDocTemplate(buffer, pagesize=letter, title="Security Assessment").build(story)
        buffer.seek(0)
        return send_file(buffer, mimetype="application/pdf", as_attachment=True,
                         download_name="assessment-{}.pdf".format(assessment_id))

    return app


app = create_app()
