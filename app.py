from __future__ import annotations

import logging
import os
from flask import Flask, jsonify, render_template, request

from inspector import analyze_email
from storage import list_scans, save_scan

# Logging configuration that later allows gunicorn generate an organized log output, which is useful for debugging and monitoring the application.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("phishing-app")

app = Flask(__name__)

#---------------------------------------------- routes - START ----------------------------------------------

# Root route to render the main page
@app.get("/")
def index():
    history = list_scans(limit=15)
    return render_template("index.html", result=None, history=history, error=None, raw_email="")

# Health check route to verify the application is running
@app.get("/health")
def health():
    return jsonify({"status": "ok"}), 200    

# Scan route to handle email scanning requests
@app.post("/scan")
def scan():
    uploaded_file = request.files.get("email_file")
    pasted_text = (request.form.get("email_text") or "").strip()

    source_name = "pasted_text"
    raw_email = pasted_text

    if uploaded_file and uploaded_file.filename:
        source_name = uploaded_file.filename
        raw_email = uploaded_file.read().decode("utf-8", errors="replace").strip()

    if not raw_email:
        history = list_scans(limit=15)
        return (
            render_template(
                "index.html",
                result=None,
                history=history,
                error="Please upload a text file or paste email content before scanning.",
                raw_email="",
            ),
            400,
        )

    result = analyze_email(raw_email)
    save_scan(source_name=source_name, result=result)
    logger.info(
        "Scanned source='%s' score=%s verdict='%s'",
        source_name,
        result["risk_score"],
        result["verdict"],
    )

    history = list_scans(limit=15)
    return render_template(
        "index.html",
        result=result,
        history=history,
        error=None,
        raw_email=raw_email,
    )

# API route to handle email scanning requests (via Gmail Add-on)
@app.post("/api/scan")
def api_scan():
    data = request.get_json(silent=True) or {}
    sender = data.get("sender") or ""
    subject = data.get("subject") or ""
    body = data.get("body") or ""
    attachments = data.get("attachments") or []

    att_line = f"Attachments: {', '.join(attachments)}\n" if attachments else ""
    raw_email = f"From: {sender}\nSubject: {subject}\n{att_line}\n{body}".strip()

    if not raw_email:
        return jsonify({"error": "Empty email content"}), 400

    result = analyze_email(raw_email)
    save_scan(source_name="gmail_addon", result=result)

    return jsonify({
        "is_phishing": result.get("verdict") != "BENIGN",
        "risk_score": result.get("risk_score", 0),
        "verdict": result.get("verdict", "UNKNOWN"),
        "indicators": result.get("indicators", [])
    }), 200

#---------------------------------------------- routes  - END ----------------------------------------------


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=True)