import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, jsonify, redirect, render_template, request, url_for
import psycopg
from psycopg.rows import dict_row

from backend.predictor import URLPredictor
from backend.non_url_analyzer import (
    OpenAIConfigurationError,
    OpenAIServiceError,
    analyze_non_url_content,
    redact_sensitive_content,
)
from backend.qr_scanner import QRImageError, decode_qr_image
from backend.url_validator import InvalidURL, normalize_web_url


PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODEL_PATH = PROJECT_ROOT / "models" / "logistic_tfidf_model.pkl"
DATABASE_PATH = PROJECT_ROOT / "database" / "scans.db"
MAX_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_QR_CONTENT_CHARS = 4096


def normalize_database_url(database_url: str | None) -> str | None:
    if database_url and database_url.startswith("postgres://"):
        return "postgresql://" + database_url[len("postgres://"):]
    return database_url


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, template_folder="../templates", static_folder="../static")
    app.config.from_mapping(
        MAX_CONTENT_LENGTH=MAX_UPLOAD_BYTES,
        JSON_SORT_KEYS=False,
        DATABASE_URL=os.environ.get("DATABASE_URL"),
    )
    if test_config:
        app.config.update(test_config)

    database_url = normalize_database_url(app.config.get("DATABASE_URL"))
    db_path = Path(app.config.get("DATABASE_PATH", DATABASE_PATH))
    if not database_url:
        db_path.parent.mkdir(parents=True, exist_ok=True)
    predictor = URLPredictor(Path(app.config.get("MODEL_PATH", MODEL_PATH)))

    @contextmanager
    def connect_db():
        if database_url:
            connection = psycopg.connect(database_url, row_factory=dict_row)
            try:
                yield connection
                connection.commit()
            except Exception:
                connection.rollback()
                raise
            finally:
                connection.close()
            return

        connection = sqlite3.connect(db_path)
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def execute_query(connection, query: str, parameters: tuple = ()):
        if database_url:
            query = query.replace("?", "%s")
        return connection.execute(query, parameters)

    def initialize_database() -> None:
        with connect_db() as connection:
            if database_url:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS scans (
                        id BIGSERIAL PRIMARY KEY,
                        created_at TEXT NOT NULL,
                        source TEXT NOT NULL,
                        content TEXT NOT NULL,
                        url TEXT,
                        prediction TEXT NOT NULL,
                        phishing_probability DOUBLE PRECISION,
                        safe_probability DOUBLE PRECISION,
                        method TEXT NOT NULL,
                        analysis_report TEXT
                    )
                    """
                )
            else:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS scans (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        created_at TEXT NOT NULL,
                        source TEXT NOT NULL,
                        content TEXT NOT NULL,
                        url TEXT,
                        prediction TEXT NOT NULL,
                        phishing_probability REAL,
                        safe_probability REAL,
                        method TEXT NOT NULL,
                        analysis_report TEXT
                    )
                    """
                )
            if database_url:
                connection.execute(
                    "ALTER TABLE scans ADD COLUMN IF NOT EXISTS analysis_report TEXT"
                )
            else:
                columns = {
                    row["name"]
                    for row in connection.execute("PRAGMA table_info(scans)").fetchall()
                }
                if "analysis_report" not in columns:
                    connection.execute("ALTER TABLE scans ADD COLUMN analysis_report TEXT")

            old_scans = execute_query(
                connection, "SELECT id, content FROM scans WHERE url IS NULL"
            ).fetchall()
            for scan in old_scans:
                redacted_content = redact_sensitive_content(scan["content"])
                if redacted_content != scan["content"]:
                    execute_query(
                        connection,
                        "UPDATE scans SET content = ? WHERE id = ?",
                        (redacted_content, scan["id"]),
                    )

    def save_scan(
        source: str,
        content: str,
        url: str | None,
        analysis: dict | None,
        analysis_report: str | None = None,
    ) -> int:
        with connect_db() as connection:
            insert_query = """
                INSERT INTO scans (
                    created_at, source, content, url, prediction,
                    phishing_probability, safe_probability, method, analysis_report
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """
            if database_url:
                insert_query += " RETURNING id"
            cursor = execute_query(
                connection,
                insert_query,
                (
                    datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    source,
                    content[:MAX_UPLOAD_BYTES],
                    url,
                    analysis["prediction"] if analysis else "not_a_web_url",
                    analysis["phishing_probability"] if analysis else None,
                    analysis["safe_probability"] if analysis else None,
                    analysis["method"] if analysis else "URL validation",
                    analysis_report,
                ),
            )
            if database_url:
                return int(cursor.fetchone()["id"])
            return int(cursor.lastrowid)

    def analyze_non_url(content: str) -> tuple[dict, dict]:
        report = analyze_non_url_content(content)
        prediction = {
            "potential_phishing": "phishing",
            "no_obvious_phishing": "safe",
            "uncertain": "uncertain",
        }[report["verdict"]]
        analysis = {
            "prediction": prediction,
            "phishing_probability": report["phishing_probability"],
            "safe_probability": 1.0 - report["phishing_probability"],
            "method": "AI estimate",
        }
        return report, analysis

    def analyze_content(content: str, source: str, ai_consent: bool = False) -> dict:
        try:
            url = normalize_web_url(content)
        except InvalidURL:
            content = redact_sensitive_content(content)
            if len(content) > MAX_QR_CONTENT_CHARS:
                raise ValueError("QR content is too long to analyze.")
            if ai_consent:
                report, analysis = analyze_non_url(content)
                scan_id = save_scan(
                    source,
                    content,
                    None,
                    analysis,
                    json.dumps(report, ensure_ascii=False),
                )
                return {
                    "status": "ai_analyzed",
                    "scan_id": scan_id,
                    "source": source,
                    "content": content,
                    **analysis,
                    "report": report,
                    "result_url": url_for("result", scan_id=scan_id),
                }

            scan_id = save_scan(source, content, None, None)
            return {
                "status": "not_a_web_url",
                "content": content,
                "message": f"This QR contains {content}",
                "scan_id": scan_id,
                "result_url": url_for("result", scan_id=scan_id),
            }

        analysis = predictor.analyze(url)
        scan_id = save_scan(source, content, url, analysis)
        return {
            "status": "analyzed",
            "scan_id": scan_id,
            "source": source,
            "content": content,
            "url": url,
            **analysis,
            "result_url": url_for("result", scan_id=scan_id),
        }

    initialize_database()

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/scanner")
    def scanner():
        return render_template("scanner.html")

    @app.get("/about")
    def about():
        return render_template("about.html")

    @app.get("/history")
    def history():
        with connect_db() as connection:
            scans = execute_query(
                connection,
                "SELECT * FROM scans ORDER BY id DESC LIMIT 100"
            ).fetchall()
            history_counts = execute_query(
                connection,
                """
                SELECT
                    COUNT(*) AS stored,
                    COALESCE(SUM(CASE WHEN prediction = 'safe' THEN 1 ELSE 0 END), 0) AS safe,
                    COALESCE(SUM(CASE WHEN prediction = 'phishing' THEN 1 ELSE 0 END), 0) AS flagged
                FROM scans
                """
            ).fetchone()
        return render_template("history.html", scans=scans, history_counts=history_counts)

    @app.get("/result/<int:scan_id>")
    def result(scan_id: int):
        with connect_db() as connection:
            scan = execute_query(
                connection, "SELECT * FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
        if scan is None:
            return render_template("result.html", scan=None), 404
        scan = dict(scan)
        scan["ai_report"] = (
            json.loads(scan["analysis_report"])
            if scan.get("analysis_report")
            else None
        )
        return render_template("result.html", scan=scan)

    @app.post("/result/<int:scan_id>/analyze")
    def analyze_saved_scan(scan_id: int):
        with connect_db() as connection:
            row = execute_query(
                connection, "SELECT * FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
        if row is None:
            return render_template("result.html", scan=None), 404

        scan = dict(row)
        scan["ai_report"] = (
            json.loads(scan["analysis_report"])
            if scan.get("analysis_report")
            else None
        )
        if scan["url"] is not None:
            return render_template("result.html", scan=scan), 400
        if scan["ai_report"]:
            return redirect(url_for("result", scan_id=scan_id))

        content = redact_sensitive_content(scan["content"])
        try:
            report, analysis = analyze_non_url(content)
        except OpenAIConfigurationError as error:
            return render_template(
                "result.html", scan=scan, analysis_error=str(error)
            ), 503
        except OpenAIServiceError as error:
            return render_template(
                "result.html", scan=scan, analysis_error=str(error)
            ), 502

        with connect_db() as connection:
            execute_query(
                connection,
                """
                UPDATE scans
                SET prediction = ?, phishing_probability = ?, safe_probability = ?,
                    method = ?, analysis_report = ?
                WHERE id = ?
                """,
                (
                    analysis["prediction"],
                    analysis["phishing_probability"],
                    analysis["safe_probability"],
                    analysis["method"],
                    json.dumps(report, ensure_ascii=False),
                    scan_id,
                ),
            )
        return redirect(url_for("result", scan_id=scan_id))

    @app.post("/api/analyze-url")
    def analyze_url():
        payload = request.get_json(silent=True) or {}
        try:
            url = normalize_web_url(payload.get("url", ""))
        except InvalidURL as error:
            return jsonify({"error": str(error)}), 400
        return jsonify(analyze_content(url, "manual_url"))

    @app.post("/api/scan-image")
    def scan_image():
        uploaded = request.files.get("image")
        if uploaded is None or not uploaded.filename:
            return jsonify({"error": "Choose a QR-code image to upload."}), 400
        image_bytes = uploaded.stream.read(MAX_UPLOAD_BYTES + 1)
        if len(image_bytes) > MAX_UPLOAD_BYTES:
            return jsonify({"error": "Image files must be 5 MB or smaller."}), 413
        try:
            content = decode_qr_image(image_bytes)
        except QRImageError as error:
            return jsonify({"error": str(error)}), 400
        if content is None:
            return jsonify(
                {"error": "No readable QR code found. Try a sharper image with the full code visible."}
            ), 422
        if len(content) > MAX_QR_CONTENT_CHARS:
            return jsonify({"error": "QR content is too long to analyze."}), 413
        try:
            return jsonify(
                analyze_content(
                    content,
                    "image_upload",
                    request.form.get("ai_consent") == "true",
                )
            )
        except OpenAIConfigurationError as error:
            return jsonify({"error": str(error)}), 503
        except OpenAIServiceError as error:
            return jsonify({"error": str(error)}), 502
        except ValueError as error:
            return jsonify({"error": str(error)}), 413

    @app.post("/api/scan-frame")
    def scan_frame():
        uploaded = request.files.get("image")
        if uploaded is None:
            return jsonify({"error": "No camera frame was received."}), 400
        image_bytes = uploaded.stream.read(MAX_UPLOAD_BYTES + 1)
        if len(image_bytes) > MAX_UPLOAD_BYTES:
            return jsonify({"error": "Camera frame exceeds the 5 MB size limit."}), 413
        try:
            content = decode_qr_image(image_bytes)
        except QRImageError as error:
            return jsonify({"error": str(error)}), 400
        if content is None:
            return jsonify({"status": "not_found"}), 200
        if len(content) > MAX_QR_CONTENT_CHARS:
            return jsonify({"error": "QR content is too long to analyze."}), 413
        try:
            return jsonify(
                analyze_content(
                    content,
                    "webcam",
                    request.form.get("ai_consent") == "true",
                )
            )
        except OpenAIConfigurationError as error:
            return jsonify({"error": str(error)}), 503
        except OpenAIServiceError as error:
            return jsonify({"error": str(error)}), 502
        except ValueError as error:
            return jsonify({"error": str(error)}), 413

    @app.errorhandler(413)
    def request_too_large(_error):
        message = "Request is too large. Image files must be 5 MB or smaller."
        return jsonify({"error": message}), 413

    return app


app = create_app()
