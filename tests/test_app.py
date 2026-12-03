from io import BytesIO
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import cv2
import numpy as np
from backend.app import create_app, normalize_database_url
from backend.non_url_analyzer import (
    OpenAIConfigurationError,
    analyze_non_url_content,
    redact_sensitive_content,
)
from backend.qr_scanner import QRImageError, decode_qr_image
from backend.url_validator import InvalidURL, normalize_web_url


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class URLValidationTests(unittest.TestCase):
    def test_normalizes_bare_domain(self):
        self.assertEqual(normalize_web_url(" example.com "), "https://example.com")

    def test_rejects_non_web_schemes(self):
        with self.assertRaises(InvalidURL):
            normalize_web_url("javascript:alert(1)")

    def test_rejects_missing_hostname(self):
        with self.assertRaises(InvalidURL):
            normalize_web_url("https:///path")


class NonURLRedactionTests(unittest.TestCase):
    def test_redacts_wifi_password_without_breaking_escaped_semicolons(self):
        payload = r"WIFI:T:WPA;S:Hostel;P:secret\;with\;semicolons;H:false;;"
        self.assertEqual(
            redact_sensitive_content(payload),
            "WIFI:T:WPA;S:Hostel;P:[REDACTED];H:false;;",
        )

    def test_openai_returns_structured_non_url_report(self):
        report = {
            "content_type": "Plain text",
            "verdict": "uncertain",
            "phishing_probability": 0.5,
            "summary": "The content cannot be verified.",
            "full_report": "No trusted source was supplied.",
            "risk_factors": [],
            "recommendations": ["Verify the source independently."],
        }
        client = SimpleNamespace(
            responses=SimpleNamespace(
                create=Mock(
                    return_value=SimpleNamespace(output_text=json.dumps(report))
                )
            )
        )
        with (
            patch.dict(
                os.environ,
                {"OPENAI_API_KEY": "test-key", "OPENAI_MODEL": "gpt-6-luna"},
            ),
            patch("backend.non_url_analyzer.OpenAI", return_value=client) as openai_client,
        ):
            result = analyze_non_url_content("Plain text")

        self.assertEqual(result, report)
        openai_client.assert_called_once_with(
            api_key="test-key", timeout=20.0, max_retries=1
        )
        request = client.responses.create.call_args.kwargs
        self.assertEqual(request["model"], "gpt-6-luna")
        self.assertFalse(request["store"])
        self.assertEqual(request["text"]["format"]["type"], "json_schema")

    def test_openai_requires_api_key(self):
        with patch.dict(os.environ, {"OPENAI_API_KEY": ""}):
            with self.assertRaises(OpenAIConfigurationError):
                analyze_non_url_content("Plain text")

    def test_wifi_payload_always_has_uncertain_ai_verdict(self):
        response_report = {
            "content_type": "Wi-Fi configuration",
            "verdict": "no_obvious_phishing",
            "phishing_probability": 0.02,
            "summary": "The network looks safe.",
            "full_report": "The Wi-Fi settings look normal.",
            "risk_factors": [],
            "recommendations": [],
        }
        client = SimpleNamespace(
            responses=SimpleNamespace(
                create=Mock(
                    return_value=SimpleNamespace(
                        output_text=json.dumps(response_report)
                    )
                )
            )
        )
        with (
            patch.dict(
                os.environ,
                {"OPENAI_API_KEY": "test-key", "OPENAI_MODEL": "gpt-6-luna"},
            ),
            patch("backend.non_url_analyzer.OpenAI", return_value=client),
        ):
            result = analyze_non_url_content(
                "WIFI:T:WPA;S:Hostel;P:[REDACTED];H:false;;"
            )

        self.assertEqual(result["verdict"], "uncertain")
        self.assertEqual(result["phishing_probability"], 0.5)
        self.assertIn("cannot prove", result["summary"])
        self.assertNotIn("looks safe", result["summary"])


class DatabaseConfigTests(unittest.TestCase):
    def test_normalizes_render_postgres_url_scheme(self):
        self.assertEqual(
            normalize_database_url("postgres://user:pass@host/db"),
            "postgresql://user:pass@host/db",
        )

    def test_keeps_postgresql_url_scheme(self):
        database_url = "postgresql://user:pass@host/db"
        self.assertEqual(normalize_database_url(database_url), database_url)

    def test_postgresql_scan_uses_driver_placeholders_and_returning_id(self):
        class FakeCursor:
            def fetchone(self):
                return {"id": 42}

            def fetchall(self):
                return []

        class FakeConnection:
            def __init__(self):
                self.queries = []
                self.committed = False

            def execute(self, query, parameters=()):
                self.queries.append((query, parameters))
                return FakeCursor()

            def commit(self):
                self.committed = True

            def rollback(self):
                raise AssertionError("Unexpected rollback")

            def close(self):
                return None

        connection = FakeConnection()
        with patch("backend.app.psycopg.connect", return_value=connection) as connect:
            app = create_app(
                {
                    "TESTING": True,
                    "DATABASE_URL": "postgres://user:pass@host/db",
                    "MODEL_PATH": PROJECT_ROOT / "models" / "logistic_tfidf_model.pkl",
                }
            )
            response = app.test_client().post(
                "/api/analyze-url",
                json={"url": "https://www.wikipedia.org/"},
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["scan_id"], 42)
        self.assertEqual(connect.call_args.args[0], "postgresql://user:pass@host/db")
        insert_query, _ = next(
            (query, parameters)
            for query, parameters in connection.queries
            if "INSERT INTO scans" in query
        )
        self.assertIn("%s", insert_query)
        self.assertIn("RETURNING id", insert_query)
        self.assertTrue(connection.committed)


class ScannerAPITests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE_URL": None,
                "DATABASE_PATH": Path(self.temp_dir.name) / "test-scans.db",
                "MODEL_PATH": PROJECT_ROOT / "models" / "logistic_tfidf_model.pkl",
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_invalid_manual_url_returns_clear_error(self):
        response = self.client.post("/api/analyze-url", json={"url": "javascript:alert(1)"})
        self.assertEqual(response.status_code, 400)
        self.assertIn("error", response.get_json())

    def test_valid_manual_url_returns_saved_prediction(self):
        response = self.client.post(
            "/api/analyze-url",
            json={"url": "https://www.wikipedia.org/"},
        )
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["status"], "analyzed")
        self.assertIn(result["prediction"], ("safe", "phishing"))
        self.assertGreaterEqual(result["phishing_probability"], 0)
        self.assertLessEqual(result["phishing_probability"], 1)

    def test_redesigned_pages_render_and_history_counts_update(self):
        for path in ("/", "/scanner", "/history", "/about"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)

        analysis = self.client.post(
            "/api/analyze-url",
            json={"url": "http://www.wikipedia.org/"},
        ).get_json()
        result_response = self.client.get(analysis["result_url"])
        self.assertEqual(result_response.status_code, 200)
        self.assertIn(b"Unencrypted HTTP", result_response.data)

        history_response = self.client.get("/history")
        self.assertIn(b">1</strong>", history_response.data)
        self.assertIn(b"Scan history", history_response.data)

    def test_non_image_bytes_are_rejected_by_qr_decoder(self):
        with self.assertRaises(QRImageError):
            decode_qr_image(b"not an image")

    def test_valid_image_without_qr_returns_readable_error(self):
        image = 255 * np.ones((160, 160, 3), dtype=np.uint8)
        encoded, image_bytes = cv2.imencode(".png", image)
        self.assertTrue(encoded)
        response = self.client.post(
            "/api/scan-image",
            data={"image": (BytesIO(image_bytes.tobytes()), "empty.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 422)
        self.assertIn("No readable QR code", response.get_json()["error"])

    def test_image_and_webcam_routes_decode_qr_and_store_history(self):
        image = cv2.QRCodeEncoder_create().encode("https://www.wikipedia.org/")
        image = cv2.resize(image, (290, 290), interpolation=cv2.INTER_NEAREST)
        image = cv2.copyMakeBorder(
            image, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=(255, 255, 255)
        )
        encoded, image_bytes = cv2.imencode(".png", image)
        self.assertTrue(encoded)

        for endpoint in ("/api/scan-image", "/api/scan-frame"):
            response = self.client.post(
                endpoint,
                data={"image": (BytesIO(image_bytes.tobytes()), "code.png")},
                content_type="multipart/form-data",
            )
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.get_json()["url"], "https://www.wikipedia.org/")

        history_response = self.client.get("/history")
        self.assertEqual(history_response.status_code, 200)
        self.assertIn(b"Image Upload", history_response.data)
        self.assertIn(b"Webcam", history_response.data)

    def test_non_url_scan_requires_consent_and_never_stores_wifi_password(self):
        payload = "WIFI:T:WPA;S:Hostel;P:secret123;H:false;;"
        image = cv2.QRCodeEncoder_create().encode(payload)
        image = cv2.resize(image, (290, 290), interpolation=cv2.INTER_NEAREST)
        image = cv2.copyMakeBorder(
            image, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=(255, 255, 255)
        )
        encoded, image_bytes = cv2.imencode(".png", image)
        self.assertTrue(encoded)

        with patch("backend.app.analyze_non_url_content") as analyze:
            response = self.client.post(
                "/api/scan-image",
                data={
                    "image": (BytesIO(image_bytes.tobytes()), "wifi.png"),
                    "ai_consent": "false",
                },
                content_type="multipart/form-data",
            )

        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["status"], "not_a_web_url")
        self.assertEqual(
            result["message"],
            "This QR contains WIFI:T:WPA;S:Hostel;P:[REDACTED];H:false;;",
        )
        analyze.assert_not_called()
        history_response = self.client.get("/history")
        self.assertNotIn(b"secret123", history_response.data)
        self.assertIn(b"[REDACTED]", history_response.data)
        report_page = self.client.get(result["result_url"])
        self.assertIn(b"Generate AI risk report", report_page.data)
        self.assertIn(b"sent to an external AI service", report_page.data)

        report = {
            "content_type": "Wi-Fi configuration",
            "verdict": "uncertain",
            "phishing_probability": 0.5,
            "summary": "The payload describes Wi-Fi settings.",
            "full_report": "The QR text cannot verify the network owner.",
            "risk_factors": [],
            "recommendations": ["Confirm the network name with hostel staff."],
        }
        with patch("backend.app.analyze_non_url_content", return_value=report) as analyze:
            generated = self.client.post(f"/result/{result['scan_id']}/analyze")
        self.assertEqual(generated.status_code, 302)
        analyze.assert_called_once_with("WIFI:T:WPA;S:Hostel;P:[REDACTED];H:false;;")
        report_page = self.client.get(result["result_url"])
        self.assertIn(b"50.00", report_page.data)
        self.assertIn(b"The QR text cannot verify the network owner.", report_page.data)
        self.assertNotIn(b"secret123", report_page.data)

    def test_consented_non_url_scan_returns_and_saves_ai_report(self):
        payload = "WIFI:T:WPA;S:Hostel;P:secret123;H:false;;"
        image = cv2.QRCodeEncoder_create().encode(payload)
        image = cv2.resize(image, (290, 290), interpolation=cv2.INTER_NEAREST)
        image = cv2.copyMakeBorder(
            image, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=(255, 255, 255)
        )
        encoded, image_bytes = cv2.imencode(".png", image)
        self.assertTrue(encoded)
        report = {
            "content_type": "Wi-Fi configuration",
            "verdict": "uncertain",
            "phishing_probability": 0.5,
            "summary": "The payload describes Wi-Fi settings.",
            "full_report": "The QR text cannot verify the network owner.",
            "risk_factors": [],
            "recommendations": ["Confirm the network name with hostel staff."],
        }

        with patch("backend.app.analyze_non_url_content", return_value=report) as analyze:
            response = self.client.post(
                "/api/scan-image",
                data={
                    "image": (BytesIO(image_bytes.tobytes()), "wifi.png"),
                    "ai_consent": "true",
                },
                content_type="multipart/form-data",
            )

        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["status"], "ai_analyzed")
        self.assertEqual(result["prediction"], "uncertain")
        self.assertEqual(result["phishing_probability"], 0.5)
        self.assertIn("P:[REDACTED]", result["content"])
        analyze.assert_called_once_with("WIFI:T:WPA;S:Hostel;P:[REDACTED];H:false;;")

        full_report = self.client.get(result["result_url"])
        self.assertEqual(full_report.status_code, 200)
        self.assertIn(b"The QR text cannot verify the network owner.", full_report.data)
        self.assertIn(b"50.00", full_report.data)
        self.assertNotIn(b"PHISHING RISK ESTIMATE", full_report.data)
        self.assertNotIn(b"Generate AI risk report", full_report.data)
        self.assertNotIn(b"secret123", full_report.data)

    def test_existing_wifi_scan_history_is_redacted_on_startup(self):
        db_path = Path(self.temp_dir.name) / "legacy-scans.db"
        connection = sqlite3.connect(db_path)
        with connection:
            connection.execute(
                """
                CREATE TABLE scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    source TEXT NOT NULL,
                    content TEXT NOT NULL,
                    url TEXT,
                    prediction TEXT NOT NULL,
                    phishing_probability REAL,
                    safe_probability REAL,
                    method TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                INSERT INTO scans (
                    created_at, source, content, url, prediction,
                    phishing_probability, safe_probability, method
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "2026-01-01T00:00:00+00:00",
                    "image_upload",
                    "WIFI:T:WPA;S:Hostel;P:old-secret;H:false;;",
                    None,
                    "not_a_web_url",
                    None,
                    None,
                    "URL validation",
                ),
            )
        connection.close()

        create_app(
            {
                "TESTING": True,
                "DATABASE_URL": None,
                "DATABASE_PATH": db_path,
                "MODEL_PATH": PROJECT_ROOT / "models" / "logistic_tfidf_model.pkl",
            }
        )
        connection = sqlite3.connect(db_path)
        with connection:
            stored_content = connection.execute(
                "SELECT content FROM scans WHERE id = 1"
            ).fetchone()[0]
        connection.close()
        self.assertEqual(stored_content, "WIFI:T:WPA;S:Hostel;P:[REDACTED];H:false;;")
        self.assertNotIn("old-secret", stored_content)


if __name__ == "__main__":
    unittest.main()
