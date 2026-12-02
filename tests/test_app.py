from io import BytesIO
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import cv2
import numpy as np
from backend.app import create_app, normalize_database_url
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


if __name__ == "__main__":
    unittest.main()
