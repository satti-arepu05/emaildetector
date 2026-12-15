import tempfile
import unittest
from pathlib import Path

from app import BASE_DIR, create_app


class PhishingDetectorAppTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        instance_dir = Path(self.temp_dir.name)
        app = create_app(
            {
                "TESTING": True,
                "DATABASE": str(instance_dir / "test.sqlite3"),
                "MODEL_PATH": str(instance_dir / "phishing_model.joblib"),
                "DATASET_PATH": str(BASE_DIR / "data" / "sample_emails.csv"),
            }
        )
        self.client = app.test_client()

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_health_reports_training_data(self) -> None:
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        self.assertGreater(response.json["training_samples"], 0)
        self.assertEqual(set(response.json["class_counts"]), {"phishing", "legitimate"})

    def test_scan_returns_explanation_url_and_history_entry(self) -> None:
        email = (
            "Urgent: Your account will be suspended today. "
            "Confirm your password at http://account-check.example.test/verify immediately."
        )
        response = self.client.post("/api/scan", json={"email": email})
        self.assertEqual(response.status_code, 200)
        result = response.json
        self.assertGreaterEqual(result["risk_score"], 0)
        self.assertLessEqual(result["risk_score"], 100)
        self.assertIn(result["risk_level"], {"Low", "Medium", "High"})
        self.assertGreaterEqual(result["model_probability"], 0)
        self.assertLessEqual(result["model_probability"], 100)
        self.assertTrue(result["reasons"])
        self.assertTrue(any(url["suspicious"] for url in result["suspicious_urls"]))

        history = self.client.get("/api/history")
        self.assertEqual(len(history.json), 1)
        self.assertEqual(history.json[0]["id"], result["id"])

    def test_scan_rejects_empty_and_non_text_email(self) -> None:
        empty_response = self.client.post("/api/scan", json={"email": "  "})
        wrong_type_response = self.client.post("/api/scan", json={"email": ["not", "text"]})
        self.assertEqual(empty_response.status_code, 400)
        self.assertEqual(wrong_type_response.status_code, 400)

    def test_scan_rejects_oversized_email(self) -> None:
        response = self.client.post("/api/scan", json={"email": "x" * 20_001})
        self.assertEqual(response.status_code, 413)

    def test_malformed_url_is_reported_without_failing_the_scan(self) -> None:
        response = self.client.post("/api/scan", json={"email": "Please review https://[invalid"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "Could not reliably parse this URL",
            response.json["suspicious_urls"][0]["reasons"],
        )

    def test_routine_meeting_note_does_not_get_high_risk(self) -> None:
        response = self.client.post(
            "/api/scan",
            json={"email": "The weekly team meeting is at 10 AM on Tuesday. The notes are in the shared folder."},
        )
        self.assertEqual(response.status_code, 200)
        self.assertLess(response.json["risk_score"], 65)


if __name__ == "__main__":
    unittest.main()
