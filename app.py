"""Flask application for the local AI-based phishing email detector."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, render_template, request

from detector import analyze_email, load_or_train_model


BASE_DIR = Path(__file__).resolve().parent
MAX_EMAIL_LENGTH = 20_000
HISTORY_LIMIT = 25


def _connect(database_path: str) -> sqlite3.Connection:
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    return connection


def _initialize_database(database_path: str) -> None:
    with closing(_connect(database_path)) as connection, connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scanned_at TEXT NOT NULL,
                preview TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                verdict TEXT NOT NULL,
                reasons_json TEXT NOT NULL,
                urls_json TEXT NOT NULL
            )
            """
        )


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_mapping(
        DATABASE=str(BASE_DIR / "instance" / "scans.sqlite3"),
        MODEL_PATH=str(BASE_DIR / "instance" / "phishing_model.joblib"),
        DATASET_PATH=str(BASE_DIR / "data" / "sample_emails.csv"),
    )
    if test_config:
        app.config.update(test_config)

    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    Path(app.config["MODEL_PATH"]).parent.mkdir(parents=True, exist_ok=True)
    _initialize_database(app.config["DATABASE"])
    app.extensions["phishing_model"] = load_or_train_model(
        model_path=Path(app.config["MODEL_PATH"]),
        dataset_path=Path(app.config["DATASET_PATH"]),
    )

    @app.get("/")
    def index() -> str:
        return render_template("index.html")

    @app.get("/api/health")
    def health() -> Any:
        artifact = app.extensions["phishing_model"]
        return jsonify(
            {
                "status": "ok",
                "training_samples": artifact["training_samples"],
                "class_counts": artifact["class_counts"],
            }
        )

    @app.get("/api/history")
    def history() -> Any:
        with closing(_connect(app.config["DATABASE"])) as connection, connection:
            rows = connection.execute(
                """
                SELECT id, scanned_at, preview, risk_score, risk_level, verdict,
                       reasons_json, urls_json
                FROM scans ORDER BY id DESC LIMIT ?
                """,
                (HISTORY_LIMIT,),
            ).fetchall()
        return jsonify(
            [
                {
                    "id": row["id"],
                    "scanned_at": row["scanned_at"],
                    "preview": row["preview"],
                    "risk_score": row["risk_score"],
                    "risk_level": row["risk_level"],
                    "verdict": row["verdict"],
                    "reasons": json.loads(row["reasons_json"]),
                    "suspicious_urls": json.loads(row["urls_json"]),
                }
                for row in rows
            ]
        )

    @app.post("/api/scan")
    def scan() -> Any:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Send a JSON object with an 'email' field."}), 400
        email_text = payload.get("email")
        if not isinstance(email_text, str):
            return jsonify({"error": "The email field must be text."}), 400
        if not email_text.strip():
            return jsonify({"error": "Paste an email message before scanning."}), 400
        if len(email_text) > MAX_EMAIL_LENGTH:
            return jsonify(
                {"error": f"Email text must be {MAX_EMAIL_LENGTH:,} characters or fewer."}
            ), 413

        result = analyze_email(email_text, app.extensions["phishing_model"])
        preview = " ".join(email_text.split())[:240]
        with closing(_connect(app.config["DATABASE"])) as connection, connection:
            cursor = connection.execute(
                """
                INSERT INTO scans
                    (scanned_at, preview, risk_score, risk_level, verdict, reasons_json, urls_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result["scanned_at"],
                    preview,
                    result["risk_score"],
                    result["risk_level"],
                    result["verdict"],
                    json.dumps(result["reasons"]),
                    json.dumps(result["suspicious_urls"]),
                ),
            )
            result["id"] = cursor.lastrowid
        return jsonify(result)

    return app


app = create_app()


if __name__ == "__main__":
    app.run(debug=True)
