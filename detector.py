"""Phishing email scoring using a trained text model and explainable signals."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import joblib

from train_model import DATASET_PATH, MODEL_PATH, train_model


URL_PATTERN = re.compile(r"""(?i)\b(?:https?://|www\.)[^\s<>"']+""")
RISK_PHRASES: tuple[tuple[str, re.Pattern[str], int], ...] = (
    (
        "Urgent or time-pressured language",
        re.compile(
            r"\b(?:immediately|urgent|within 24 hours|act now|final notice|expires today|right away|today only)\b",
            re.IGNORECASE,
        ),
        18,
    ),
    (
        "Request for passwords or security codes",
        re.compile(
            r"\b(?:password|login credentials|one[- ]time code|verification code|security code|bank details)\b",
            re.IGNORECASE,
        ),
        24,
    ),
    (
        "Threat of account suspension or loss",
        re.compile(
            r"\b(?:suspend(?:ed)?|locked|permanently deleted|files will be deleted|terminated|disabled)\b",
            re.IGNORECASE,
        ),
        20,
    ),
    (
        "Unusual payment or financial request",
        re.compile(
            r"\b(?:gift card|wire transfer|card number|billing details|pay now|payment failed|refund.*bank details)\b",
            re.IGNORECASE,
        ),
        20,
    ),
)
SHORTENER_HOSTS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly"}


def load_or_train_model(
    model_path: Path = MODEL_PATH,
    dataset_path: Path = DATASET_PATH,
) -> dict[str, Any]:
    """Load a current local model, training it from the bundled data if needed."""
    if not model_path.exists() or model_path.stat().st_mtime < dataset_path.stat().st_mtime:
        train_model(dataset_path=dataset_path, model_path=model_path)
    artifact = joblib.load(model_path)
    if not isinstance(artifact, dict) or "model" not in artifact:
        raise ValueError("The saved model artifact is invalid. Remove it and train again.")
    return artifact


def _inspect_url(raw_url: str) -> tuple[str, list[str]]:
    cleaned = raw_url.rstrip(".,;:!?)]}")
    candidate = cleaned if "://" in cleaned else f"https://{cleaned}"
    try:
        parsed = urlsplit(candidate)
        host = (parsed.hostname or "").rstrip(".").lower()
    except ValueError:
        return cleaned, ["Could not reliably parse this URL"]
    findings: list[str] = []

    if not host:
        return cleaned, ["Could not reliably parse this URL"]
    if parsed.scheme.lower() == "http":
        findings.append("Uses unencrypted HTTP")
    if host in SHORTENER_HOSTS:
        findings.append("Uses a URL shortener that hides the destination")
    if host.startswith("xn--") or ".xn--" in host:
        findings.append("Contains an internationalized/punycode domain")
    if parsed.username is not None or parsed.password is not None:
        findings.append("Contains user-info before the hostname")

    try:
        import ipaddress

        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        findings.append("Uses an IP address instead of a named domain")

    return cleaned, findings


def analyze_email(email_text: str, artifact: dict[str, Any]) -> dict[str, Any]:
    """Return a model probability, a risk score, and reasons a person can inspect."""
    model = artifact["model"]
    classes = list(model.classes_)
    if "phishing" not in classes:
        raise ValueError("The trained model is missing its phishing class.")

    phishing_index = classes.index("phishing")
    model_probability = float(model.predict_proba([email_text])[0][phishing_index])
    reasons: list[str] = []
    heuristic_points = 0

    for label, pattern, points in RISK_PHRASES:
        if pattern.search(email_text):
            reasons.append(label)
            heuristic_points += points

    suspicious_urls: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    for match in URL_PATTERN.findall(email_text):
        url, url_findings = _inspect_url(match)
        if url in seen_urls:
            continue
        seen_urls.add(url)
        suspicious_urls.append(
            {"url": url, "suspicious": bool(url_findings), "reasons": url_findings}
        )
        if url_findings:
            heuristic_points += 22
            reasons.extend(f"Link: {finding}" for finding in url_findings)

    heuristic_score = min(100.0, float(heuristic_points))
    risk_score = round((model_probability * 65) + (heuristic_score * 0.35))
    risk_score = max(0, min(100, risk_score))

    if risk_score >= 65:
        risk_level = "High"
        verdict = "Likely phishing"
    elif risk_score >= 35:
        risk_level = "Medium"
        verdict = "Potentially suspicious"
    else:
        risk_level = "Low"
        verdict = "No strong indicators found"

    if not reasons and model_probability >= 0.5:
        reasons.append("The text model found language patterns associated with phishing in its sample data")
    if not reasons:
        reasons.append("No strong phishing indicators were found in this email")

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "verdict": verdict,
        "model_probability": round(model_probability * 100),
        "heuristic_score": round(heuristic_score),
        "reasons": reasons,
        "suspicious_urls": suspicious_urls,
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
