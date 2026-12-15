"""Train the local phishing-language model from the bundled labeled examples."""

from __future__ import annotations

import csv
from collections import Counter
from pathlib import Path
from typing import Any

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline


BASE_DIR = Path(__file__).resolve().parent
DATASET_PATH = BASE_DIR / "data" / "sample_emails.csv"
MODEL_PATH = BASE_DIR / "instance" / "phishing_model.joblib"
VALID_LABELS = {"phishing", "legitimate"}


def train_model(dataset_path: Path = DATASET_PATH, model_path: Path = MODEL_PATH) -> dict[str, Any]:
    """Fit and save a text classifier; return a small summary for the CLI."""
    texts: list[str] = []
    labels: list[str] = []

    with dataset_path.open("r", encoding="utf-8", newline="") as dataset_file:
        reader = csv.DictReader(dataset_file)
        if not {"label", "text"}.issubset(reader.fieldnames or []):
            raise ValueError("Dataset must contain 'label' and 'text' columns.")

        for row_number, row in enumerate(reader, start=2):
            label = (row.get("label") or "").strip().lower()
            text = (row.get("text") or "").strip()
            if label not in VALID_LABELS or not text:
                raise ValueError(f"Invalid or empty dataset row at line {row_number}.")
            labels.append(label)
            texts.append(text)

    counts = Counter(labels)
    if len(texts) < 4 or set(counts) != VALID_LABELS:
        raise ValueError("Dataset needs at least four rows and examples from both labels.")

    model = Pipeline(
        steps=[
            (
                "tfidf",
                TfidfVectorizer(
                    lowercase=True,
                    strip_accents="unicode",
                    ngram_range=(1, 2),
                    sublinear_tf=True,
                    max_features=20_000,
                ),
            ),
            ("classifier", MultinomialNB(alpha=0.35)),
        ]
    )
    model.fit(texts, labels)

    model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": model,
            "training_samples": len(texts),
            "class_counts": dict(counts),
        },
        model_path,
    )
    return {
        "model_path": model_path,
        "training_samples": len(texts),
        "class_counts": dict(counts),
    }


if __name__ == "__main__":
    summary = train_model()
    print(f"Trained model saved to {summary['model_path']}")
    print(f"Training examples: {summary['training_samples']} ({summary['class_counts']})")
