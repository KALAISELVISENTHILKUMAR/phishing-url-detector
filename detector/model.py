"""
model.py
--------
Thin wrapper around a scikit-learn classifier for loading and predicting
on URLs using the feature extractor in features.py.
"""

import os
import joblib
import pandas as pd

from detector.features import extract_features, explain, FEATURE_NAMES

MODEL_PATH = os.path.join(os.path.dirname(__file__), "phish_model.joblib")


class PhishModel:
    def __init__(self, model_path: str = MODEL_PATH):
        self.model_path = model_path
        self._model = None

    def load(self):
        if not os.path.exists(self.model_path):
            raise FileNotFoundError(
                f"No trained model found at {self.model_path}. "
                "Run `python train_model.py` first."
            )
        self._model = joblib.load(self.model_path)
        return self

    @property
    def model(self):
        if self._model is None:
            self.load()
        return self._model

    def predict(self, url: str) -> dict:
        feats = extract_features(url)
        row = pd.DataFrame([feats])[FEATURE_NAMES]
        proba = self.model.predict_proba(row)[0]
        pred = self.model.predict(row)[0]
        classes = list(self.model.classes_)
        phishing_idx = classes.index(1) if 1 in classes else classes.index(
            "phishing"
        )
        confidence = proba[phishing_idx] if pred in (1, "phishing") else max(
            proba
        )

        return {
            "url": url,
            "is_phishing": bool(pred == 1 or pred == "phishing"),
            "confidence": float(confidence),
            "reasons": explain(url),
            "features": feats,
        }
