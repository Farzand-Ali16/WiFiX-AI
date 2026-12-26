"""Loads the trained models, retraining when the file is missing or incompatible."""
import json

import joblib
import sklearn

from ai_engine.train import train
from config.settings import METRICS_PATH, MODEL_PATH
from password_analyzer.features import FEATURE_NAMES, extract


class StrengthModel:
    """Only loads the model file shipped with (or trained by) this project.

    joblib files can execute code when loaded: never substitute one from elsewhere.
    """

    def __init__(self):
        bundle = None
        if MODEL_PATH.exists():
            try:
                bundle = joblib.load(MODEL_PATH)
            except Exception:  # corrupt or built by an incompatible library version
                bundle = None
        if (not bundle or bundle.get("sklearn") != sklearn.__version__
                or bundle.get("features") != FEATURE_NAMES):
            train()
            bundle = joblib.load(MODEL_PATH)
        self.models = bundle["models"]

    def predict(self, password: str) -> dict:
        row = [extract(password)]
        out = {}
        for name, model in self.models.items():
            probs = dict(zip(model.classes_, model.predict_proba(row)[0]))
            label = max(probs, key=probs.get)
            out[name] = {"label": str(label), "confidence": float(probs[label])}
        return out

    def probabilities(self, password: str) -> list:
        row = [extract(password)]
        return [{"model": name.replace("_", " "), "class": str(label), "probability": float(p)}
                for name, model in self.models.items()
                for label, p in zip(model.classes_, model.predict_proba(row)[0])]

    @staticmethod
    def metrics() -> dict:
        return json.loads(METRICS_PATH.read_text(encoding="utf-8"))
