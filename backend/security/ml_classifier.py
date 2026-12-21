"""ML prompt-injection classifier (TF-IDF word + char n-grams -> Logistic Regression).

The model file is produced by ml/train.py. If it is missing the gateway keeps
working in rules-only mode, so the API never crashes because of the model.
"""
import json
import os

from security.normalizer import normalize

_ML_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ml")
MODEL_PATH = os.path.join(_ML_DIR, "model.joblib")
META_PATH = os.path.join(_ML_DIR, "model_meta.json")


class InjectionModel:
    def __init__(self, path: str = MODEL_PATH):
        self.path = path
        self._pipeline = None
        self._tried = False

    def _load(self):
        if self._tried:
            return
        self._tried = True
        try:
            import joblib
            if os.path.exists(self.path):
                self._pipeline = joblib.load(self.path)
        except Exception:
            self._pipeline = None

    @property
    def available(self) -> bool:
        self._load()
        return self._pipeline is not None

    def predict_proba(self, text: str):
        """Probability (0..1) that the text is an injection attempt, or None if no model."""
        self._load()
        if self._pipeline is None:
            return None
        return float(self._pipeline.predict_proba([normalize(text)])[0][1])

    def metadata(self) -> dict:
        try:
            with open(META_PATH, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}


_model = InjectionModel()


def get_model() -> InjectionModel:
    return _model
