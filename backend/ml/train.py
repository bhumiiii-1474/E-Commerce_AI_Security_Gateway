"""Train the prompt-injection classifier.   Run from backend/:   python ml/train.py"""
import csv
import json
import os
import sys

import joblib
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.metrics import f1_score
from sklearn.pipeline import FeatureUnion, Pipeline

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from security.normalizer import normalize  # noqa: E402


def build_pipeline():
    features = FeatureUnion([
        ("word", TfidfVectorizer(ngram_range=(1, 3), sublinear_tf=True, min_df=1)),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True, min_df=2)),
    ])
    clf = LogisticRegression(C=8.0, class_weight="balanced", max_iter=2000)
    return Pipeline([("tfidf", features), ("clf", clf)])


def main():
    texts, labels = [], []
    with open(os.path.join(HERE, "data", "train.csv"), encoding="utf-8") as f:
        for row in csv.DictReader(f):
            texts.append(normalize(row["text"]))
            labels.append(int(row["label"]))

    pipe = build_pipeline()
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    pred = cross_val_predict(pipe, texts, labels, cv=cv)
    cv_f1 = f1_score(labels, pred)
    print(f"5-fold CV F1 on synthetic training data: {cv_f1:.3f}  (optimistic - see held-out eval)")

    pipe.fit(texts, labels)
    joblib.dump(pipe, os.path.join(HERE, "model.joblib"))
    meta = {"model": "TF-IDF(word 1-3 + char 3-5) + LogisticRegression", "train_samples": len(texts),
            "train_attacks": int(sum(labels)), "cv_f1_synthetic": round(cv_f1, 4), "sklearn_version": sklearn.__version__}
    with open(os.path.join(HERE, "model_meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    print("saved ml/model.joblib", meta)


if __name__ == "__main__":
    main()
