"""Train and evaluate the Decision Tree and Random Forest.

Run: python -m ai_engine.train
"""
import json

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.tree import DecisionTreeClassifier

from ai_engine.dataset import generate
from config.settings import DATASET_DIR, METRICS_PATH, MODEL_DIR, MODEL_PATH, RANDOM_SEED
from password_analyzer.analyzer import LABELS
from password_analyzer.features import FEATURE_NAMES, extract


def train(save: bool = True) -> dict:
    path = DATASET_DIR / "synthetic_passwords.csv"
    if path.exists():
        data = pd.read_csv(path, dtype=str, keep_default_na=False)
    else:
        data = generate()
        data.to_csv(path, index=False)
    X = np.array([extract(p) for p in data.password])
    y = data.label.to_numpy()
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=RANDOM_SEED)

    models = {
        "decision_tree": DecisionTreeClassifier(max_depth=10, min_samples_leaf=3,
                                                random_state=RANDOM_SEED),
        "random_forest": RandomForestClassifier(n_estimators=80, max_depth=12, min_samples_leaf=2,
                                                random_state=RANDOM_SEED, n_jobs=1),
    }
    metrics = {"samples": len(data), "test_samples": len(y_test), "labels": LABELS, "models": {}}
    folds = StratifiedKFold(5, shuffle=True, random_state=RANDOM_SEED)
    for name, model in models.items():
        cv = cross_val_score(model, X_train, y_train, cv=folds, scoring="f1_macro")
        model.fit(X_train, y_train)
        pred = model.predict(X_test)
        metrics["models"][name] = {
            "accuracy": accuracy_score(y_test, pred),
            "cv_f1_mean": float(cv.mean()), "cv_f1_std": float(cv.std()),
            "report": classification_report(y_test, pred, labels=LABELS, output_dict=True),
            "confusion_matrix": confusion_matrix(y_test, pred, labels=LABELS).tolist(),
        }
    metrics["feature_importance"] = dict(zip(
        FEATURE_NAMES, models["random_forest"].feature_importances_.round(4).tolist()))

    if save:
        MODEL_DIR.mkdir(parents=True, exist_ok=True)
        joblib.dump({"models": models, "features": FEATURE_NAMES,
                     "sklearn": sklearn.__version__}, MODEL_PATH, compress=3)
        METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


if __name__ == "__main__":
    for model_name, result in train()["models"].items():
        macro = result["report"]["macro avg"]
        print(f"{model_name}: accuracy={result['accuracy']:.3f} precision={macro['precision']:.3f} "
              f"recall={macro['recall']:.3f} f1={macro['f1-score']:.3f} "
              f"cv_f1={result['cv_f1_mean']:.3f}")
