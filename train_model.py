"""
train_model.py
---------------
Reads data/sample_urls.csv, extracts features for each URL, trains a
RandomForestClassifier, evaluates it on a held-out split, and saves the
trained model to detector/phish_model.joblib.
"""

import os
import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score

from detector.features import extract_features, FEATURE_NAMES

DATA_PATH = os.path.join(os.path.dirname(__file__), "data", "sample_urls.csv")
MODEL_OUT = os.path.join(
    os.path.dirname(__file__), "detector", "phish_model.joblib"
)


def build_dataset(csv_path: str) -> pd.DataFrame:
    df = pd.read_csv(csv_path)
    feature_rows = df["url"].apply(extract_features).apply(pd.Series)
    feature_rows = feature_rows[FEATURE_NAMES]
    feature_rows["label"] = df["label"]
    return feature_rows


def main():
    print(f"Loading dataset from {DATA_PATH} ...")
    df = build_dataset(DATA_PATH)
    X = df[FEATURE_NAMES]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    print(f"Training on {len(X_train)} samples, testing on {len(X_test)} ...")
    clf = RandomForestClassifier(
        n_estimators=200, max_depth=8, random_state=42, class_weight="balanced"
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    print(f"\nTest accuracy: {acc:.2%}\n")
    print(classification_report(y_test, y_pred, target_names=["legit", "phishing"]))

    # Feature importance summary
    importances = sorted(
        zip(FEATURE_NAMES, clf.feature_importances_),
        key=lambda x: x[1],
        reverse=True,
    )
    print("Top feature importances:")
    for name, importance in importances[:8]:
        print(f"  {name:30s} {importance:.3f}")

    os.makedirs(os.path.dirname(MODEL_OUT), exist_ok=True)
    joblib.dump(clf, MODEL_OUT)
    print(f"\nModel saved to {MODEL_OUT}")


if __name__ == "__main__":
    main()
