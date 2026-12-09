"""
train_model.py - run ONCE before starting the app.

Trains a Random Forest on NSL-KDD using only features that can be computed from
live network traffic, and saves it as ids_model.joblib.
Uses the dataset paths/loader already set up in ids_prototype.py, so keep that
file (and your .arff files) in the same folder as this script.
"""
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import OrdinalEncoder

import ids_prototype as proto
from ids_engine import FEATURES, CAT


def main(df=None):
    if df is None:
        print("Loading NSL-KDD...")
        df = proto.load_real_data()
    missing = [c for c in FEATURES if c not in df.columns]
    if missing:
        raise SystemExit(f"Dataset is missing expected columns: {missing}")

    y = (df["attack_category"] != "normal").astype(int)     # 1 = attack / anomaly
    X = df[FEATURES].copy()
    enc = OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1)
    X[CAT] = enc.fit_transform(X[CAT])

    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, random_state=42, stratify=y)
    clf = RandomForestClassifier(n_estimators=100, max_depth=12, min_samples_leaf=3,
                                 random_state=42, n_jobs=-1).fit(Xtr, ytr)
    print(classification_report(yte, clf.predict(Xte), target_names=["normal", "attack"]))

    joblib.dump({"clf": clf, "enc": enc, "features": FEATURES}, "ids_model.joblib")
    print("Saved ids_model.joblib")


if __name__ == "__main__":
    main()
