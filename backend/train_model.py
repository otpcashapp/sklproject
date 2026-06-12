"""
PhishGuard - Model Training Script
====================================
Trains a calibrated ML pipeline on a phishing URL dataset and saves a model
bundle (pipeline + feature importances) to model/phishing_model.joblib.

Pipeline:  StandardScaler → RandomForest / XGBoost → CalibratedClassifierCV
           (Platt scaling, cv='prefit' on a held-out calibration split)

Dataset format (CSV):
    url,label
    https://google.com,0
    http://192.168.1.1/paypal-login,1
    label: 0 = legitimate, 1 = phishing

How to get a dataset:
  Option A (recommended): Kaggle phishing dataset
    https://www.kaggle.com/datasets/eswarchandt/phishing-website-detector
    Save as backend/data/dataset.csv
  Option B: python data_collector.py  (fetches PhishTank + Tranco)
"""

import os
import sys
import time
import joblib
import warnings
import argparse

import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, classification_report, confusion_matrix, roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

warnings.filterwarnings('ignore')

try:
    from xgboost import XGBClassifier
    HAS_XGB = True
except ImportError:
    HAS_XGB = False
    print("[Warning] xgboost not installed — only Random Forest will be trained.")

from feature_extractor import extract_features, FEATURE_ORDER

BASE_DIR = os.path.dirname(__file__)
DATA_DIR = os.path.join(BASE_DIR, 'data')
MODEL_DIR = os.path.join(BASE_DIR, 'model')
MODEL_PATH = os.path.join(MODEL_DIR, 'phishing_model.joblib')


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

def load_dataset(csv_path: str) -> pd.DataFrame:
    df = pd.read_csv(csv_path)
    print(f"[Data] Loaded {len(df):,} rows from {csv_path}")
    df.columns = [c.strip().lower() for c in df.columns]

    url_col = next((c for c in df.columns if 'url' in c), None)
    label_col = next(
        (c for c in df.columns if c in ('label', 'result', 'status', 'phishing')), None
    )
    if url_col is None or label_col is None:
        raise ValueError(
            f"Cannot find url/label columns. Found: {list(df.columns)}\n"
            "Rename your columns to 'url' and 'label'."
        )

    df = df[[url_col, label_col]].rename(columns={url_col: 'url', label_col: 'label'}).dropna()

    unique = set(df['label'].unique())
    if unique == {-1, 1}:
        df['label'] = df['label'].map({1: 0, -1: 1})
    elif unique <= {'phishing', 'legitimate', 'benign', 'defacement'}:
        df['label'] = df['label'].map(
            {'legitimate': 0, 'benign': 0, 'phishing': 1, 'defacement': 1}
        )

    df['label'] = pd.to_numeric(df['label'], errors='coerce')
    df = df[df['label'].isin([0, 1])].reset_index(drop=True)
    df['label'] = df['label'].astype(int)

    print(f"[Data] Phishing: {(df['label']==1).sum():,} | Legitimate: {(df['label']==0).sum():,}")
    return df


# ---------------------------------------------------------------------------
# Feature extraction
# ---------------------------------------------------------------------------

def build_feature_matrix(df: pd.DataFrame) -> np.ndarray:
    rows, errors = [], 0
    total = len(df)
    start = time.time()
    for i, url in enumerate(df['url']):
        if i % 2000 == 0:
            elapsed = time.time() - start
            print(f"  Extracting: {i:>6}/{total} ({i/total*100:.1f}%)  {elapsed:.1f}s")
        try:
            vector, _ = extract_features(str(url))
            rows.append(vector)
        except Exception:
            rows.append([0] * len(FEATURE_ORDER))
            errors += 1
    if errors:
        print(f"[Warning] Feature extraction failed for {errors} URLs (zeroed).")
    return np.array(rows, dtype=float)


# ---------------------------------------------------------------------------
# Training
# ---------------------------------------------------------------------------

def build_and_fit(name: str, clf, X_train, y_train):
    """
    Wrap clf in a StandardScaler pipeline, then Platt-calibrate using 5-fold CV.
    cv=5 fits+calibrates internally — no separate calib split required.
    """
    pipe = Pipeline([('scaler', StandardScaler()), ('clf', clf)])
    calibrated = CalibratedClassifierCV(pipe, cv=5, method='sigmoid')
    calibrated.fit(X_train, y_train)

    # Average feature importances across the 5 calibrated sub-estimators
    importances = np.mean([
        cc.estimator.named_steps['clf'].feature_importances_
        for cc in calibrated.calibrated_classifiers_
    ], axis=0)
    return calibrated, importances


def evaluate(model, X_test, y_test, name: str) -> dict:
    y_pred = model.predict(X_test)
    y_proba = model.predict_proba(X_test)[:, 1]
    acc = accuracy_score(y_test, y_pred)
    auc = roc_auc_score(y_test, y_proba)
    print(f"\n--- {name} ---")
    print(f"Accuracy : {acc:.4f}   ROC-AUC : {auc:.4f}")
    print(classification_report(y_test, y_pred, target_names=['Legitimate', 'Phishing']))
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, y_pred))
    return {'model': model, 'accuracy': acc, 'auc': auc}


def print_top_features(importances: np.ndarray, top_n: int = 15):
    ranked = sorted(zip(FEATURE_ORDER, importances), key=lambda x: -x[1])
    print(f"\nTop {top_n} features by importance:")
    for i, (name, imp) in enumerate(ranked[:top_n], 1):
        bar = '█' * int(imp * 200)
        print(f"  {i:>2}. {name:<35} {imp:.4f}  {bar}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Train PhishGuard ML model")
    parser.add_argument('--data', default=None, help="Path to dataset CSV")
    parser.add_argument('--test-size', type=float, default=0.20,
                        help="Fraction held out for final test (default 0.20)")
    args = parser.parse_args()

    # Find dataset
    csv_path = args.data or next(
        (p for p in [
            os.path.join(DATA_DIR, 'dataset.csv'),
            os.path.join(DATA_DIR, 'phishing_dataset.csv'),
            os.path.join(DATA_DIR, 'urls.csv'),
        ] if os.path.exists(p)),
        None
    )
    if not csv_path:
        print("ERROR: No dataset found. Place your CSV at backend/data/dataset.csv")
        print("Columns needed: url, label  (0 = legitimate, 1 = phishing)")
        sys.exit(1)

    df = load_dataset(csv_path)
    if len(df) < 100:
        print("ERROR: Dataset too small (< 100 rows).")
        sys.exit(1)

    print("\n[Feature Extraction] This may take a few minutes for large datasets...")
    X = build_feature_matrix(df)
    y = df['label'].values

    # Split: train (80%) | test (20%)
    # Calibration is handled internally by CalibratedClassifierCV(cv=5)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=args.test_size, stratify=y, random_state=42
    )
    print(f"\n[Split] Train: {len(X_train):,} | Test: {len(X_test):,}")

    # Train candidates
    results = {}
    print("\n========== MODEL TRAINING ==========")

    rf_clf = RandomForestClassifier(
        n_estimators=300, max_depth=None, min_samples_split=5,
        n_jobs=-1, random_state=42
    )
    model_rf, imp_rf = build_and_fit("Random Forest", rf_clf, X_train, y_train)
    results['RandomForest'] = {**evaluate(model_rf, X_test, y_test, "Random Forest"), 'importances': imp_rf}

    if HAS_XGB:
        xgb_clf = XGBClassifier(
            n_estimators=300, max_depth=6, learning_rate=0.1,
            subsample=0.8, colsample_bytree=0.8,
            eval_metric='logloss', n_jobs=-1, random_state=42,
            verbosity=0,
        )
        model_xgb, imp_xgb = build_and_fit("XGBoost", xgb_clf, X_train, y_train)
        results['XGBoost'] = {**evaluate(model_xgb, X_test, y_test, "XGBoost"), 'importances': imp_xgb}

    # Pick best by AUC
    best_name = max(results, key=lambda k: results[k]['auc'])
    best = results[best_name]
    print(f"\n[Best] {best_name}  (AUC={best['auc']:.4f})")

    importances = best['importances']
    print_top_features(importances)

    # Save model bundle
    bundle = {
        'model':          best['model'],       # CalibratedClassifierCV(Pipeline)
        'feature_names':  FEATURE_ORDER,
        'importances':    {n: float(v) for n, v in zip(FEATURE_ORDER, importances)},
        'model_name':     best_name,
        'auc':            best['auc'],
    }
    os.makedirs(MODEL_DIR, exist_ok=True)
    joblib.dump(bundle, MODEL_PATH)
    print(f"\n[Saved] {MODEL_PATH}")
    print("[Done] Start backend with:  py -3 -m uvicorn app:app --port 8000")


if __name__ == '__main__':
    main()
