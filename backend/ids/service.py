"""
Network IDS Prediction Service

Loads the trained multiclass Random Forest IDS model and label encoder,
and runs predictions on adapted flow feature dataframes.
"""

from pathlib import Path
import joblib
import numpy as np
import pandas as pd

MODEL_DIR = Path(__file__).resolve().parent.parent / "models" / "ids"
MODEL_FILE = MODEL_DIR / "random_forest_multiclass.pkl"
LABEL_ENCODER_FILE = MODEL_DIR / "label_encoder.pkl"


class IdsModelState:
    model = None
    label_encoder = None
    loaded = False
    error = None

state = IdsModelState()


def load_ids_models():
    try:
        if not MODEL_FILE.exists():
            raise FileNotFoundError(f"Model not found: {MODEL_FILE}")
        if not LABEL_ENCODER_FILE.exists():
            raise FileNotFoundError(f"Label encoder not found: {LABEL_ENCODER_FILE}")

        state.model = joblib.load(MODEL_FILE)
        state.label_encoder = joblib.load(LABEL_ENCODER_FILE)
        state.loaded = True
        state.error = None
        print(f"✅ IDS model loaded successfully. Classes: {list(state.label_encoder.classes_)}")
    except Exception as e:
        state.loaded = False
        state.error = str(e)
        print(f"⚠️  IDS model failed to load: {e}")


load_ids_models()


def predict_flows(X: pd.DataFrame):
    """
    Run the IDS model on a prepared feature dataframe.
    Returns (predictions: list[str], confidence: list[float] 0-100, proba: np.ndarray).

    `proba` is the full per-class probability matrix (n_flows x n_classes,
    columns ordered per state.label_encoder.classes_) — used for aggregate
    "possible attack categories" reporting, not just the top-1 label.
    """
    if not state.loaded:
        raise RuntimeError(f"IDS model is not loaded: {state.error}")

    proba = state.model.predict_proba(X)
    encoded = proba.argmax(axis=1)
    predictions = state.label_encoder.inverse_transform(encoded.astype(int))
    confidence = (proba.max(axis=1) * 100).tolist()

    return predictions.tolist(), confidence, proba


def summarize_predictions(predictions: list, confidence: list, total_flows_seen: int, invalid_count: int):
    """Builds the same style of report predict_pcap.py / predict_csv.py produced, as JSON."""
    total = len(predictions)
    if total == 0:
        return {
            "flows_seen": total_flows_seen,
            "valid_flows": 0,
            "invalid_flows": invalid_count,
            "benign_count": 0,
            "malicious_count": 0,
            "benign_percentage": 0,
            "malicious_percentage": 0,
            "dominant_attack": "None",
            "threat_status": "NO VALID FLOWS TO ANALYZE",
            "distribution": {},
            "average_confidence": 0,
        }

    series = pd.Series(predictions)
    distribution = series.value_counts().to_dict()

    benign_count = int((series == "Benign").sum())
    malicious_count = total - benign_count

    attack_only = series[series != "Benign"]
    dominant_attack = attack_only.value_counts().idxmax() if not attack_only.empty else "None"

    threat_status = "MALICIOUS TRAFFIC DETECTED" if malicious_count > 0 else "NO MALICIOUS TRAFFIC DETECTED"

    return {
        "flows_seen": total_flows_seen,
        "valid_flows": total,
        "invalid_flows": invalid_count,
        "benign_count": benign_count,
        "malicious_count": malicious_count,
        "benign_percentage": round(benign_count / total * 100, 2),
        "malicious_percentage": round(malicious_count / total * 100, 2),
        "dominant_attack": dominant_attack,
        "threat_status": threat_status,
        "distribution": {k: int(v) for k, v in distribution.items()},
        "average_confidence": round(float(np.mean(confidence)), 2) if confidence else 0,
    }
