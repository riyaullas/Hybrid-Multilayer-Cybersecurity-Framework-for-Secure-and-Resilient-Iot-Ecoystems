
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

MODEL_DIR = Path(__file__).resolve().parent / "network_model"
MODEL_PATH = MODEL_DIR / "random_forest.joblib"
PREPROCESS_PATH = MODEL_DIR / "preprocessing.joblib"
# RFE + MLP from the same training run (ml_image_detection/train_tabular_models.py): an MLP on the 20 RFE-selected
# features of the same imputed matrix. Optional: the Random Forest works without it.
RFE_MLP_PATH = MODEL_DIR / "rfe_mlp.joblib"
MODELS = {"random_forest": "RandomForest-CICIoMT2024", "rfe_mlp": "RFE+MLP-CICIoMT2024"}

if not MODEL_PATH.exists() or not PREPROCESS_PATH.exists():
    raise RuntimeError(
        "Network detector model files are missing. "
        "Copy the trained model artifacts into app/network_model."
    )

model = joblib.load(MODEL_PATH)
preprocessing = joblib.load(PREPROCESS_PATH)

FEATURES = preprocessing["features"]
imputer = preprocessing["imputer"]


_rfe_mlp = None


def _load_rfe_mlp():
    global _rfe_mlp
    if _rfe_mlp is None:
        if not RFE_MLP_PATH.exists():
            raise RuntimeError("The RFE + MLP model file is missing from app/network_model.")
        saved = joblib.load(RFE_MLP_PATH)
        _rfe_mlp = (saved["model"], [FEATURES.index(f) for f in saved["features"]], saved["features"])
    return _rfe_mlp


def predict_network_traffic(sample: dict, model_name: str = "random_forest"):
    if model_name not in MODELS:
        raise ValueError("Unknown model. Use one of: " + ", ".join(MODELS))
    missing = [feature for feature in FEATURES if feature not in sample]
    if missing:
        raise ValueError(
            "Missing required network features: " + ", ".join(missing)
        )

    try:
        frame = pd.DataFrame(
            [[float(sample[feature]) for feature in FEATURES]],
            columns=FEATURES,
        )
    except (TypeError, ValueError):
        raise ValueError("Every feature must be a numeric value.")

    values = frame.to_numpy(dtype=float)
    if not np.isfinite(values).all():
        raise ValueError("Features must contain finite numeric values.")

    transformed = imputer.transform(frame)
    chosen, feature_count = model, len(FEATURES)
    if model_name == "rfe_mlp":
        chosen, indices, selected = _load_rfe_mlp()
        transformed, feature_count = transformed[:, indices], len(selected)
    prediction = str(chosen.predict(transformed)[0])

    probabilities = None
    if hasattr(chosen, "predict_proba"):
        probabilities = {
            str(label): round(float(prob), 6)
            for label, prob in zip(
                chosen.classes_, chosen.predict_proba(transformed)[0]
            )
        }

    return {
        "classification": prediction,
        "model": MODELS[model_name],
        "feature_count": feature_count,
        "probabilities": probabilities,
        "synthetic": False,
        "warning": (
            "Research prototype. Supply the same numeric network-flow "
            "features and units used during training. Output is not a "
            "guarantee of compromise or a calibrated risk probability."
        ),
    }
