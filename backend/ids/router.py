"""
Network Intrusion Detection Module
FastAPI router exposing PCAP/Flow-CSV upload, conversion, and prediction.
"""

import io
import time
import uuid
from pathlib import Path

import pandas as pd
from fastapi import APIRouter, UploadFile, File, HTTPException
from fastapi.responses import FileResponse

from . import service
from . import analytics
from .adapter import adapt_flow_features
from .pcap_convert import convert_pcap_to_csv, cicflowmeter_available, PcapConversionError

router = APIRouter(tags=["Network Intrusion Detection"])

RESULTS_DIR = Path(__file__).resolve().parent.parent / "uploads"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

MAX_PREVIEW_ROWS = 500


@router.get("/health")
def health():
    return {
        "status": "ok" if service.state.loaded else "model_not_loaded",
        "model_loaded": service.state.loaded,
        "pcap_conversion_available": cicflowmeter_available(),
        "error": service.state.error,
    }


@router.get("/classes")
def classes():
    if not service.state.loaded:
        raise HTTPException(status_code=503, detail=f"IDS model is not loaded: {service.state.error}")
    return {"attack_classes": list(service.state.label_encoder.classes_)}


def _run_prediction_and_respond(df: pd.DataFrame, source: str, original_filename: str, upload_kind: str):
    if not service.state.loaded:
        raise HTTPException(status_code=503, detail=f"IDS model is not loaded: {service.state.error}")

    total_seen = len(df)

    X, invalid_mask, missing, renamed_df = adapt_flow_features(df, source=source)
    if missing:
        raise HTTPException(
            status_code=422,
            detail={
                "message": "Uploaded flow data is missing required model features.",
                "missing_features": missing,
            },
        )

    if X.empty:
        raise HTTPException(status_code=422, detail="No valid flows remained after feature validation.")

    predictions, confidence, proba = service.predict_flows(X)
    summary = service.summarize_predictions(predictions, confidence, total_seen, int(invalid_mask.sum()))

    valid_df = renamed_df.loc[~invalid_mask].reset_index(drop=True).copy()

    # Use the source CSV's own "Flow ID" column if present (standard
    # CICFlowMeter output includes one); otherwise generate stable
    # sequential IDs so the results table always has something to key on.
    if "Flow ID" not in valid_df.columns:
        valid_df.insert(0, "Flow ID", [f"flow-{i+1:06d}" for i in range(len(valid_df))])

    valid_df["Predicted_Attack"] = predictions
    valid_df["Prediction_Confidence"] = confidence

    # Persist full results for download
    result_id = f"{Path(original_filename).stem}_{uuid.uuid4().hex[:8]}_predictions.csv"
    result_path = RESULTS_DIR / result_id
    valid_df.to_csv(result_path, index=False)

    preview_df = valid_df.head(MAX_PREVIEW_ROWS)
    flows_preview = preview_df.to_dict(orient="records")

    # Keep the JSON payload light: only key identifying columns + prediction
    key_cols = [c for c in ["Flow ID", "Dst Port", "Protocol", "Flow Duration", "Predicted_Attack", "Prediction_Confidence"] if c in preview_df.columns]
    lightweight_preview = preview_df[key_cols].to_dict(orient="records") if key_cols else flows_preview

    # --- Analytics: risk assessment, traffic behaviour, indicators,
    # aggregate attack-category distribution, feature importance ---
    risk_assessment = analytics.compute_risk_assessment(
        summary["malicious_count"], summary["valid_flows"], summary["average_confidence"]
    )
    traffic_behaviour = analytics.compute_traffic_behaviour(X, renamed_df.loc[~invalid_mask])
    behaviour_indicators = analytics.compute_behaviour_indicators(traffic_behaviour)
    attack_category_distribution = analytics.aggregate_class_distribution(
        proba, list(service.state.label_encoder.classes_), top_n=6
    )
    feature_importance = analytics.get_feature_importance(top_n=10)

    return {
        "upload_kind": upload_kind,
        "filename": original_filename,
        "summary": summary,
        "risk_assessment": risk_assessment,
        "traffic_behaviour": traffic_behaviour,
        "behaviour_indicators": behaviour_indicators,
        "attack_category_distribution": attack_category_distribution,
        "feature_importance": feature_importance,
        "preview_truncated": len(valid_df) > MAX_PREVIEW_ROWS,
        "preview_row_count": len(lightweight_preview),
        "flows_preview": lightweight_preview,
        "download_url": f"/ids/results/{result_id}",
    }


@router.post("/predict-csv")
async def predict_csv(file: UploadFile = File(...)):
    """Upload a CICFlowMeter-generated Flow CSV directly for prediction."""
    if not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Please upload a .csv file.")

    raw = await file.read()
    try:
        df = pd.read_csv(io.BytesIO(raw))
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Could not parse CSV: {e}")

    if df.empty:
        raise HTTPException(status_code=422, detail="Uploaded CSV contains no rows.")

    return _run_prediction_and_respond(df, source="cicflowmeter_csv", original_filename=file.filename, upload_kind="csv")


@router.post("/predict-pcap")
async def predict_pcap(file: UploadFile = File(...)):
    """Upload a raw .pcap/.pcapng file — converted to flows via CICFlowMeter, then scored."""
    if not file.filename.lower().endswith((".pcap", ".pcapng")):
        raise HTTPException(status_code=400, detail="Please upload a .pcap or .pcapng file.")

    raw = await file.read()
    temp_pcap = RESULTS_DIR / f"upload_{uuid.uuid4().hex[:8]}_{file.filename}"
    temp_pcap.write_bytes(raw)

    try:
        start = time.time()
        csv_path = convert_pcap_to_csv(temp_pcap)
        conversion_seconds = round(time.time() - start, 2)

        df = pd.read_csv(csv_path)
        if df.empty:
            raise HTTPException(status_code=422, detail="CICFlowMeter extracted no flows from this PCAP.")

        result = _run_prediction_and_respond(df, source="cicflowmeter_csv", original_filename=file.filename, upload_kind="pcap")
        result["conversion_seconds"] = conversion_seconds
        result["flows_extracted"] = len(df)
        return result

    except PcapConversionError as e:
        raise HTTPException(status_code=503, detail=str(e))
    finally:
        temp_pcap.unlink(missing_ok=True)


@router.get("/results/{result_id}")
def download_results(result_id: str):
    result_path = RESULTS_DIR / result_id
    # Prevent path traversal outside RESULTS_DIR
    if not result_path.resolve().parent == RESULTS_DIR.resolve():
        raise HTTPException(status_code=400, detail="Invalid result id.")
    if not result_path.exists():
        raise HTTPException(status_code=404, detail="Result file not found (it may have expired).")
    return FileResponse(result_path, media_type="text/csv", filename=result_path.name)
