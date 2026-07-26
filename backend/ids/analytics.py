"""
Network IDS Analytics

Derives security-analyst-facing summaries from flow features and model
output, instead of relying on a single (sometimes unreliable, see
README known-limitations note) top-1 class prediction:

  - Overall risk scoring (0-100 + Low/Medium/High/Critical band)
  - Traffic behaviour summary (duration, size, rate, protocol mix, etc.)
  - Heuristic network behaviour indicators (rule-based, not ML-based —
    thresholds are reasonable defaults, not statistically tuned; treat
    them as a starting point for analyst review, not a ground truth)
  - Aggregate "possible attack categories" distribution (mean predicted
    probability per class across all flows, not just the top-1 label)
  - Global Random Forest feature importances

All of this is computed from data already produced by the existing
adapter/service pipeline — no retraining or model changes involved.
"""

from pathlib import Path
import numpy as np
import pandas as pd

from . import service
from .adapter import load_required_features

PROTOCOL_NAMES = {6: "TCP", 17: "UDP", 1: "ICMP", 0: "HOPOPT"}

# Heuristic thresholds for behaviour indicators. These are reasonable
# rules of thumb, not values tuned against a labeled baseline — treat
# triggered indicators as "worth a look", not a definitive verdict.
FLOW_RATE_HIGH_THRESHOLD = 50          # flows/sec
SHORT_DURATION_MS_THRESHOLD = 100      # ms
LARGE_PACKET_VOLUME_BYTES = 100_000    # bytes/flow average
HIGH_SYN_PER_FLOW = 1.5
HIGH_ACK_PER_FLOW = 5
UNUSUAL_SIZE_CV_HIGH = 1.5             # coefficient of variation (std/mean)
UNUSUAL_SIZE_CV_LOW = 0.05
HIGH_CONNECTION_DENSITY_FLOWS = 1000   # absolute flow count in one capture


# =====================================================
# Risk assessment
# =====================================================

def compute_risk_assessment(malicious_count: int, total_flows: int, average_confidence: float) -> dict:
    """
    Risk score is simply the % of flows the model flagged as non-Benign —
    a direct, interpretable measure of "how much of this traffic looks
    suspicious". Average confidence is reported separately (not folded
    into the score) since it measures something different: how sure the
    model is about its calls, not how much traffic looks off.
    """
    if total_flows == 0:
        return {"risk_score": 0, "risk_level": "Low"}

    risk_score = round(malicious_count / total_flows * 100, 1)

    if risk_score < 10:
        level = "Low"
    elif risk_score < 30:
        level = "Medium"
    elif risk_score < 60:
        level = "High"
    else:
        level = "Critical"

    return {"risk_score": risk_score, "risk_level": level}


# =====================================================
# Traffic behaviour summary
# =====================================================

def _protocol_distribution(X: pd.DataFrame) -> dict:
    if "Protocol" not in X.columns:
        return {}
    counts = X["Protocol"].value_counts()
    out = {}
    for proto, count in counts.items():
        name = PROTOCOL_NAMES.get(int(proto), f"Other ({int(proto)})")
        out[name] = out.get(name, 0) + int(count)
    return out


def _duration_distribution(X: pd.DataFrame) -> dict:
    """
    Buckets flows by duration. CICFlowMeter's "Flow Duration" is in
    microseconds by convention.
    """
    if "Flow Duration" not in X.columns:
        return {}
    dur_ms = X["Flow Duration"] / 1000.0
    bins = [-1, 100, 1000, 10_000, float("inf")]
    labels = ["<100ms", "100ms-1s", "1s-10s", ">10s"]
    bucketed = pd.cut(dur_ms, bins=bins, labels=labels)
    counts = bucketed.value_counts().reindex(labels, fill_value=0)
    return {k: int(v) for k, v in counts.items()}


def compute_traffic_behaviour(X: pd.DataFrame, renamed_df: pd.DataFrame = None) -> dict:
    """
    Aggregate descriptive statistics over the valid, numeric feature
    dataframe used for prediction (X) — i.e. the same rows that were
    actually scored.
    """
    total_flows = len(X)
    if total_flows == 0:
        return {}

    fwd_pkts = X.get("Tot Fwd Pkts", pd.Series(dtype=float))
    bwd_pkts = X.get("Tot Bwd Pkts", pd.Series(dtype=float))
    fwd_bytes = X.get("TotLen Fwd Pkts", pd.Series(dtype=float))
    bwd_bytes = X.get("TotLen Bwd Pkts", pd.Series(dtype=float))

    avg_duration_us = float(X["Flow Duration"].mean()) if "Flow Duration" in X.columns else None
    total_packets = (fwd_pkts + bwd_pkts) if len(fwd_pkts) and len(bwd_pkts) else pd.Series(dtype=float)
    total_bytes = (fwd_bytes + bwd_bytes) if len(fwd_bytes) and len(bwd_bytes) else pd.Series(dtype=float)

    avg_packet_size = float(X["Pkt Len Mean"].mean()) if "Pkt Len Mean" in X.columns else (
        float((total_bytes / total_packets.replace(0, np.nan)).mean()) if len(total_packets) else None
    )
    pkt_len_std_mean = float(X["Pkt Len Std"].mean()) if "Pkt Len Std" in X.columns else None

    fwd_total = float(fwd_pkts.sum()) if len(fwd_pkts) else 0
    bwd_total = float(bwd_pkts.sum()) if len(bwd_pkts) else 0
    fwd_bwd_ratio = round(fwd_total / bwd_total, 2) if bwd_total > 0 else None

    # Flow rate: needs real timestamps to be meaningful (flows/sec across
    # the capture's actual time span). Falls back to None if the source
    # CSV doesn't carry a usable Timestamp column.
    flow_rate = None
    if renamed_df is not None and "Timestamp" in renamed_df.columns:
        try:
            ts = pd.to_datetime(renamed_df["Timestamp"], errors="coerce").dropna()
            if len(ts) >= 2:
                span_seconds = (ts.max() - ts.min()).total_seconds()
                if span_seconds > 0:
                    flow_rate = round(total_flows / span_seconds, 2)
        except Exception:
            flow_rate = None

    return {
        "total_flows": total_flows,
        "avg_flow_duration_ms": round(avg_duration_us / 1000.0, 2) if avg_duration_us is not None else None,
        "avg_bytes_per_flow": round(float(total_bytes.mean()), 1) if len(total_bytes) else None,
        "avg_packets_per_flow": round(float(total_packets.mean()), 2) if len(total_packets) else None,
        "flow_rate_per_sec": flow_rate,
        "avg_packet_size": round(avg_packet_size, 1) if avg_packet_size is not None else None,
        "pkt_len_std_mean": round(pkt_len_std_mean, 1) if pkt_len_std_mean is not None else None,
        "fwd_bwd_packet_ratio": fwd_bwd_ratio,
        "protocol_distribution": _protocol_distribution(X),
        "flow_duration_distribution": _duration_distribution(X),
        "avg_syn_flags_per_flow": round(float(X["SYN Flag Cnt"].mean()), 3) if "SYN Flag Cnt" in X.columns else None,
        "avg_ack_flags_per_flow": round(float(X["ACK Flag Cnt"].mean()), 3) if "ACK Flag Cnt" in X.columns else None,
    }


# =====================================================
# Network behaviour indicators (heuristic, rule-based)
# =====================================================

def compute_behaviour_indicators(traffic: dict) -> list:
    if not traffic:
        return []

    indicators = []

    def add(name, triggered, detail):
        indicators.append({"name": name, "triggered": bool(triggered), "detail": detail})

    flow_rate = traffic.get("flow_rate_per_sec")
    if flow_rate is not None:
        add(
            "High Flow Rate",
            flow_rate > FLOW_RATE_HIGH_THRESHOLD,
            f"{flow_rate:g} flows/sec (threshold: {FLOW_RATE_HIGH_THRESHOLD})",
        )

    dur_ms = traffic.get("avg_flow_duration_ms")
    if dur_ms is not None:
        add(
            "Short Flow Duration",
            dur_ms < SHORT_DURATION_MS_THRESHOLD,
            f"avg {dur_ms:g} ms (threshold: {SHORT_DURATION_MS_THRESHOLD} ms)",
        )

    bytes_per_flow = traffic.get("avg_bytes_per_flow")
    if bytes_per_flow is not None:
        add(
            "Large Packet Volume",
            bytes_per_flow > LARGE_PACKET_VOLUME_BYTES,
            f"avg {bytes_per_flow:,.0f} bytes/flow (threshold: {LARGE_PACKET_VOLUME_BYTES:,})",
        )

    syn_avg = traffic.get("avg_syn_flags_per_flow")
    if syn_avg is not None:
        add(
            "High SYN Activity",
            syn_avg > HIGH_SYN_PER_FLOW,
            f"avg {syn_avg:g} SYN flags/flow (threshold: {HIGH_SYN_PER_FLOW})",
        )

    ack_avg = traffic.get("avg_ack_flags_per_flow")
    if ack_avg is not None:
        add(
            "High ACK Activity",
            ack_avg > HIGH_ACK_PER_FLOW,
            f"avg {ack_avg:g} ACK flags/flow (threshold: {HIGH_ACK_PER_FLOW})",
        )

    pkt_size = traffic.get("avg_packet_size")
    pkt_std = traffic.get("pkt_len_std_mean")
    if pkt_size and pkt_std is not None and pkt_size > 0:
        cv = pkt_std / pkt_size
        add(
            "Unusual Packet Size Distribution",
            cv > UNUSUAL_SIZE_CV_HIGH or cv < UNUSUAL_SIZE_CV_LOW,
            f"coefficient of variation {cv:.2f} (expected roughly {UNUSUAL_SIZE_CV_LOW}-{UNUSUAL_SIZE_CV_HIGH})",
        )

    total_flows = traffic.get("total_flows", 0)
    add(
        "High Connection Density",
        total_flows > HIGH_CONNECTION_DENSITY_FLOWS,
        f"{total_flows:,} flows in this capture (threshold: {HIGH_CONNECTION_DENSITY_FLOWS:,})",
    )

    return indicators


# =====================================================
# Aggregate "possible attack categories" distribution
# =====================================================

def aggregate_class_distribution(proba: np.ndarray, classes: list, top_n: int = 6) -> list:
    """
    Mean predicted probability per class across all scored flows — shows
    the model's overall lean across the whole capture, rather than
    collapsing everything into a single top-1 label per flow.
    """
    if proba is None or len(proba) == 0:
        return []

    mean_probs = proba.mean(axis=0)
    pairs = sorted(zip(classes, mean_probs), key=lambda x: -x[1])[:top_n]
    return [{"class": c, "probability_pct": round(float(p) * 100, 1)} for c, p in pairs]


# =====================================================
# Global feature importance
# =====================================================

_feature_importance_cache = None


def get_feature_importance(top_n: int = 10) -> list:
    global _feature_importance_cache

    if not service.state.loaded:
        return []

    if _feature_importance_cache is None:
        try:
            importances = service.state.model.feature_importances_
            feature_names = load_required_features()
            pairs = sorted(zip(feature_names, importances), key=lambda x: -x[1])
            _feature_importance_cache = [
                {"feature": f, "importance": round(float(i), 4)} for f, i in pairs
            ]
        except Exception:
            _feature_importance_cache = []

    return _feature_importance_cache[:top_n]
