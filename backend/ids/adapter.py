"""
Network IDS Feature Adapter

Converts network-flow CSVs into the CSE-CIC-IDS2018 feature schema
expected by the trained multiclass Random Forest IDS model.

Two source formats are supported, because different CICFlowMeter builds use
different column naming conventions:

1. "Flow CSV" uploads and PCAP-derived CSVs — both use the official Java
   CICFlowMeter's naming convention, with headers like "Total Fwd Packet",
   "Flow Bytes/s", etc. This is the default and primary path: manual Flow
   CSV uploads, and PCAP uploads converted via the project's own built
   Java CICFlowMeter tool (backend/ids/pcap_convert.py).
2. "pip_cicflowmeter" — legacy/optional support for CSVs produced by the
   `cicflowmeter` PyPI package, which emits snake_case headers like
   "tot_fwd_pkts", "flow_byts_s", etc. Not used by default; kept here in
   case that tool is ever reintroduced as an alternative conversion path.

Both are normalized to the exact 78-column schema in feature_names.json
before being handed to the model.
"""

from pathlib import Path
import json
import numpy as np
import pandas as pd

FEATURE_NAMES_FILE = Path(__file__).resolve().parent.parent / "models" / "ids" / "feature_names.json"


def load_required_features():
    if not FEATURE_NAMES_FILE.exists():
        raise FileNotFoundError(f"Feature schema file not found: {FEATURE_NAMES_FILE}")
    with open(FEATURE_NAMES_FILE, "r") as f:
        return json.load(f)


# =====================================================
# Format 1: Standard CICFlowMeter (Java) Flow CSV
# =====================================================

CICFLOWMETER_CSV_MAPPING = {
    "Total Fwd Packet": "Tot Fwd Pkts",
    "Total Bwd packets": "Tot Bwd Pkts",
    "Total Length of Fwd Packet": "TotLen Fwd Pkts",
    "Total Length of Bwd Packet": "TotLen Bwd Pkts",
    "Fwd Packet Length Max": "Fwd Pkt Len Max",
    "Fwd Packet Length Min": "Fwd Pkt Len Min",
    "Fwd Packet Length Mean": "Fwd Pkt Len Mean",
    "Fwd Packet Length Std": "Fwd Pkt Len Std",
    "Bwd Packet Length Max": "Bwd Pkt Len Max",
    "Bwd Packet Length Min": "Bwd Pkt Len Min",
    "Bwd Packet Length Mean": "Bwd Pkt Len Mean",
    "Bwd Packet Length Std": "Bwd Pkt Len Std",
    "Flow Bytes/s": "Flow Byts/s",
    "Flow Packets/s": "Flow Pkts/s",
    "Fwd IAT Total": "Fwd IAT Tot",
    "Bwd IAT Total": "Bwd IAT Tot",
    "Fwd Header Length": "Fwd Header Len",
    "Bwd Header Length": "Bwd Header Len",
    "Fwd Packets/s": "Fwd Pkts/s",
    "Bwd Packets/s": "Bwd Pkts/s",
    "Packet Length Min": "Pkt Len Min",
    "Packet Length Max": "Pkt Len Max",
    "Packet Length Mean": "Pkt Len Mean",
    "Packet Length Std": "Pkt Len Std",
    "Packet Length Variance": "Pkt Len Var",
    "FIN Flag Count": "FIN Flag Cnt",
    "SYN Flag Count": "SYN Flag Cnt",
    "RST Flag Count": "RST Flag Cnt",
    "PSH Flag Count": "PSH Flag Cnt",
    "ACK Flag Count": "ACK Flag Cnt",
    "URG Flag Count": "URG Flag Cnt",
    # CICFlowMeter uses CWR while CIC-IDS2018 column is historically named CWE Flag Count.
    "CWR Flag Count": "CWE Flag Count",
    "ECE Flag Count": "ECE Flag Cnt",
    "Average Packet Size": "Pkt Size Avg",
    "Fwd Segment Size Avg": "Fwd Seg Size Avg",
    "Bwd Segment Size Avg": "Bwd Seg Size Avg",
    "Fwd Bytes/Bulk Avg": "Fwd Byts/b Avg",
    "Fwd Packet/Bulk Avg": "Fwd Pkts/b Avg",
    "Fwd Bulk Rate Avg": "Fwd Blk Rate Avg",
    "Bwd Bytes/Bulk Avg": "Bwd Byts/b Avg",
    "Bwd Packet/Bulk Avg": "Bwd Pkts/b Avg",
    "Bwd Bulk Rate Avg": "Bwd Blk Rate Avg",
    "Subflow Fwd Packets": "Subflow Fwd Pkts",
    "Subflow Fwd Bytes": "Subflow Fwd Byts",
    "Subflow Bwd Packets": "Subflow Bwd Pkts",
    "Subflow Bwd Bytes": "Subflow Bwd Byts",
    "FWD Init Win Bytes": "Init Fwd Win Byts",
    "Bwd Init Win Bytes": "Init Bwd Win Byts",
}

METADATA_COLUMNS = ["Flow ID", "Src IP", "Src Port", "Dst IP", "Timestamp", "Label"]


# =====================================================
# Format 2 (legacy/optional): pip `cicflowmeter` package PCAP-derived CSV
# (snake_case headers — verified against cicflowmeter==0.5.0). Not used
# by default now that PCAP conversion goes through the Java tool, which
# already matches Format 1's headers.
# =====================================================

PIP_CICFLOWMETER_MAPPING = {
    "dst_port": "Dst Port",
    "protocol": "Protocol",
    "flow_duration": "Flow Duration",
    "flow_byts_s": "Flow Byts/s",
    "flow_pkts_s": "Flow Pkts/s",
    "fwd_pkts_s": "Fwd Pkts/s",
    "bwd_pkts_s": "Bwd Pkts/s",
    "tot_fwd_pkts": "Tot Fwd Pkts",
    "tot_bwd_pkts": "Tot Bwd Pkts",
    "totlen_fwd_pkts": "TotLen Fwd Pkts",
    "totlen_bwd_pkts": "TotLen Bwd Pkts",
    "fwd_pkt_len_max": "Fwd Pkt Len Max",
    "fwd_pkt_len_min": "Fwd Pkt Len Min",
    "fwd_pkt_len_mean": "Fwd Pkt Len Mean",
    "fwd_pkt_len_std": "Fwd Pkt Len Std",
    "bwd_pkt_len_max": "Bwd Pkt Len Max",
    "bwd_pkt_len_min": "Bwd Pkt Len Min",
    "bwd_pkt_len_mean": "Bwd Pkt Len Mean",
    "bwd_pkt_len_std": "Bwd Pkt Len Std",
    "pkt_len_max": "Pkt Len Max",
    "pkt_len_min": "Pkt Len Min",
    "pkt_len_mean": "Pkt Len Mean",
    "pkt_len_std": "Pkt Len Std",
    "pkt_len_var": "Pkt Len Var",
    "fwd_header_len": "Fwd Header Len",
    "bwd_header_len": "Bwd Header Len",
    "fwd_seg_size_min": "Fwd Seg Size Min",
    "fwd_act_data_pkts": "Fwd Act Data Pkts",
    "flow_iat_mean": "Flow IAT Mean",
    "flow_iat_max": "Flow IAT Max",
    "flow_iat_min": "Flow IAT Min",
    "flow_iat_std": "Flow IAT Std",
    "fwd_iat_tot": "Fwd IAT Tot",
    "fwd_iat_max": "Fwd IAT Max",
    "fwd_iat_min": "Fwd IAT Min",
    "fwd_iat_mean": "Fwd IAT Mean",
    "fwd_iat_std": "Fwd IAT Std",
    "bwd_iat_tot": "Bwd IAT Tot",
    "bwd_iat_max": "Bwd IAT Max",
    "bwd_iat_min": "Bwd IAT Min",
    "bwd_iat_mean": "Bwd IAT Mean",
    "bwd_iat_std": "Bwd IAT Std",
    "fwd_psh_flags": "Fwd PSH Flags",
    "bwd_psh_flags": "Bwd PSH Flags",
    "fwd_urg_flags": "Fwd URG Flags",
    "bwd_urg_flags": "Bwd URG Flags",
    "fin_flag_cnt": "FIN Flag Cnt",
    "syn_flag_cnt": "SYN Flag Cnt",
    "rst_flag_cnt": "RST Flag Cnt",
    "psh_flag_cnt": "PSH Flag Cnt",
    "ack_flag_cnt": "ACK Flag Cnt",
    "urg_flag_cnt": "URG Flag Cnt",
    "ece_flag_cnt": "ECE Flag Cnt",
    "down_up_ratio": "Down/Up Ratio",
    "pkt_size_avg": "Pkt Size Avg",
    "init_fwd_win_byts": "Init Fwd Win Byts",
    "init_bwd_win_byts": "Init Bwd Win Byts",
    "active_max": "Active Max",
    "active_min": "Active Min",
    "active_mean": "Active Mean",
    "active_std": "Active Std",
    "idle_max": "Idle Max",
    "idle_min": "Idle Min",
    "idle_mean": "Idle Mean",
    "idle_std": "Idle Std",
    "fwd_byts_b_avg": "Fwd Byts/b Avg",
    "fwd_pkts_b_avg": "Fwd Pkts/b Avg",
    "bwd_byts_b_avg": "Bwd Byts/b Avg",
    "bwd_pkts_b_avg": "Bwd Pkts/b Avg",
    "fwd_blk_rate_avg": "Fwd Blk Rate Avg",
    "bwd_blk_rate_avg": "Bwd Blk Rate Avg",
    "fwd_seg_size_avg": "Fwd Seg Size Avg",
    "bwd_seg_size_avg": "Bwd Seg Size Avg",
    "cwr_flag_count": "CWE Flag Count",
    "subflow_fwd_pkts": "Subflow Fwd Pkts",
    "subflow_bwd_pkts": "Subflow Bwd Pkts",
    "subflow_fwd_byts": "Subflow Fwd Byts",
    "subflow_bwd_byts": "Subflow Bwd Byts",
}

PIP_METADATA_COLUMNS = ["src_ip", "dst_ip", "src_port", "timestamp"]


def adapt_flow_features(df: pd.DataFrame, source: str = "cicflowmeter_csv"):
    """
    Normalize a flow dataframe (from either source format) to the model's
    exact feature schema, coerce to numeric, and flag invalid rows.

    Args:
        df: raw flow dataframe as read from CSV.
        source: "cicflowmeter_csv" (standard Java-tool CSV upload) or
                "pip_cicflowmeter" (internally converted from PCAP).

    Returns:
        (X, invalid_mask, missing_features, renamed_df)
        X: dataframe of valid rows, columns in exact training order.
        invalid_mask: boolean Series over the ORIGINAL df indicating
                      which rows were dropped (non-numeric / inf / NaN).
        missing_features: list of required features absent from input
                           (empty list if input was fully compatible).
        renamed_df: the input df with columns renamed onto the model
                    schema (useful for building a readable results table),
                    None if missing_features is non-empty.
    """
    mapping = CICFLOWMETER_CSV_MAPPING if source == "cicflowmeter_csv" else PIP_CICFLOWMETER_MAPPING
    df = df.rename(columns=mapping)

    required_features = load_required_features()

    missing_features = [f for f in required_features if f not in df.columns]
    if missing_features:
        return None, None, missing_features, None

    X = df[required_features].copy()
    X = X.apply(pd.to_numeric, errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan)

    invalid_mask = X.isnull().any(axis=1)
    valid_X = X.loc[~invalid_mask].copy()

    return valid_X, invalid_mask, [], df
