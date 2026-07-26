"""
SQL Injection Detection Module
FastAPI router serving the Autoencoder + Random Forest ensemble.

This is the original SQL Injection Detector logic, unchanged in behavior,
adapted from a standalone FastAPI app into a mountable APIRouter so it can
live alongside the Network IDS module in one platform.
"""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
import numpy as np
import re
from scipy.stats import entropy
import torch
import torch.nn as nn
import pickle
from typing import Optional
from pathlib import Path

router = APIRouter(tags=["SQL Injection Detection"])

MODEL_DIR = Path(__file__).resolve().parent.parent / "models" / "sqli"

# ── Model definitions ──────────────────────────────────────────────────────────

class ImprovedAutoEncoder(nn.Module):
    def __init__(self, input_dim, encoding_dims=[32, 16, 8]):
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, encoding_dims[0]),
            nn.BatchNorm1d(encoding_dims[0]), nn.ReLU(), nn.Dropout(0.2),
            nn.Linear(encoding_dims[0], encoding_dims[1]),
            nn.BatchNorm1d(encoding_dims[1]), nn.ReLU(), nn.Dropout(0.1),
            nn.Linear(encoding_dims[1], encoding_dims[2]), nn.ReLU()
        )
        self.decoder = nn.Sequential(
            nn.Linear(encoding_dims[2], encoding_dims[1]),
            nn.BatchNorm1d(encoding_dims[1]), nn.ReLU(), nn.Dropout(0.1),
            nn.Linear(encoding_dims[1], encoding_dims[0]),
            nn.BatchNorm1d(encoding_dims[0]), nn.ReLU(), nn.Dropout(0.2),
            nn.Linear(encoding_dims[0], input_dim)
        )

    def forward(self, x):
        return self.decoder(self.encoder(x))


FEATURE_COLUMNS = [
    'query_length', 'special_char_count', 'sql_keyword_count', 'comment_count',
    'digit_count', 'tautology', 'stacked_queries', 'hex_encoding',
    'excessive_whitespace', 'time_based_blind', 'blind_extraction',
    'type_conversion_obfuscation', 'multiple_quotes', 'encoding_functions',
    'or_tautology', 'query_entropy', 'dangerous_command_count',
    'parentheses_count', 'union_based_sqli', 'avg_word_length'
]


def extract_features(query: str):
    q = str(query).lower()
    char_freq = np.bincount([ord(c) for c in q if c.isprintable()], minlength=128)
    q_entropy = entropy(char_freq[char_freq > 0]) if np.any(char_freq > 0) else 0
    sql_kw    = r'\b(select|union|drop|or|and|insert|update|delete|exec|execute|declare|cast|convert)\b'
    danger_kw = r'\b(drop|truncate|alter|exec|execute|xp_|sp_)\b'
    return [
        len(q),
        len(re.findall(r"['\";#\-]", q)),
        len(re.findall(sql_kw, q)),
        q.count('--') + q.count('#') + q.count('/*'),
        len(re.findall(r'\d', q)),
        int('1=1' in q or '1 = 1' in q or "'1'='1" in q),
        int(q.count(';') > 1),
        len(re.findall(r'0x[0-9a-f]+', q)),
        len(re.findall(r'\s{2,}', q)),
        int('sleep' in q or 'benchmark' in q or 'pg_sleep' in q or 'waitfor' in q),
        int('substring' in q or 'mid' in q or 'ascii' in q or 'substr' in q),
        len(re.findall(r'\bcast\b|\bconvert\b', q)),
        int(q.count("'") > 2 or q.count('"') > 2),
        int('char(' in q or 'ascii(' in q or 'hex(' in q or 'unhex(' in q),
        int(len(re.findall(r'\bor\b.*?\=', q)) > 0),
        float(q_entropy),
        len(re.findall(danger_kw, q)),
        q.count('(') + q.count(')'),
        int('union' in q and 'select' in q),
        len(q) / (1 + len(q.split()))
    ]


# ── State ──────────────────────────────────────────────────────────────────────

class ModelState:
    ae_model   = None
    rf_model   = None
    scaler     = None
    explainer  = None
    threshold  = None
    device     = torch.device('cpu')
    loaded     = False

state = ModelState()


def load_models(model_dir: Path = MODEL_DIR):
    """Load all saved models from disk."""
    try:
        ckpt = torch.load(f"{model_dir}/autoencoder_model.pth", map_location='cpu', weights_only=False)
        ae   = ImprovedAutoEncoder(ckpt['input_dim'])
        ae.load_state_dict(ckpt['model_state_dict'])
        ae.eval()
        state.ae_model  = ae
        state.threshold = ckpt['threshold']

        with open(f"{model_dir}/random_forest_model.pkl", 'rb') as f:
            state.rf_model = pickle.load(f)

        with open(f"{model_dir}/scaler.pkl", 'rb') as f:
            state.scaler = pickle.load(f)

        try:
            import shap
            state.explainer = shap.TreeExplainer(state.rf_model)
        except Exception:
            state.explainer = None

        state.loaded = True
        print("✅ SQLi models loaded successfully.")
    except Exception as e:
        print(f"⚠️  SQLi models not found at '{model_dir}'. Running in demo mode. Error: {e}")
        state.loaded = False


load_models()


# ── Schemas ────────────────────────────────────────────────────────────────────

class QueryRequest(BaseModel):
    query: str
    explain: bool = True


class FeatureDetail(BaseModel):
    feature: str
    value: float
    shap: Optional[float] = None


class PredictionResponse(BaseModel):
    query: str
    is_malicious: bool
    confidence: str
    risk_score: float
    autoencoder_error: float
    threshold: float
    rf_malicious_prob: float
    detected_patterns: list[str]
    top_features: list[FeatureDetail]
    ae_triggered: bool
    rf_triggered: bool


class BatchRequest(BaseModel):
    queries: list[str]


# ── Demo mode (no models loaded) ───────────────────────────────────────────────

DEMO_PATTERNS = {
    'tautology':        r'1\s*=\s*1|1\s*=\s*\'1\'',
    'union_select':     r'union\s+select',
    'comment':          r'--|#|/\*',
    'time_blind':       r'sleep\s*\(|benchmark\s*\(|waitfor\s+delay',
    'stacked':          r';.*(select|insert|drop|update)',
    'drop':             r'\bdrop\s+(table|database)',
}

def demo_predict(query: str):
    q = query.lower()
    patterns_found = []
    risk = 0.0
    for name, pat in DEMO_PATTERNS.items():
        if re.search(pat, q):
            patterns_found.append(name.replace('_', ' ').title())
            risk += 0.25
    risk = min(risk, 0.99)
    is_mal = risk > 0.2
    return {
        'query': query[:100],
        'is_malicious': is_mal,
        'confidence': 'HIGH' if risk > 0.5 else ('MEDIUM' if is_mal else 'LOW'),
        'risk_score': risk,
        'autoencoder_error': risk * 0.05,
        'threshold': 0.03,
        'rf_malicious_prob': risk,
        'detected_patterns': patterns_found,
        'top_features': [
            {'feature': 'query_entropy', 'value': round(risk * 4, 2), 'shap': round(risk * 0.3, 3)},
            {'feature': 'sql_keyword_count', 'value': float(len(re.findall(r'\b(select|union|drop|or)\b', q))), 'shap': round(risk * 0.25, 3)},
            {'feature': 'special_char_count', 'value': float(len(re.findall(r"['\";#\-]", q))), 'shap': round(risk * 0.2, 3)},
        ],
        'ae_triggered': is_mal,
        'rf_triggered': is_mal,
    }


# ── Endpoints ──────────────────────────────────────────────────────────────────

@router.get("/health")
def health():
    return {"status": "ok", "models_loaded": state.loaded}


@router.post("/predict", response_model=PredictionResponse)
def predict(req: QueryRequest):
    if not req.query.strip():
        raise HTTPException(status_code=400, detail="Query cannot be empty.")

    if not state.loaded:
        result = demo_predict(req.query)
        return PredictionResponse(**result)

    import pandas as pd
    features    = extract_features(req.query)
    features_df = pd.DataFrame([features], columns=FEATURE_COLUMNS)
    features_sc = state.scaler.transform(features_df)

    state.ae_model.eval()
    with torch.no_grad():
        t     = torch.FloatTensor(features_sc).to(state.device)
        error = torch.mean((t - state.ae_model(t)) ** 2).item()
    ae_triggered = error > state.threshold

    rf_pred  = state.rf_model.predict(features_df)[0]
    rf_proba = state.rf_model.predict_proba(features_df)[0]
    rf_triggered = (rf_pred == 1)

    is_malicious = ae_triggered or rf_triggered
    confidence   = 'HIGH' if (ae_triggered and rf_triggered) else 'MEDIUM' if is_malicious else 'LOW'

    top_features = []
    if req.explain and state.explainer:
        sv_raw  = state.explainer.shap_values(features_df)
        sv      = sv_raw[0, :, 1]
        top_idx = np.argsort(np.abs(sv))[-3:][::-1]
        top_features = [
            FeatureDetail(feature=FEATURE_COLUMNS[i], value=float(features[i]), shap=float(sv[i]))
            for i in top_idx
        ]
    else:
        top_idx = np.argsort(np.abs(features))[-3:][::-1]
        top_features = [
            FeatureDetail(feature=FEATURE_COLUMNS[i], value=float(features[i]))
            for i in top_idx
        ]

    patterns = []
    checks = [
        ('tautology',        'Tautology-based injection (1=1)'),
        ('union_based_sqli', 'UNION-based SQL injection'),
        ('time_based_blind', 'Time-based blind injection'),
        ('stacked_queries',  'Stacked queries'),
        ('comment_count',    'SQL comment injection'),
        ('hex_encoding',     'Hex encoding obfuscation'),
    ]
    for feat, label in checks:
        if features[FEATURE_COLUMNS.index(feat)] > 0:
            patterns.append(label)

    return PredictionResponse(
        query=req.query[:100],
        is_malicious=bool(is_malicious),
        confidence=confidence,
        risk_score=float(rf_proba[1]),
        autoencoder_error=float(error),
        threshold=float(state.threshold),
        rf_malicious_prob=float(rf_proba[1]),
        detected_patterns=patterns,
        top_features=top_features,
        ae_triggered=bool(ae_triggered),
        rf_triggered=bool(rf_triggered),
    )


@router.post("/batch")
def batch_predict(req: BatchRequest):
    if len(req.queries) > 100:
        raise HTTPException(status_code=400, detail="Max 100 queries per batch.")
    results = []
    for q in req.queries:
        r = predict(QueryRequest(query=q, explain=False))
        results.append(r)
    total     = len(results)
    malicious = sum(1 for r in results if r.is_malicious)
    return {
        "total": total,
        "malicious": malicious,
        "benign": total - malicious,
        "malicious_rate": round(malicious / total, 3) if total else 0,
        "results": results
    }


@router.get("/demo-queries")
def demo_queries():
    return {
        "malicious": [
            "SELECT * FROM users WHERE id = '1' OR 1=1 --",
            "SELECT * FROM products UNION SELECT username, password FROM admin --",
            "'; DROP TABLE users; --",
            "SELECT * FROM users WHERE id = 1 AND SLEEP(5)",
            "SELECT * FROM users WHERE name = '' OR '1'='1'",
        ],
        "benign": [
            "SELECT name, email FROM users WHERE id = 5",
            "SELECT * FROM orders WHERE user_id = 100",
            "INSERT INTO logs (event, ts) VALUES ('login', NOW())",
            "UPDATE users SET last_seen = NOW() WHERE id = 42",
        ]
    }
