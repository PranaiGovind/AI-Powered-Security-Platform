"""
AI-Powered-Security Platform — Backend API

Combines two detection modules behind one FastAPI app:
  1. SQL Injection Detection  (unchanged from the original standalone project)
  2. Network Intrusion Detection (PCAP / Flow-CSV based, new)

SQLi endpoints keep their original paths (/predict, /batch, /health,
/demo-queries) so any existing frontend/integration continues to work
unmodified. IDS endpoints live under the /ids prefix.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from sqli.router import router as sqli_router
from ids.router import router as ids_router

app = FastAPI(
    title="AI-Powered-Security Platform API",
    description=(
        "Unified backend for SQL Injection Detection "
        "(Autoencoder + Random Forest ensemble) and "
        "Network Intrusion Detection (multiclass Random Forest over "
        "CICFlowMeter flow features)."
    ),
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# SQLi keeps its original, unprefixed routes for backward compatibility
app.include_router(sqli_router)

# IDS lives under /ids
app.include_router(ids_router, prefix="/ids")


@app.get("/")
def root():
    from sqli.router import state as sqli_state
    from ids.service import state as ids_state

    return {
        "service": "AI-Powered-Security Platform",
        "version": "2.0.0",
        "modules": {
            "sql_injection_detection": {
                "models_loaded": sqli_state.loaded,
                "endpoints": ["/predict", "/batch", "/health", "/demo-queries"],
            },
            "network_intrusion_detection": {
                "models_loaded": ids_state.loaded,
                "endpoints": [
                    "/ids/predict-csv",
                    "/ids/predict-pcap",
                    "/ids/health",
                    "/ids/classes",
                    "/ids/results/{result_id}",
                ],
            },
        },
    }
