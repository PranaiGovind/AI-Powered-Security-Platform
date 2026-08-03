# AI Security Analytics Platform — Deployment Guide

A single cybersecurity dashboard combining two independent detection engines:

- **SQL Injection Detection** — Hybrid Autoencoder + Random Forest ensemble with
  SHAP explainability (unchanged from the original standalone project).
- **Network Intrusion Detection** — Multiclass Random Forest over CICFlowMeter
  network-flow features, supporting both raw PCAP upload (auto-converted to
  flows) and direct Flow CSV upload.

Served via one FastAPI backend and one Streamlit dashboard, with a sidebar
switcher to move between modules.

---

## Features

**SQL Injection Detection**
- Single-query and batch (up to 100) analysis with instant verdicts
- Hybrid Autoencoder + Random Forest ensemble — either model flagging a
  query marks it malicious; both agreeing gives HIGH confidence
- SHAP-based explainability — see exactly which features drove each prediction
- Named pattern detection (tautology, UNION-based, time-based blind,
  stacked queries, comment injection, hex encoding)
- Session history with a risk-over-time chart

**Network Intrusion Detection**
- Raw PCAP upload with automatic flow extraction using the bundled Java CICFlowMeter
  Java CICFlowMeter — no manual conversion step required
- Direct Flow CSV upload for data already in flow form
- **Network security analytics dashboard**, not just a single label:
  - Overall risk score (0–100%) and risk level (Low/Medium/High/Critical)
  - Traffic behaviour summary (duration, bytes/flow, packet size, protocol
    mix, forward/backward ratio, flow-rate where timestamps allow)
  - Heuristic network behaviour indicators (high flow rate, short flow
    duration, large packet volume, high SYN/ACK activity, unusual packet
    size spread, high connection density)
  - Aggregate "possible traffic types" — mean predicted probability across
    all 12 classes over the whole capture, not just each flow's top-1 guess
  - Global Random Forest feature importance (which features drive the
    model overall)
- 12-class multiclass Random Forest underneath it all (Benign, Bot, DDoS
  variants, DoS variants, FTP/SSH brute-force, Infiltration) over the
  standard 78-feature CICFlowMeter/CSE-CIC-IDS2018 schema
- Per-flow results table (with Flow ID, predicted class, confidence) and a
  downloadable full-prediction CSV
- Works even without CICFlowMeter installed — Flow CSV upload has no
  Java/Npcap dependency at all

**Platform**
- One dashboard, sidebar switcher between modules — feels like a single
  product, not two tools glued together
- One documented REST API (`/docs`) backing both modules
- Graceful degradation throughout: SQLi falls back to rule-based demo mode
  without trained models; IDS's PCAP path degrades to a clear setup
  message (with full diagnostic output on failure) without CICFlowMeter,
  while CSV upload keeps working regardless

---

## Project structure

```
ai_security_platform/
├── backend/
│   ├── main.py                 ← FastAPI app entrypoint (mounts both modules)
│   ├── sqli/
│   │   └── router.py           ← SQL Injection Detection API (unchanged logic)
│   ├── ids/
│   │   ├── router.py           ← Network IDS API (upload, convert, predict)
│   │   ├── adapter.py          ← Flow-CSV → model feature-schema mapping
│   │   ├── pcap_convert.py     ← PCAP → Flow CSV via your Java CICFlowMeter build
│   │   └── service.py          ← Model loading, prediction, result summary
│   ├── models/
│   │   ├── sqli/                ← autoencoder_model.pth, random_forest_model.pkl,
│   │   │                          scaler.pkl, model_metadata.json
│   │   └── ids/                 ← random_forest_multiclass.pkl, label_encoder.pkl,
│   │                              feature_names.json
│   └── uploads/                ← runtime scratch space for uploads + result CSVs
├── frontend/
│   └── app.py                  ← Streamlit dashboard (module switcher + both UIs)
├── tools/
│   └── CICFlowMeter/           ← Bundled Java CICFlowMeter (auto-detected)
│                                  
├── requirements.txt
├── run.txt
├── docs
│   └── screenshots
│       ├── sqli_detection.png
│       ├── sqli_explanation.png
│       ├── ids_dashboard.png
│       ├── ids_pcap_upload.png
│       └── ids_results.png
│
├── README.md
```

---

## Step 1 — Install dependencies

Clone the repository and install the required Python packages:

```bash
pip install -r requirements.txt
```

---

## Step 2 — Install Java

This project uses the **Java version of CICFlowMeter** to convert PCAP
files into network flow CSVs. Install **Java 8 or later** and make sure
it's on your system `PATH`:

```bash
java -version
```

---

## Step 3 — Install Npcap (Windows only)

PCAP conversion requires **Npcap**. Download and install:
https://npcap.com/#download

During installation, enable **"Install Npcap in WinPcap API-compatible Mode."**

---

## Step 4 — CICFlowMeter (Already Included)

This project already includes the required **Java CICFlowMeter** distribution
under:

```text
tools/
└── CICFlowMeter/
    ├── bin/
    ├── lib/
    ├── LICENSE.txt
    └── README.md
```

The backend automatically detects this bundled installation, so **no additional
configuration or environment variables are required**.

If you keep the project structure unchanged, PCAP upload works out of the box
(after installing Java and Npcap).

### Optional: Use your own CICFlowMeter installation

If you prefer to use a different CICFlowMeter installation, set one of the
following environment variables.

Windows (Command Prompt):

```cmd
set CICFLOWMETER_JAVA_HOME=C:\path\to\CICFlowMeter
```

Windows (PowerShell):

```powershell
$env:CICFLOWMETER_JAVA_HOME="C:\path\to\CICFlowMeter"
```

Linux/macOS:

```bash
export CICFLOWMETER_JAVA_HOME=/path/to/CICFlowMeter
```

The backend searches for CICFlowMeter in the following order:

1. `CICFLOWMETER_JAVA_BIN`
2. `CICFLOWMETER_JAVA_HOME`
3. Bundled `tools/CICFlowMeter/`
4. Otherwise PCAP conversion is disabled, while Flow CSV upload continues to work.

### Optional Advanced Configuration

| Variable | Purpose |
|-----------|---------|
| `CICFLOWMETER_JAVA_BIN` | Direct path to `cfm.bat` or `cfm.sh`. |
| `CICFLOWMETER_JAVA_CWD` | Working directory used when launching CICFlowMeter. |
| `CICFLOWMETER_EXTRA_PATH` | Additional PATH entries for locating native libraries (Npcap). |

Most users **do not need to configure any of these**.

## Step 5 — Start the FastAPI backend

```bash
cd backend
python -m uvicorn main:app --reload --port 8000
```

Verify at http://localhost:8000/ids/health — expect:

```json
{
    "status": "ok",
    "model_loaded": true,
    "pcap_conversion_available": true,
    "error": null
}
```

API docs available at: http://localhost:8000/docs

## Step 6 — Start the Streamlit dashboard

Open a second terminal:

```bash
cd frontend
streamlit run app.py
```

Dashboard opens at: http://localhost:8501

---

## API usage examples

**SQL Injection — single query:**
```bash
curl -X POST http://localhost:8000/predict \
  -H "Content-Type: application/json" \
  -d '{"query": "SELECT * FROM users WHERE id = 1 OR 1=1 --", "explain": true}'
```

**SQL Injection — batch:**
```bash
curl -X POST http://localhost:8000/batch \
  -H "Content-Type: application/json" \
  -d '{"queries": ["SELECT id FROM users WHERE id=5", "SELECT * FROM users WHERE 1=1 --"]}'
```

**Network IDS — upload a Flow CSV:**
```bash
curl -X POST http://localhost:8000/ids/predict-csv \
  -F "file=@flows.csv"
```

**Network IDS — upload a raw PCAP:**
```bash
curl -X POST http://localhost:8000/ids/predict-pcap \
  -F "file=@capture.pcap"
```

**Network IDS — download full per-flow results:**
```bash
curl -O http://localhost:8000/ids/results/<result_id>.csv
```

---

## Architecture

```
User (browser)
     │
     ▼
Streamlit Dashboard (frontend/app.py)
     │  sidebar module switcher
     │
     ├── SQL Injection Detection ─── HTTP POST /predict, /batch
     └── Network Intrusion Detection ─ HTTP POST /ids/predict-csv, /ids/predict-pcap
     │
     ▼
FastAPI Backend (backend/main.py)
     │
     ├── SQLi module (backend/sqli/router.py)
     │     ├── extract_features(query)   → 20 numerical features
     │     ├── Autoencoder               → reconstruction error > threshold?
     │     ├── Random Forest             → P(malicious) > 0.5?
     │     ├── Ensemble vote             → is_malicious = AE OR RF
     │     └── SHAP explainer            → top contributing features
     │
     └── IDS module (backend/ids/router.py)
           ├── PCAP upload  → Java CICFlowMeter (subprocess) → flow CSV
           ├── CSV upload   → used directly
           ├── adapter.py   → rename columns onto the trained 78-feature schema
           ├── Random Forest (multiclass) → 12 traffic classes
           └── summary + downloadable per-flow prediction CSV
```

---

## Network IDS: how PCAP conversion works

Raw packet captures don't map directly onto the model's flow-level features,
so PCAP uploads go through a conversion step before scoring:

1. The uploaded `.pcap` is saved to a temp directory.
2. `backend/ids/pcap_convert.py` automatically locates the **Java CICFlowMeter**
   executable in the following order:
   `CICFLOWMETER_JAVA_BIN` → `CICFLOWMETER_JAVA_HOME` → the bundled
   `tools/CICFlowMeter/` directory (auto-detected, no configuration required).
   If none of these are available, PCAP conversion is disabled and the upload
   returns a clear setup message, while **Flow CSV upload continues to work
   normally**.
3. Whichever one is found is invoked via subprocess — the same validated
   pipeline you already tested standalone: `cfm <input folder> <output
   folder>`, producing `<filename>_Flow.csv`.
4. `backend/ids/adapter.py` renames those columns onto the exact 78-column
   schema the model was trained on (`feature_names.json`), coerces to numeric,
   and drops any row with missing/infinite values.
5. The Random Forest scores each remaining flow and results are aggregated
   into a threat summary (benign/malicious split, dominant attack type,
   per-flow confidence) plus a downloadable CSV of every flow's prediction.

Flow CSVs generated elsewhere are supported too, uploaded directly via the
CSV path — no conversion step, no Java dependency.

---

# Application Screenshots

## 1. Application Overview

The AI-Powered Security Platform provides a unified dashboard for both **SQL Injection Detection** and **Network Intrusion Detection**. Users can seamlessly switch between modules using the sidebar, enabling end-to-end security analysis from a single interface.

![Application Overview](docs/screenshots/application-overview.png)

---

## 2. SQL Injection Detection

The SQL Injection Detection module analyzes user-provided SQL queries using a hybrid Autoencoder and Random Forest model. It provides risk assessment, model confidence, and explainable predictions through SHAP feature importance.

![SQL Injection Detection](docs/screenshots/sqli-detection.png)

---

## 3. SQL Injection Explainability

After analysis, the platform displays the prediction confidence, anomaly score, detected attack patterns, model verdicts, and SHAP-based feature contributions to help analysts understand why a query was classified as malicious.

![SQL Injection Explainability](docs/screenshots/sqli-explainability.png)

---

## 4. Network Intrusion Detection

The Network IDS module allows users to upload either a raw PCAP capture or a Flow CSV generated by CICFlowMeter for traffic analysis.

![Network IDS Dashboard](docs/screenshots/ids-dashboard.png)

---

## 5. PCAP Upload

Uploaded PCAP files are automatically converted into network flows using the bundled Java CICFlowMeter before feature extraction and machine learning inference.

![PCAP Upload](docs/screenshots/ids-pcap-upload.png)

---

## 6. Network Traffic Analytics

Instead of displaying only a predicted attack label, the platform presents a comprehensive traffic behaviour analysis, including:

- Overall network risk score
- Benign vs suspicious flow statistics
- Traffic behaviour summary
- Network behaviour indicators
- Aggregate attack likelihood distribution
- Global Random Forest feature importance

This provides analysts with a richer understanding of network activity rather than relying on a single attack prediction.

![Network Traffic Analytics](docs/screenshots/ids-analysis.png)

---