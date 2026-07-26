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
- Raw PCAP upload, auto-converted to flows via a bundled/self-detected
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
│   └── CICFlowMeter/           ← optional: drop your built Java CICFlowMeter here
│                                  (auto-detected, no config needed — see Step 4)
├── requirements.txt
├── run.txt
└── README.md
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

## Step 4 — Set up CICFlowMeter

Build or download the official Java CICFlowMeter distribution, then copy
the runnable distribution into the project:

```
ai_security_platform/
├── backend/
├── frontend/
├── tools/
│   └── CICFlowMeter/
│       ├── bin/
│       │   ├── cfm.bat
│       │   └── ...
│       ├── lib/
│       ├── LICENSE.txt
│       └── README.md
```

The backend automatically detects this location — **no environment
variables required** when CICFlowMeter is placed inside `tools/CICFlowMeter`.

### Optional: use a custom CICFlowMeter location

If you'd rather keep CICFlowMeter outside the project, set an environment
variable instead (this takes priority over the bundled folder):

```bash
# Windows (cmd)
set CICFLOWMETER_JAVA_HOME=C:\path\to\CICFlowMeter

# Windows (PowerShell)
$env:CICFLOWMETER_JAVA_HOME = "C:\path\to\CICFlowMeter"

# Linux/Mac
export CICFLOWMETER_JAVA_HOME=/path/to/CICFlowMeter
```

The directory should contain `bin/cfm.bat` (or `bin/cfm.sh` on Linux/Mac).

### Additional optional configuration

Only needed for advanced setups:

| Variable | Purpose |
|----------|---------|
| `CICFLOWMETER_JAVA_BIN` | Direct path to `cfm.bat`/`cfm.sh`. Takes priority over everything else. |
| `CICFLOWMETER_JAVA_CWD` | Working directory used when launching CICFlowMeter. |
| `CICFLOWMETER_EXTRA_PATH` | Extra `PATH` entries for locating native libraries (Npcap). |

On Windows, `C:\Windows\System32\Npcap` and `C:\Program Files\Npcap` are
auto-detected, so `CICFLOWMETER_EXTRA_PATH` is rarely needed — it exists
for non-standard Npcap installs.

If none of this is configured, PCAP upload returns a clear setup message —
**Flow CSV upload always works regardless**, since it doesn't need
CICFlowMeter at all. If conversion is configured but fails, the error
includes the exact command, working directory, return code, and full
stdout/stderr from the Java process, so the real underlying error is
visible instead of a generic failure message.

---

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

1. The uploaded `.pcap`/`.pcapng` is saved to a temp directory.
2. `backend/ids/pcap_convert.py` locates your **Java CICFlowMeter** build,
   checking in order: `CICFLOWMETER_JAVA_BIN` → `CICFLOWMETER_JAVA_HOME` →
   the bundled `tools/CICFlowMeter/` folder (auto-detected, no config
   needed) → otherwise, PCAP conversion is reported unavailable and the
   upload returns a clear setup message.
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

## Viva / demo talking points

**SQL Injection module**
- **Why a hybrid model?** The autoencoder detects *unknown* attack patterns
  (zero-day) because it learned "normal". The RF catches known patterns with
  high precision. Together they cover each other's blind spots.
- **Why SHAP?** Black-box models are not acceptable in security systems.
  SHAP gives per-prediction explanations that an analyst can verify.
- **Threshold selection:** the F1-optimal threshold from the validation
  Precision-Recall curve is used rather than a fixed 0.5, because in
  security, recall (catching attacks) matters more than precision.

**Network IDS module**
- **Why flow-level features instead of raw packets?** Individual packets
  don't carry enough context to distinguish attack types; flow statistics
  (duration, packet size distributions, inter-arrival times, flag counts)
  capture the *behavior* of a connection, which is what generalizes across
  attack variants.
- **Why 12 classes instead of binary?** A SOC analyst needs to know *what
  kind* of attack it is (DoS vs. brute-force vs. infiltration) to respond
  correctly, not just that "something is wrong".
- **Why support both PCAP and CSV upload?** PCAP is what you actually
  capture off the wire; CSV is what most existing pipelines and datasets
  already provide. Supporting both means the model integrates into either
  workflow without forcing a specific tool choice on the user.
- **Why an analytics dashboard instead of a single predicted label?**
  Testing against real-world traffic (both genuine malware captures and a
  real DoS GoldenEye attack) showed the model achieves ~99.98% accuracy on
  held-out CSE-CIC-IDS2018 data, but its top-1 label becomes unreliable on
  traffic outside that exact training distribution — confidence drops to
  25–50%, and "Infiltration" (the training set's most structurally subtle
  class) tends to win close calls against Benign regardless of the actual
  attack type. Full per-class probability inspection confirmed this isn't
  a pipeline bug: even a hand-built, textbook-benign synthetic flow shows
  the same Benign-vs-Infiltration near-tie. Rather than present a
  single, sometimes-misleading label with false confidence, the dashboard
  surfaces risk scoring, traffic behaviour statistics, rule-based
  indicators, and the full aggregate class distribution — giving an
  analyst the same underlying signal without collapsing it into one
  number. This is also a fair, honest reflection of a well-documented
  limitation in IDS research: models trained purely on CIC-style
  synthetic benchmarks don't generalize cleanly to real-world traffic.
