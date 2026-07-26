"""
AI-Powered-Security Platform — Unified Dashboard
Connects to the FastAPI backend and provides a visual interface for both
SQL Injection Detection and Network Intrusion Detection.
"""

import streamlit as st
import requests
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
from datetime import datetime

# ── Config ─────────────────────────────────────────────────────────────────────

st.set_page_config(
    page_title="AI-Powered-Security Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

API_URL = "http://localhost:8000"

# ── Custom CSS (shared across both modules) ───────────────────────────────────

st.markdown("""
<style>
    #MainMenu {visibility: hidden;}
  header[data-testid="stHeader"] {visibility: hidden;}
  footer {visibility: hidden;}
  @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;600&family=IBM+Plex+Sans:wght@400;500;600&display=swap');

  html, body, [class*="css"] { font-family: 'IBM Plex Sans', sans-serif; }
  code, .monospace            { font-family: 'IBM Plex Mono', monospace; }

  .stApp { background: #0d1117; }

  .verdict-safe {
    background: linear-gradient(135deg, #0d2818, #0a3d20);
    border: 1px solid #1a7a3a;
    border-left: 4px solid #2dcd6e;
    border-radius: 8px;
    padding: 20px 24px;
    color: #2dcd6e;
    font-size: 1.5rem;
    font-weight: 600;
    letter-spacing: 0.05em;
  }
  .verdict-danger {
    background: linear-gradient(135deg, #2d0a0a, #3d1010);
    border: 1px solid #7a1a1a;
    border-left: 4px solid #e53e3e;
    border-radius: 8px;
    padding: 20px 24px;
    color: #fc8181;
    font-size: 1.5rem;
    font-weight: 600;
    letter-spacing: 0.05em;
  }
  .metric-card {
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 8px;
    padding: 16px 20px;
    text-align: center;
  }
  .metric-val  { font-size: 2rem; font-weight: 600; font-family: 'IBM Plex Mono', monospace; }
  .metric-lbl  { font-size: 0.75rem; color: #8b949e; text-transform: uppercase; letter-spacing: 0.08em; margin-top: 4px; }
  .pattern-tag {
    display: inline-block;
    background: #2d1b1b;
    border: 1px solid #6b2121;
    border-radius: 4px;
    padding: 3px 10px;
    margin: 3px;
    color: #fc8181;
    font-size: 0.78rem;
    font-family: 'IBM Plex Mono', monospace;
  }
  .query-box {
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 6px;
    padding: 12px 16px;
    font-family: 'IBM Plex Mono', monospace;
    font-size: 0.85rem;
    color: #e6edf3;
    word-break: break-all;
  }
  .section-title {
    font-size: 0.7rem;
    text-transform: uppercase;
    letter-spacing: 0.12em;
    color: #8b949e;
    margin-bottom: 8px;
    font-weight: 600;
  }
  .model-badge {
    display: inline-block;
    border-radius: 4px;
    padding: 2px 8px;
    font-size: 0.72rem;
    font-family: 'IBM Plex Mono', monospace;
    font-weight: 600;
    margin-right: 6px;
  }
  .badge-ae  { background:#1a2d4a; color:#58a6ff; border:1px solid #1f4080; }
  .badge-rf  { background:#1a2d1a; color:#3fb950; border:1px solid #1f601f; }
  .badge-hit { opacity:1; }
  .badge-miss{ opacity:0.35; }
  .badge-module {
    display: inline-block;
    border-radius: 4px;
    padding: 2px 10px;
    font-size: 0.72rem;
    font-family: 'IBM Plex Mono', monospace;
    font-weight: 600;
    background: #1a2d4a; color: #58a6ff; border: 1px solid #1f4080;
    margin-bottom: 10px;
  }
  div[data-testid="stSidebar"] { background: #0d1117; border-right: 1px solid #21262d; }
</style>
""", unsafe_allow_html=True)


# ── Session state ──────────────────────────────────────────────────────────────

if "history" not in st.session_state:
    st.session_state.history = []          # SQLi scan history
if "ids_history" not in st.session_state:
    st.session_state.ids_history = []      # IDS scan history
if "ids_last_result" not in st.session_state:
    st.session_state.ids_last_result = None


# ── Shared helpers ─────────────────────────────────────────────────────────────

def call_predict(query: str, explain: bool = True):
    try:
        r = requests.post(f"{API_URL}/predict", json={"query": query, "explain": explain}, timeout=10)
        r.raise_for_status()
        return r.json(), None
    except requests.exceptions.ConnectionError:
        return None, "Cannot connect to API. Make sure the FastAPI backend is running (`uvicorn main:app`)."
    except Exception as e:
        return None, str(e)


def call_batch(queries: list):
    try:
        r = requests.post(f"{API_URL}/batch", json={"queries": queries}, timeout=30)
        r.raise_for_status()
        return r.json(), None
    except Exception as e:
        return None, str(e)


_FALLBACK_DEMO_QUERIES = {
    "malicious": ["SELECT * FROM users WHERE id = '1' OR 1=1 --",
                  "SELECT * FROM products UNION SELECT username, password FROM admin --"],
    "benign":    ["SELECT name FROM users WHERE id = 5",
                  "SELECT * FROM orders WHERE user_id = 100"]
}


def call_demo_queries():
    try:
        r = requests.get(f"{API_URL}/demo-queries", timeout=5)
        data = r.json()
        # Guard against something other than our backend answering on this
        # port (e.g. another local service already bound to 8000) — that
        # can return 200 with an unrelated JSON body instead of raising.
        if isinstance(data, dict) and "malicious" in data and "benign" in data:
            return data
        return _FALLBACK_DEMO_QUERIES
    except Exception:
        return _FALLBACK_DEMO_QUERIES


def confidence_color(conf):
    return {"HIGH": "#e53e3e", "MEDIUM": "#ed8936", "LOW": "#2dcd6e"}.get(conf, "#8b949e")


def call_ids_health():
    try:
        r = requests.get(f"{API_URL}/ids/health", timeout=5)
        return r.json()
    except:
        return {"status": "offline", "model_loaded": False, "pcap_conversion_available": False}


def call_ids_upload(endpoint: str, filename: str, file_bytes: bytes, content_type: str):
    try:
        r = requests.post(
            f"{API_URL}{endpoint}",
            files={"file": (filename, file_bytes, content_type)},
            timeout=300,
        )
        if r.status_code >= 400:
            try:
                detail = r.json().get("detail", r.text)
            except Exception:
                detail = r.text
            return None, detail
        return r.json(), None
    except requests.exceptions.ConnectionError:
        return None, "Cannot connect to API. Make sure the FastAPI backend is running (`uvicorn main:app`)."
    except requests.exceptions.ReadTimeout:
        return None, "The request timed out. Large PCAP files can take a while to convert — try a smaller capture."
    except Exception as e:
        return None, str(e)


def threat_color(status: str):
    return "#e53e3e" if status == "MALICIOUS TRAFFIC DETECTED" else "#2dcd6e"


# ── Backend identity check ──────────────────────────────────────────────────────
# Confirms something answering on API_URL is actually this project's backend,
# not an unrelated local service that happens to occupy the same port.

def check_backend_identity():
    try:
        r = requests.get(f"{API_URL}/", timeout=3)
        data = r.json()
        if isinstance(data, dict) and data.get("service") == "AI-Powered-Security Platform":
            return True, None
        return False, (
            f"Something is answering at {API_URL}, but it doesn't look like this "
            "project's backend (unexpected response shape). If another app is "
            "already using port 8000, stop it or start this backend on a "
            "different port and update API_URL at the top of app.py."
        )
    except requests.exceptions.ConnectionError:
        return False, (
            f"Can't reach the backend at {API_URL}. Start it with "
            "`cd backend && uvicorn main:app --reload --port 8000` in a separate terminal."
        )
    except Exception as e:
        return False, f"Could not verify the backend at {API_URL}: {e}"


backend_ok, backend_msg = check_backend_identity()
if not backend_ok:
    st.warning(f"⚠️ {backend_msg}")


# ── Sidebar ────────────────────────────────────────────────────────────────────

with st.sidebar:
    st.markdown("""
    <div style="display:flex;align-items:center;gap:8px;white-space:nowrap;
                overflow:hidden;text-overflow:ellipsis;margin-bottom:4px;">
      <span style="font-size:1.25rem;flex-shrink:0;">🛡️</span>
      <span style="font-size:1.05rem;font-weight:700;letter-spacing:-0.01em;color:#e6edf3;">
        AI-Powered-Security Platform
      </span>
    </div>
    """, unsafe_allow_html=True)
    st.divider()

    module = st.radio(
        "Module",
        ["SQL Injection Detection", "Network Intrusion Detection"],
        label_visibility="visible",
    )

    st.divider()

    if module == "SQL Injection Detection":
        st.markdown("**Model architecture**")
        st.markdown("""
        <div style='font-size:0.8rem;color:#8b949e;line-height:1.8'>
        • Autoencoder (anomaly detection)<br>
        • Random Forest (supervised)<br>
        • SHAP explainability<br>
        • 20 engineered features
        </div>
        """, unsafe_allow_html=True)

        st.divider()
        st.markdown("**Session stats**")
        total   = len(st.session_state.history)
        mal     = sum(1 for h in st.session_state.history if h.get("is_malicious"))
        benign  = total - mal

        c1, c2 = st.columns(2)
        c1.metric("Scanned", total)
        c2.metric("Threats", mal)

        if total > 0:
            st.progress(mal / total if total else 0, text=f"{mal/total*100:.0f}% malicious")

        st.divider()
        api_ok = False
        try:
            r = requests.get(f"{API_URL}/health", timeout=2)
            api_ok = r.json().get("status") == "ok"
        except:
            pass

        status_color = "#2dcd6e" if api_ok else "#e53e3e"
        status_text  = "API online" if api_ok else "API offline"
        st.markdown(f"<span style='color:{status_color};font-size:0.8rem'>● {status_text}</span>", unsafe_allow_html=True)

        if st.button("Clear history", use_container_width=True):
            st.session_state.history = []
            st.rerun()

    else:
        st.markdown("**Model architecture**")
        st.markdown("""
        <div style='font-size:0.8rem;color:#8b949e;line-height:1.8'>
        • Random Forest (multiclass)<br>
        • 12 traffic classes<br>
        • 78 CICFlowMeter flow features<br>
        • PCAP → flow conversion built-in
        </div>
        """, unsafe_allow_html=True)

        st.divider()
        st.markdown("**Session stats**")
        total  = len(st.session_state.ids_history)
        mal    = sum(1 for h in st.session_state.ids_history if h.get("malicious_count", 0) > 0)

        c1, c2 = st.columns(2)
        c1.metric("Files scanned", total)
        c2.metric("Flagged", mal)

        st.divider()
        ids_health = call_ids_health()
        model_ok = ids_health.get("model_loaded", False)
        pcap_ok  = ids_health.get("pcap_conversion_available", False)

        m_color = "#2dcd6e" if model_ok else "#e53e3e"
        st.markdown(f"<span style='color:{m_color};font-size:0.8rem'>● {'Model online' if model_ok else 'Model offline'}</span>", unsafe_allow_html=True)
        p_color = "#2dcd6e" if pcap_ok else "#ed8936"
        st.markdown(f"<span style='color:{p_color};font-size:0.8rem'>● {'PCAP conversion ready' if pcap_ok else 'PCAP conversion unavailable (CSV upload still works)'}</span>", unsafe_allow_html=True)

        if st.button("Clear history", use_container_width=True, key="ids_clear"):
            st.session_state.ids_history = []
            st.session_state.ids_last_result = None
            st.rerun()


# ══════════════════════════════════════════════════════════════════════════════
# MODULE: SQL INJECTION DETECTION  (unchanged from the standalone project)
# ══════════════════════════════════════════════════════════════════════════════

if module == "SQL Injection Detection":

    st.markdown('<span class="badge-module">SQL INJECTION DETECTION</span>', unsafe_allow_html=True)

    tab1, tab2, tab3, tab4 = st.tabs(["🔍 Analyze Query", "📦 Batch Scan", "📊 Session History", "📖 About"])

    # ══════════════════════════════════════════════════════════════════════
    # TAB 1 — Single query analyzer
    # ══════════════════════════════════════════════════════════════════════

    with tab1:
        st.markdown("### Query Analyzer")
        st.markdown("<span style='color:#8b949e;font-size:0.85rem'>Paste any SQL query to analyze it for injection patterns.</span>", unsafe_allow_html=True)
        st.markdown("")

        demo = call_demo_queries()
        demo_options = ["— paste your own —"] + demo["malicious"] + demo["benign"]

        col_input, col_demo = st.columns([3, 1])
        with col_demo:
            selected_demo = st.selectbox("Load a demo query", demo_options, label_visibility="visible")

        default_query = "" if selected_demo == "— paste your own —" else selected_demo

        with col_input:
            query = st.text_area(
                "SQL Query",
                value=default_query,
                height=110,
                placeholder="SELECT * FROM users WHERE id = '1' OR 1=1 --",
                label_visibility="collapsed"
            )

        run_col, _ = st.columns([1, 4])
        with run_col:
            run = st.button("Analyze →", type="primary", use_container_width=True)

        if run and query.strip():
            with st.spinner("Running model inference..."):
                result, err = call_predict(query)

            if err:
                st.error(err)
            elif result:
                st.session_state.history.append({**result, "ts": datetime.now().strftime("%H:%M:%S")})

                st.markdown("---")

                if result["is_malicious"]:
                    st.markdown(f"""
                    <div class="verdict-danger">
                      ⚠️ MALICIOUS &nbsp;·&nbsp;
                      <span style='font-size:1rem;font-weight:400'>Confidence: {result['confidence']}</span>
                    </div>""", unsafe_allow_html=True)
                else:
                    st.markdown("""
                    <div class="verdict-safe">
                      ✓ BENIGN &nbsp;·&nbsp;
                      <span style='font-size:1rem;font-weight:400'>No injection patterns detected</span>
                    </div>""", unsafe_allow_html=True)

                st.markdown("")

                m1, m2, m3, m4 = st.columns(4)
                with m1:
                    st.markdown(f"""
                    <div class="metric-card">
                      <div class="metric-val" style="color:{confidence_color(result['confidence'])}">{result['risk_score']:.2%}</div>
                      <div class="metric-lbl">Risk Score</div>
                    </div>""", unsafe_allow_html=True)
                with m2:
                    ae_color = "#e53e3e" if result['ae_triggered'] else "#2dcd6e"
                    st.markdown(f"""
                    <div class="metric-card">
                      <div class="metric-val" style="color:{ae_color}">{result['autoencoder_error']:.4f}</div>
                      <div class="metric-lbl">AE Recon. Error</div>
                    </div>""", unsafe_allow_html=True)
                with m3:
                    st.markdown(f"""
                    <div class="metric-card">
                      <div class="metric-val" style="color:#8b949e">{result['threshold']:.4f}</div>
                      <div class="metric-lbl">AE Threshold</div>
                    </div>""", unsafe_allow_html=True)
                with m4:
                    rf_color = "#e53e3e" if result['rf_triggered'] else "#2dcd6e"
                    st.markdown(f"""
                    <div class="metric-card">
                      <div class="metric-val" style="color:{rf_color}">{result['rf_malicious_prob']:.2%}</div>
                      <div class="metric-lbl">RF Probability</div>
                    </div>""", unsafe_allow_html=True)

                st.markdown("")

                col_left, col_right = st.columns([1, 1])

                with col_left:
                    st.markdown("<div class='section-title'>Model verdicts</div>", unsafe_allow_html=True)
                    ae_hit  = "badge-hit" if result['ae_triggered'] else "badge-miss"
                    rf_hit  = "badge-hit" if result['rf_triggered'] else "badge-miss"
                    ae_icon = "▲ FLAGGED" if result['ae_triggered'] else "● clean"
                    rf_icon = "▲ FLAGGED" if result['rf_triggered'] else "● clean"
                    st.markdown(f"""
                    <span class="model-badge badge-ae {ae_hit}">AE &nbsp;{ae_icon}</span>
                    <span class="model-badge badge-rf {rf_hit}">RF &nbsp;{rf_icon}</span>
                    """, unsafe_allow_html=True)

                    st.markdown("")
                    st.markdown("<div class='section-title'>Detected patterns</div>", unsafe_allow_html=True)
                    if result["detected_patterns"]:
                        tags = "".join(f'<span class="pattern-tag">{p}</span>' for p in result["detected_patterns"])
                        st.markdown(tags, unsafe_allow_html=True)
                    else:
                        st.markdown("<span style='color:#8b949e;font-size:0.85rem'>None detected</span>", unsafe_allow_html=True)

                    st.markdown("")
                    st.markdown("<div class='section-title'>Analyzed query</div>", unsafe_allow_html=True)
                    st.markdown(f'<div class="query-box">{result["query"]}</div>', unsafe_allow_html=True)

                with col_right:
                    st.markdown("<div class='section-title'>Top contributing features (SHAP)</div>", unsafe_allow_html=True)
                    feats = result.get("top_features", [])
                    if feats:
                        names  = [f["feature"].replace("_", " ") for f in feats]
                        values = [f["value"] for f in feats]
                        shaps  = [f.get("shap", 0) or 0 for f in feats]
                        colors = ["#e53e3e" if s > 0 else "#2dcd6e" for s in shaps]

                        fig = go.Figure(go.Bar(
                            x=shaps, y=names, orientation='h',
                            marker_color=colors,
                            text=[f"{s:+.3f}" for s in shaps],
                            textposition='outside',
                            textfont=dict(family='IBM Plex Mono', size=11, color='#e6edf3')
                        ))
                        fig.update_layout(
                            paper_bgcolor='rgba(0,0,0,0)',
                            plot_bgcolor='rgba(0,0,0,0)',
                            font=dict(family='IBM Plex Sans', color='#8b949e', size=12),
                            xaxis=dict(showgrid=False, zeroline=True, zerolinecolor='#30363d', color='#8b949e'),
                            yaxis=dict(showgrid=False, color='#e6edf3'),
                            margin=dict(l=0, r=60, t=0, b=0),
                            height=200
                        )
                        st.plotly_chart(fig, use_container_width=True)

                    st.markdown("<div class='section-title'>Risk gauge</div>", unsafe_allow_html=True)
                    risk = result["risk_score"]
                    fig2 = go.Figure(go.Indicator(
                        mode="gauge+number",
                        value=risk * 100,
                        number=dict(suffix="%", font=dict(family='IBM Plex Mono', color='#e6edf3', size=28)),
                        gauge=dict(
                            axis=dict(range=[0, 100], tickcolor='#8b949e', tickfont=dict(color='#8b949e')),
                            bar=dict(color="#e53e3e" if risk > 0.5 else "#ed8936" if risk > 0.2 else "#2dcd6e"),
                            bgcolor='#161b22',
                            bordercolor='#30363d',
                            steps=[
                                dict(range=[0, 20],  color='#0d2818'),
                                dict(range=[20, 50], color='#2d1b00'),
                                dict(range=[50, 100],color='#2d0a0a'),
                            ]
                        )
                    ))
                    fig2.update_layout(
                        paper_bgcolor='rgba(0,0,0,0)',
                        plot_bgcolor='rgba(0,0,0,0)',
                        font=dict(family='IBM Plex Sans', color='#8b949e'),
                        margin=dict(l=20, r=20, t=10, b=0),
                        height=200
                    )
                    st.plotly_chart(fig2, use_container_width=True)

        elif run:
            st.warning("Please enter a SQL query.")

    # ══════════════════════════════════════════════════════════════════════
    # TAB 2 — Batch scan
    # ══════════════════════════════════════════════════════════════════════

    with tab2:
        st.markdown("### Batch Scanner")
        st.markdown("<span style='color:#8b949e;font-size:0.85rem'>Paste multiple queries (one per line) to scan them all at once.</span>", unsafe_allow_html=True)

        bulk_text = st.text_area("Queries (one per line)", height=200,
            placeholder="SELECT * FROM users WHERE id = 5\nSELECT * FROM users WHERE id = '1' OR 1=1 --\n...")

        if st.button("Run batch scan →", type="primary"):
            queries = [q.strip() for q in bulk_text.strip().splitlines() if q.strip()]
            if not queries:
                st.warning("No queries found.")
            elif len(queries) > 100:
                st.error("Maximum 100 queries per batch.")
            else:
                with st.spinner(f"Scanning {len(queries)} queries..."):
                    result, err = call_batch(queries)

                if err:
                    st.error(err)
                elif result:
                    st.session_state.history += [
                        {**r, "ts": datetime.now().strftime("%H:%M:%S")}
                        for r in result["results"]
                    ]

                    st.markdown("---")
                    c1, c2, c3, c4 = st.columns(4)
                    c1.metric("Total",     result["total"])
                    c2.metric("Malicious", result["malicious"], delta=None)
                    c3.metric("Benign",    result["benign"])
                    c4.metric("Threat rate", f"{result['malicious_rate']:.0%}")

                    rows = []
                    for r in result["results"]:
                        rows.append({
                            "Query":      r["query"][:60] + ("..." if len(r["query"]) > 60 else ""),
                            "Verdict":    "🚨 Malicious" if r["is_malicious"] else "✅ Benign",
                            "Confidence": r["confidence"],
                            "Risk Score": f"{r['risk_score']:.2%}",
                            "Patterns":   ", ".join(r["detected_patterns"]) or "—",
                        })
                    df = pd.DataFrame(rows)
                    st.dataframe(df, use_container_width=True, hide_index=True)

                    fig = px.pie(
                        values=[result["malicious"], result["benign"]],
                        names=["Malicious", "Benign"],
                        color_discrete_map={"Malicious": "#e53e3e", "Benign": "#2dcd6e"},
                        hole=0.55
                    )
                    fig.update_layout(
                        paper_bgcolor='rgba(0,0,0,0)',
                        font=dict(family='IBM Plex Sans', color='#e6edf3'),
                        legend=dict(font=dict(color='#8b949e')),
                        margin=dict(t=10, b=10),
                        height=280
                    )
                    st.plotly_chart(fig, use_container_width=True)

    # ══════════════════════════════════════════════════════════════════════
    # TAB 3 — Session history
    # ══════════════════════════════════════════════════════════════════════

    with tab3:
        st.markdown("### Session History")

        if not st.session_state.history:
            st.markdown("<span style='color:#8b949e'>No queries analyzed yet in this session.</span>", unsafe_allow_html=True)
        else:
            rows = []
            for h in st.session_state.history:
                rows.append({
                    "Time":       h.get("ts", ""),
                    "Query":      h.get("query", "")[:55] + ("..." if len(h.get("query","")) > 55 else ""),
                    "Verdict":    "🚨 Malicious" if h.get("is_malicious") else "✅ Benign",
                    "Confidence": h.get("confidence", ""),
                    "Risk":       f"{h.get('risk_score', 0):.2%}",
                    "AE":         "▲" if h.get("ae_triggered") else "●",
                    "RF":         "▲" if h.get("rf_triggered") else "●",
                })
            df = pd.DataFrame(rows)
            st.dataframe(df, use_container_width=True, hide_index=True)

            if len(rows) > 1:
                st.markdown("#### Risk over time")
                risks = [h.get("risk_score", 0) for h in st.session_state.history]
                labels = [h.get("ts", str(i)) for i, h in enumerate(st.session_state.history)]
                colors = ["#e53e3e" if r > 0.5 else "#ed8936" if r > 0.2 else "#2dcd6e" for r in risks]

                fig = go.Figure()
                fig.add_trace(go.Scatter(
                    x=list(range(len(risks))), y=risks,
                    mode='lines+markers',
                    line=dict(color='#58a6ff', width=2),
                    marker=dict(color=colors, size=8),
                    text=labels,
                    hovertemplate="%{text}<br>Risk: %{y:.2%}<extra></extra>"
                ))
                fig.add_hline(y=0.5, line_dash="dot", line_color="#e53e3e", annotation_text="High risk", annotation_font_color="#e53e3e")
                fig.update_layout(
                    paper_bgcolor='rgba(0,0,0,0)',
                    plot_bgcolor='rgba(0,0,0,0)',
                    font=dict(family='IBM Plex Sans', color='#8b949e'),
                    xaxis=dict(showgrid=False, color='#8b949e', title="Query #"),
                    yaxis=dict(showgrid=True, gridcolor='#21262d', color='#8b949e', title="Risk Score", tickformat=".0%"),
                    margin=dict(l=0, r=0, t=10, b=0),
                    height=280
                )
                st.plotly_chart(fig, use_container_width=True)

    # ══════════════════════════════════════════════════════════════════════
    # TAB 4 — About
    # ══════════════════════════════════════════════════════════════════════

    with tab4:
        st.markdown("### About this module")

        col1, col2 = st.columns(2)

        with col1:
            st.markdown("""
**Approach:** Hybrid anomaly detection ensemble

---

**How detection works**

1. A query is converted into 20 numerical features (length, entropy, keyword counts, obfuscation signals, etc.)
2. The **Autoencoder** was trained only on benign queries. High reconstruction error signals an anomaly.
3. The **Random Forest** was trained in a supervised manner on labeled data.
4. Both models vote — if either flags the query, it is marked malicious. Confidence is HIGH only when both agree.
5. **SHAP values** explain which features drove each prediction.
            """)

        with col2:
            st.markdown("**Feature list (20 features)**")
            features = [
                "query_length", "special_char_count", "sql_keyword_count", "comment_count",
                "digit_count", "tautology", "stacked_queries", "hex_encoding",
                "excessive_whitespace", "time_based_blind", "blind_extraction",
                "type_conversion_obfuscation", "multiple_quotes", "encoding_functions",
                "or_tautology", "query_entropy", "dangerous_command_count",
                "parentheses_count", "union_based_sqli", "avg_word_length"
            ]
            for i, f in enumerate(features, 1):
                st.markdown(f"`{i:02d}. {f}`")

        st.markdown("---")
        st.markdown("**API endpoints**")
        st.code("""
POST /predict        → Analyze a single query (+ SHAP)
POST /batch          → Analyze up to 100 queries
GET  /demo-queries   → Load example queries
GET  /health         → API health check
        """, language="text")


# ══════════════════════════════════════════════════════════════════════════════
# MODULE: NETWORK INTRUSION DETECTION  (new)
# ══════════════════════════════════════════════════════════════════════════════

else:

    st.markdown('<span class="badge-module" style="background:#1a2d1a;color:#3fb950;border-color:#1f601f;">NETWORK INTRUSION DETECTION</span>', unsafe_allow_html=True)

    tab1, tab2, tab3, tab4 = st.tabs(["📡 Upload & Scan", "📋 Flow Results", "📊 Session History", "📖 About"])

    # ══════════════════════════════════════════════════════════════════════
    # TAB 1 — Upload & scan
    # ══════════════════════════════════════════════════════════════════════

    with tab1:
        st.markdown("### Traffic Analyzer")
        st.markdown(
            "<span style='color:#8b949e;font-size:0.85rem'>Upload a raw PCAP capture (auto-converted to flows via CICFlowMeter) "
            "or a Flow CSV you've already generated.</span>",
            unsafe_allow_html=True
        )
        st.markdown("")

        upload_type = st.radio(
            "Input type",
            ["PCAP file (.pcap / .pcapng)", "Flow CSV (already extracted)"],
            horizontal=True,
        )

        if upload_type.startswith("PCAP"):
            uploaded = st.file_uploader("Upload a PCAP capture", type=["pcap", "pcapng"])
            endpoint = "/ids/predict-pcap"
            content_type = "application/vnd.tcpdump.pcap"
        else:
            uploaded = st.file_uploader("Upload a Flow CSV", type=["csv"])
            endpoint = "/ids/predict-csv"
            content_type = "text/csv"

        run_col, _ = st.columns([1, 4])
        with run_col:
            run_scan = st.button("Analyze traffic →", type="primary", use_container_width=True, disabled=uploaded is None)

        if run_scan and uploaded is not None:
            spinner_msg = "Converting PCAP to flows and running IDS model..." if upload_type.startswith("PCAP") else "Running IDS model on uploaded flows..."
            with st.spinner(spinner_msg):
                result, err = call_ids_upload(endpoint, uploaded.name, uploaded.getvalue(), content_type)

            if err:
                if isinstance(err, dict):
                    st.error(err.get("message", str(err)))
                    if err.get("missing_features"):
                        with st.expander("Missing feature columns"):
                            st.write(err["missing_features"])
                elif isinstance(err, str) and "\n" in err:
                    # Multi-line diagnostics (e.g. CICFlowMeter stdout/stderr) —
                    # show a short headline plus the full detail in an expander.
                    headline = err.split("\n", 1)[0]
                    st.error(headline)
                    with st.expander("Show full conversion output"):
                        st.code(err, language="text")
                else:
                    st.error(err)
            elif result:
                st.session_state.ids_last_result = result
                st.session_state.ids_history.append({
                    **result["summary"],
                    **result.get("risk_assessment", {}),
                    "filename": result["filename"],
                    "upload_kind": result["upload_kind"],
                    "ts": datetime.now().strftime("%H:%M:%S"),
                })

                st.markdown("---")
                summary = result["summary"]
                risk = result.get("risk_assessment", {})
                traffic = result.get("traffic_behaviour", {})
                indicators = result.get("behaviour_indicators", [])
                attack_dist = result.get("attack_category_distribution", [])
                feat_importance = result.get("feature_importance", [])

                if result.get("upload_kind") == "pcap":
                    st.markdown(
                        f"<span style='color:#8b949e;font-size:0.8rem'>Extracted {result.get('flows_extracted', 0):,} flows "
                        f"from PCAP in {result.get('conversion_seconds', 0)}s · "
                        f"{summary['invalid_flows']:,} flow(s) skipped as invalid</span>",
                        unsafe_allow_html=True
                    )
                else:
                    st.markdown(
                        f"<span style='color:#8b949e;font-size:0.8rem'>{summary['flows_seen']:,} flows read · "
                        f"{summary['invalid_flows']:,} skipped as invalid</span>",
                        unsafe_allow_html=True
                    )
                st.markdown("")

                # ─────────────────────────────────────────────
                # 1. Overall Risk Assessment
                # ─────────────────────────────────────────────
                st.markdown("#### 🛡️ Overall Risk Assessment")

                risk_colors = {"Low": "#2dcd6e", "Medium": "#ed8936", "High": "#e53e3e", "Critical": "#ff2d55"}
                risk_level = risk.get("risk_level", "Low")
                risk_color = risk_colors.get(risk_level, "#8b949e")
                risk_score = risk.get("risk_score", 0)

                rc1, rc2, rc3, rc4, rc5 = st.columns([1.3, 1, 1, 1, 1])
                with rc1:
                    st.markdown(f"""
                    <div class="metric-card" style="border-color:{risk_color}55;">
                      <div class="metric-val" style="color:{risk_color};font-size:2.3rem">{risk_score:.0f}%</div>
                      <div class="metric-lbl">Risk Score</div>
                      <div style="margin-top:6px;">
                        <span style="background:{risk_color}22;color:{risk_color};border:1px solid {risk_color}66;
                          border-radius:4px;padding:2px 10px;font-size:0.78rem;font-weight:600;font-family:'IBM Plex Mono',monospace;">
                          {risk_level.upper()}
                        </span>
                      </div>
                    </div>""", unsafe_allow_html=True)
                rc2.markdown(f"""<div class="metric-card"><div class="metric-val" style="color:#e6edf3">{summary['valid_flows']:,}</div><div class="metric-lbl">Total Flows</div></div>""", unsafe_allow_html=True)
                rc3.markdown(f"""<div class="metric-card"><div class="metric-val" style="color:#2dcd6e">{summary['benign_count']:,}</div><div class="metric-lbl">Benign</div></div>""", unsafe_allow_html=True)
                rc4.markdown(f"""<div class="metric-card"><div class="metric-val" style="color:#e53e3e">{summary['malicious_count']:,}</div><div class="metric-lbl">Suspicious</div></div>""", unsafe_allow_html=True)
                rc5.markdown(f"""<div class="metric-card"><div class="metric-val" style="color:#8b949e">{summary['average_confidence']:.1f}%</div><div class="metric-lbl">Avg. Confidence</div></div>""", unsafe_allow_html=True)

                st.markdown("")

                # ─────────────────────────────────────────────
                # 2. Traffic Behaviour Summary
                # ─────────────────────────────────────────────
                st.markdown("#### 📊 Traffic Behaviour Summary")

                def _fmt(val, suffix="", decimals=1):
                    if val is None:
                        return "N/A"
                    return f"{val:,.{decimals}f}{suffix}"

                tb1, tb2, tb3, tb4 = st.columns(4)
                tb1.markdown(f"""<div class="metric-card"><div class="metric-val" style="font-size:1.3rem;color:#e6edf3">{_fmt(traffic.get('avg_flow_duration_ms'), ' ms')}</div><div class="metric-lbl">Avg Flow Duration</div></div>""", unsafe_allow_html=True)
                tb2.markdown(f"""<div class="metric-card"><div class="metric-val" style="font-size:1.3rem;color:#e6edf3">{_fmt(traffic.get('avg_bytes_per_flow'), '', 0)}</div><div class="metric-lbl">Avg Bytes / Flow</div></div>""", unsafe_allow_html=True)
                tb3.markdown(f"""<div class="metric-card"><div class="metric-val" style="font-size:1.3rem;color:#e6edf3">{_fmt(traffic.get('avg_packets_per_flow'))}</div><div class="metric-lbl">Avg Packets / Flow</div></div>""", unsafe_allow_html=True)
                tb4.markdown(f"""<div class="metric-card"><div class="metric-val" style="font-size:1.3rem;color:#e6edf3">{_fmt(traffic.get('flow_rate_per_sec'), '/s')}</div><div class="metric-lbl">Flow Rate</div></div>""", unsafe_allow_html=True)

                st.markdown("")
                tb5, tb6, tb7, tb8 = st.columns(4)
                tb5.markdown(f"""<div class="metric-card"><div class="metric-val" style="font-size:1.3rem;color:#e6edf3">{_fmt(traffic.get('avg_packet_size'), ' B')}</div><div class="metric-lbl">Avg Packet Size</div></div>""", unsafe_allow_html=True)
                tb6.markdown(f"""<div class="metric-card"><div class="metric-val" style="font-size:1.3rem;color:#e6edf3">{_fmt(traffic.get('fwd_bwd_packet_ratio'), '', 2)}</div><div class="metric-lbl">Fwd/Bwd Pkt Ratio</div></div>""", unsafe_allow_html=True)

                proto_dist = traffic.get("protocol_distribution", {})
                proto_str = " · ".join(f"{k}: {v:,}" for k, v in proto_dist.items()) or "N/A"
                tb7.markdown(f"""<div class="metric-card"><div class="metric-val" style="font-size:0.95rem;color:#e6edf3">{proto_str}</div><div class="metric-lbl">Protocol Mix</div></div>""", unsafe_allow_html=True)

                dur_dist = traffic.get("flow_duration_distribution", {})
                dur_str = " · ".join(f"{k}: {v:,}" for k, v in dur_dist.items()) or "N/A"
                tb8.markdown(f"""<div class="metric-card"><div class="metric-val" style="font-size:0.8rem;color:#e6edf3">{dur_str}</div><div class="metric-lbl">Duration Spread</div></div>""", unsafe_allow_html=True)

                st.markdown("")

                # ─────────────────────────────────────────────
                # 3. Network Behaviour Indicators
                # ─────────────────────────────────────────────
                st.markdown("#### 🚩 Network Behaviour Indicators")
                st.markdown(
                    "<span style='color:#8b949e;font-size:0.78rem'>Rule-of-thumb signals derived from the flow statistics above — "
                    "a starting point for analyst review, not a verdict on their own.</span>",
                    unsafe_allow_html=True
                )
                st.markdown("")

                if indicators:
                    chips = []
                    for ind in indicators:
                        if ind["triggered"]:
                            chips.append(
                                f'<span title="{ind["detail"]}" style="display:inline-block;background:#2d1b1b;border:1px solid #6b2121;'
                                f'border-radius:6px;padding:6px 14px;margin:4px;color:#fc8181;font-size:0.82rem;font-weight:600;">'
                                f'⚠ {ind["name"]}</span>'
                            )
                        else:
                            chips.append(
                                f'<span title="{ind["detail"]}" style="display:inline-block;background:#161b22;border:1px solid #30363d;'
                                f'border-radius:6px;padding:6px 14px;margin:4px;color:#8b949e;font-size:0.82rem;">'
                                f'● {ind["name"]}</span>'
                            )
                    st.markdown("".join(chips), unsafe_allow_html=True)
                else:
                    st.markdown("<span style='color:#8b949e'>Not enough data to compute indicators.</span>", unsafe_allow_html=True)

                st.markdown("")

                col_left, col_right = st.columns([1, 1])

                # ─────────────────────────────────────────────
                # 4. Possible Attack Categories (aggregate distribution)
                # ─────────────────────────────────────────────
                with col_left:
                    st.markdown("<div class='section-title'>Possible traffic types (aggregate model probability)</div>", unsafe_allow_html=True)
                    if attack_dist:
                        labels = [d["class"] for d in attack_dist]
                        values = [d["probability_pct"] for d in attack_dist]
                        colors = ["#2dcd6e" if l == "Benign" else "#e53e3e" for l in labels]
                        fig = go.Figure(go.Bar(
                            x=values, y=labels, orientation='h',
                            marker_color=colors,
                            text=[f"{v:.1f}%" for v in values],
                            textposition='outside',
                            textfont=dict(family='IBM Plex Mono', size=11, color='#e6edf3')
                        ))
                        fig.update_layout(
                            paper_bgcolor='rgba(0,0,0,0)',
                            plot_bgcolor='rgba(0,0,0,0)',
                            font=dict(family='IBM Plex Sans', color='#8b949e'),
                            xaxis=dict(showgrid=False, color='#8b949e', title="Avg. probability (%)", range=[0, max(values) * 1.25] if values else None),
                            yaxis=dict(showgrid=False, color='#e6edf3', autorange="reversed"),
                            margin=dict(l=0, r=40, t=10, b=0),
                            height=300
                        )
                        st.plotly_chart(fig, use_container_width=True)
                        st.markdown(
                            "<span style='color:#8b949e;font-size:0.75rem'>Mean predicted probability per class across all flows — "
                            "shows the model's overall lean, not just a single top-1 label.</span>",
                            unsafe_allow_html=True
                        )

                # ─────────────────────────────────────────────
                # 5. Feature Importance
                # ─────────────────────────────────────────────
                with col_right:
                    st.markdown("<div class='section-title'>Top influential features (global model importance)</div>", unsafe_allow_html=True)
                    if feat_importance:
                        feats = [f["feature"] for f in feat_importance][::-1]
                        imps = [f["importance"] for f in feat_importance][::-1]
                        fig2 = go.Figure(go.Bar(
                            x=imps, y=feats, orientation='h',
                            marker_color="#58a6ff",
                        ))
                        fig2.update_layout(
                            paper_bgcolor='rgba(0,0,0,0)',
                            plot_bgcolor='rgba(0,0,0,0)',
                            font=dict(family='IBM Plex Sans', color='#8b949e', size=11),
                            xaxis=dict(showgrid=False, color='#8b949e', title="Importance"),
                            yaxis=dict(showgrid=False, color='#e6edf3'),
                            margin=dict(l=0, r=20, t=10, b=0),
                            height=300
                        )
                        st.plotly_chart(fig2, use_container_width=True)
                        st.markdown(
                            "<span style='color:#8b949e;font-size:0.75rem'>Global feature importance from the trained Random Forest — "
                            "which features matter most to the model overall, not just for this one upload.</span>",
                            unsafe_allow_html=True
                        )

                st.markdown("")
                st.markdown("<span style='color:#8b949e;font-size:0.85rem'>See the <b>Flow Results</b> tab for the per-flow table and full CSV download.</span>", unsafe_allow_html=True)

    # ══════════════════════════════════════════════════════════════════════
    # TAB 2 — Flow-level results
    # ══════════════════════════════════════════════════════════════════════

    with tab2:
        st.markdown("### Flow-Level Results")

        result = st.session_state.ids_last_result
        if not result:
            st.markdown("<span style='color:#8b949e'>Run a scan in the Upload & Scan tab to see per-flow predictions here.</span>", unsafe_allow_html=True)
        else:
            st.markdown(f"<span style='color:#8b949e;font-size:0.85rem'>Showing {result['preview_row_count']:,} flow(s) from <b>{result['filename']}</b>"
                         + (" (preview truncated — download the full CSV below)" if result["preview_truncated"] else "") + "</span>",
                         unsafe_allow_html=True)
            st.markdown("")

            preview_df = pd.DataFrame(result["flows_preview"])
            if not preview_df.empty and "Predicted_Attack" in preview_df.columns:
                def _highlight(row):
                    color = "#2d0a0a" if row["Predicted_Attack"] != "Benign" else "#0d2818"
                    return [f"background-color: {color}"] * len(row)
                st.dataframe(preview_df.style.apply(_highlight, axis=1), use_container_width=True, hide_index=True)
            else:
                st.dataframe(preview_df, use_container_width=True, hide_index=True)

            st.markdown("")
            download_url = result.get("download_url")
            if download_url:
                try:
                    dl = requests.get(f"{API_URL}{download_url}", timeout=30)
                    if dl.status_code == 200:
                        st.download_button(
                            "⬇ Download full prediction CSV",
                            data=dl.content,
                            file_name=download_url.split("/")[-1],
                            mime="text/csv",
                        )
                    else:
                        st.caption("Full result file is no longer available for download.")
                except Exception:
                    st.caption("Could not reach the API to fetch the full result file.")

    # ══════════════════════════════════════════════════════════════════════
    # TAB 3 — Session history
    # ══════════════════════════════════════════════════════════════════════

    with tab3:
        st.markdown("### Session History")

        if not st.session_state.ids_history:
            st.markdown("<span style='color:#8b949e'>No files analyzed yet in this session.</span>", unsafe_allow_html=True)
        else:
            rows = []
            for h in st.session_state.ids_history:
                rows.append({
                    "Time":       h.get("ts", ""),
                    "File":       h.get("filename", ""),
                    "Type":       h.get("upload_kind", ""),
                    "Risk Level": h.get("risk_level", "—"),
                    "Risk Score": f"{h.get('risk_score', 0):.0f}%",
                    "Valid Flows": h.get("valid_flows", 0),
                    "Suspicious": h.get("malicious_count", 0),
                    "Avg Conf.":  f"{h.get('average_confidence', 0):.1f}%",
                })
            df = pd.DataFrame(rows)
            st.dataframe(df, use_container_width=True, hide_index=True)

    # ══════════════════════════════════════════════════════════════════════
    # TAB 4 — About
    # ══════════════════════════════════════════════════════════════════════

    with tab4:
        st.markdown("### About this module")

        col1, col2 = st.columns(2)

        with col1:
            st.markdown("""
**Approach:** Supervised multiclass classification over network flow statistics

---

**How detection works**

1. Raw traffic (PCAP) is converted into per-flow statistics — packet counts, byte
   counts, inter-arrival times, TCP flag counts, and more — using CICFlowMeter.
   Flow CSVs generated elsewhere can also be uploaded directly.
2. Each flow is mapped onto the exact 78-feature schema the model was trained on
   (CSE-CIC-IDS2018), regardless of which tool produced the flow CSV.
3. A **Random Forest** classifier assigns each flow one of 12 traffic classes.
4. Results are aggregated into a threat summary: benign/malicious split,
   dominant attack type, and per-flow confidence.
            """)

        with col2:
            st.markdown("**Detected traffic classes**")
            classes_resp = None
            try:
                r = requests.get(f"{API_URL}/ids/classes", timeout=5)
                if r.status_code == 200:
                    classes_resp = r.json().get("attack_classes", [])
            except Exception:
                pass
            classes_resp = classes_resp or [
                "Benign", "Bot", "DDoS HOIC", "DDoS LOIC HTTP", "DDoS LOIC UDP",
                "DoS GoldenEye", "DoS Hulk", "DoS SlowHTTPTest", "DoS Slowloris",
                "FTP-BruteForce", "Infilteration", "SSH-Bruteforce",
            ]
            for i, c in enumerate(classes_resp, 1):
                st.markdown(f"`{i:02d}. {c}`")

        st.markdown("---")
        st.markdown("**API endpoints**")
        st.code("""
POST /ids/predict-csv         → Analyze an uploaded Flow CSV
POST /ids/predict-pcap        → Convert + analyze an uploaded PCAP
GET  /ids/results/{result_id} → Download full prediction CSV
GET  /ids/classes             → List detectable traffic classes
GET  /ids/health              → API + model health check
        """, language="text")

        st.markdown("---")
        st.caption(
            "PCAP conversion runs your built Java CICFlowMeter tool on the server "
            "(configured via the CICFLOWMETER_JAVA_HOME environment variable). "
            "If it isn't configured, Flow CSV upload still works fully."
        )
