"""Streamlit dashboard for offline phishing-pattern analysis."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pandas as pd
import streamlit as st

from detector import Analysis, analyze_url


st.set_page_config(
    page_title="Phishing URL check",
    page_icon=":material/security:",
    layout="wide",
)


def analysis_rows(analysis: Analysis) -> list[dict[str, object]]:
    return [
        {
            "Feature": feature.name,
            "Finding": feature.finding,
            "Risk points": feature.points,
        }
        for feature in analysis.features
    ]


st.title("Phishing URL check", icon=":material/shield:")
st.caption(
    "Check a URL's structure for common warning signs. This offline tool does not "
    "visit websites or check live reputation."
)

with st.form("url_analysis"):
    submitted_url = st.text_input(
        "Website URL",
        placeholder="https://example.com",
        help="Paste a URL to inspect. The app will not open it.",
        key="url_input",
    )
    submitted = st.form_submit_button(
        "Analyze URL",
        icon=":material/search:",
        type="primary",
        width="stretch",
        key="analyze_url",
    )

if submitted:
    try:
        analysis = analyze_url(submitted_url)
    except ValueError as error:
        st.session_state.pop("current_analysis", None)
        st.error(str(error), title="URL could not be analyzed")
    else:
        st.session_state["current_analysis"] = analysis.to_report()
        history = st.session_state.setdefault("analysis_history", [])
        history.insert(
            0,
            {
                "Analyzed at (UTC)": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                "URL": analysis.url,
                "Risk": analysis.risk_level,
                "Score": analysis.score,
                "Classification": analysis.classification,
            },
        )
        del history[20:]

report = st.session_state.get("current_analysis")
if report:
    st.divider()
    st.subheader("Analysis result")
    summary_columns = st.columns(3)
    summary_columns[0].metric("Risk level", report["risk_level"])
    summary_columns[1].metric("Risk score", f"{report['risk_score']} points")
    summary_columns[2].metric("Classification", report["classification"])

    if report["risk_level"] == "High":
        st.warning(
            "This URL has multiple structural warning signs. Do not enter sensitive "
            "information unless you independently verify the destination.",
            title="Use caution",
        )
    elif report["risk_level"] == "Moderate":
        st.warning(
            "Some structural warning signs were found. Verify the domain through "
            "a trusted source before interacting with it.",
            title="Review this URL",
        )
    else:
        st.info(
            "Few of the checked warning signs were found. This does not establish "
            "that the website is safe.",
            title="No strong indicators found",
        )

    st.code(report["url"], language=None)
    st.caption(f"Host inspected: {report['hostname']}")

    feature_df = pd.DataFrame(report["feature_checks"])
    chart_df = feature_df.loc[:, ["name", "points"]].rename(
        columns={"name": "Signal", "points": "Risk points"}
    )
    st.echarts_chart(
        {
            "tooltip": {"trigger": "axis"},
            "grid": {"left": 145, "right": 20, "top": 12, "bottom": 24},
            "xAxis": {"type": "value", "min": 0, "max": 3, "interval": 1},
            "yAxis": {"type": "category", "inverse": True},
            "dataset": {"source": chart_df},
            "series": [
                {
                    "type": "bar",
                    "encode": {"x": "Risk points", "y": "Signal"},
                    "label": {"show": True, "position": "right"},
                }
            ],
        },
        height=360,
        alt="Risk points assigned to each URL structure check; higher bars indicate warning signs",
    )
    st.dataframe(
        feature_df.rename(
            columns={"name": "Feature", "finding": "Finding", "points": "Risk points"}
        ),
        hide_index=True,
        alt="URL structure checks and their risk-point contributions",
    )

    st.download_button(
        "Download analysis report (JSON)",
        data=json.dumps(report, indent=2),
        file_name="phishing-url-analysis.json",
        mime="application/json",
        icon=":material/download:",
    )

if st.session_state.get("analysis_history"):
    st.divider()
    st.subheader("Recent analyses")
    history_df = pd.DataFrame(st.session_state["analysis_history"])
    st.dataframe(
        history_df,
        hide_index=True,
        alt="Recent URL analyses in this browser session",
    )
    st.download_button(
        "Download analysis history (CSV)",
        data=history_df.to_csv(index=False),
        file_name="phishing-url-history.csv",
        mime="text/csv",
        icon=":material/download:",
    )

st.caption(
    "Educational heuristic only — not a machine-learning model, threat-intelligence "
    "lookup, or guarantee of safety. Never open a suspicious link just to test it."
)
