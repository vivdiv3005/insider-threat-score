import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime
import math, io, pathlib

st.set_page_config(
    page_title="Insider Threat Scorer",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
<style>
.risk-badge { display:inline-block; padding:2px 12px; border-radius:999px; font-size:12px; font-weight:600; }
.r-critical { background:#FCEBEB; color:#791F1F; border:1px solid #F09595; }
.r-high     { background:#FAEEDA; color:#633806; border:1px solid #EF9F27; }
.r-medium   { background:#E6F1FB; color:#0C447C; border:1px solid #85B7EB; }
.r-low      { background:#EAF3DE; color:#27500A; border:1px solid #97C459; }
.podium-1   { background:#FAEEDA; border:1px solid #EF9F27; border-radius:12px; padding:1rem; text-align:center; }
.podium-2   { background:#FCEBEB; border:1px solid #F09595; border-radius:12px; padding:1rem; text-align:center; }
.podium-3   { background:#E6F1FB; border:1px solid #85B7EB; border-radius:12px; padding:1rem; text-align:center; }
.signal-row { display:flex; justify-content:space-between; align-items:center; padding:5px 0; border-bottom:0.5px solid #eee; font-size:13px; }
</style>
""", unsafe_allow_html=True)

# ─────────────────────────────────────────────
# SCORING ENGINE
# ─────────────────────────────────────────────
SIGNAL_WEIGHTS = {
    # Action-based signals
    "LOG_DELETE":        30,
    "PRIV_ESCALATION":   25,
    "OVERSEAS_LOGIN":    20,
    "BULK_EMAIL":        18,
    "USB_CONNECT":       15,
    "DB_EXPORT":         15,
    "LARGE_DOWNLOAD":    12,
    "CONFIG_CHANGE":     10,
    "AFTER_HOURS_LOGIN": 8,
    "LOGIN_FAILED":      5,
    "FILE_DOWNLOAD":     3,
    # Behavioural signals (computed)
    "after_hours_ratio": 20,   # per 10% above threshold
    "failed_login_rate": 15,   # per failed login (capped)
    "large_data_volume": 10,   # per GB over 1GB
    "overseas_ip":       20,   # per foreign IP event
    "log_deletion":      30,   # per deletion event
}

RISK_TIERS = [
    (80,  "CRITICAL", "#E24B4A"),
    (50,  "HIGH",     "#EF9F27"),
    (25,  "MEDIUM",   "#378ADD"),
    (0,   "LOW",      "#639922"),
]

HIGH_RISK_ACTIONS = {
    "LOG_DELETE","PRIV_ESCALATION","OVERSEAS_LOGIN","BULK_EMAIL",
    "USB_CONNECT","DB_EXPORT","LARGE_DOWNLOAD","AFTER_HOURS_LOGIN","LOGIN_FAILED"
}

PRIVATE_PREFIXES = ("10.","192.168.","172.16.","172.17.","172.18.","172.19.",
                    "172.20.","172.21.","172.22.","172.23.","172.24.","172.25.",
                    "172.26.","172.27.","172.28.","172.29.","172.30.","172.31.","127.")

def is_private(ip: str) -> bool:
    return any(str(ip).startswith(p) for p in PRIVATE_PREFIXES)

def score_users(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df["hour"]      = df["timestamp"].dt.hour
    df["after_hours"] = df["hour"].apply(lambda h: h < 8 or h >= 18)
    df["is_overseas"] = df["ip_address"].apply(lambda ip: not is_private(str(ip)))
    df["data_mb"]   = pd.to_numeric(df.get("data_mb", 0), errors="coerce").fillna(0)
    df["success"]   = df.get("success", "true").astype(str).str.lower()

    records = []
    for user, grp in df.groupby("username"):
        total     = len(grp)
        score     = 0
        signals   = {}

        # Action-based scoring
        for action, weight in SIGNAL_WEIGHTS.items():
            if action in HIGH_RISK_ACTIONS:
                count = (grp["action"] == action).sum()
                if count:
                    pts = min(count * weight, weight * 5)  # cap at 5x
                    score += pts
                    signals[action] = {"count": int(count), "points": int(pts)}

        # Behavioural: after-hours ratio
        ah_ratio = grp["after_hours"].mean()
        if ah_ratio > 0.2:
            pts = int(((ah_ratio - 0.2) / 0.1) * SIGNAL_WEIGHTS["after_hours_ratio"])
            pts = min(pts, 40)
            score += pts
            signals["after_hours_pct"] = {"count": f"{ah_ratio:.0%}", "points": pts}

        # Behavioural: failed login rate
        fails = (grp["success"] == "false").sum()
        if fails:
            pts = min(int(fails * SIGNAL_WEIGHTS["failed_login_rate"]), 45)
            score += pts
            signals["failed_logins"] = {"count": int(fails), "points": pts}

        # Behavioural: data volume
        total_gb = grp["data_mb"].sum() / 1024
        if total_gb > 1:
            pts = min(int((total_gb - 1) * SIGNAL_WEIGHTS["large_data_volume"]), 50)
            score += pts
            signals["data_volume_gb"] = {"count": f"{total_gb:.1f} GB", "points": pts}

        # Behavioural: overseas IPs
        overseas = grp["is_overseas"].sum()
        if overseas:
            pts = min(int(overseas * SIGNAL_WEIGHTS["overseas_ip"]), 60)
            score += pts
            signals["overseas_events"] = {"count": int(overseas), "points": pts}

        # Normalise to 0-100
        score = min(int(score), 100)

        # Risk tier
        tier, color = "LOW", "#639922"
        for threshold, label, col in RISK_TIERS:
            if score >= threshold:
                tier, color = label, col
                break

        dept = grp["department"].iloc[0] if "department" in grp.columns else "Unknown"
        role = grp["role"].iloc[0]        if "role"       in grp.columns else "Unknown"

        records.append({
            "username":    user,
            "department":  dept,
            "role":        role,
            "risk_score":  score,
            "risk_tier":   tier,
            "color":       color,
            "total_events":total,
            "after_hours": int(grp["after_hours"].sum()),
            "failed_logins": int(fails),
            "data_gb":     round(total_gb, 2),
            "overseas_events": int(overseas),
            "signals":     signals,
        })

    return pd.DataFrame(records).sort_values("risk_score", ascending=False).reset_index(drop=True)


# ─────────────────────────────────────────────
# SIDEBAR
# ─────────────────────────────────────────────
st.sidebar.title("🔍 Insider Threat Scorer")
st.sidebar.caption("Upload user activity CSV or use built-in sample")

sample_path = pathlib.Path(__file__).parent / "sample_activity.csv"
upload = st.sidebar.file_uploader("Upload activity CSV", type=["csv"])

if "df_raw" not in st.session_state:
    st.session_state.df_raw    = pd.read_csv(sample_path)
    st.session_state.src_label = "sample_activity.csv (built-in)"

if upload:
    st.session_state.df_raw    = pd.read_csv(upload)
    st.session_state.src_label = upload.name
elif st.sidebar.button("Use sample CSV"):
    st.session_state.df_raw    = pd.read_csv(sample_path)
    st.session_state.src_label = "sample_activity.csv (built-in)"

st.sidebar.divider()
st.sidebar.subheader("Filters")
tier_filter = st.sidebar.multiselect(
    "Risk tier", ["CRITICAL","HIGH","MEDIUM","LOW"],
    default=["CRITICAL","HIGH","MEDIUM","LOW"]
)
dept_options = sorted(st.session_state.df_raw["department"].dropna().unique().tolist()) \
               if "department" in st.session_state.df_raw.columns else []
dept_filter  = st.sidebar.multiselect("Department", dept_options, default=dept_options)

st.sidebar.divider()
st.sidebar.subheader("Scoring weights")
w_ah  = st.sidebar.slider("After-hours activity",  0, 50, 20)
w_oh  = st.sidebar.slider("Overseas IP events",     0, 50, 20)
w_ld  = st.sidebar.slider("Log deletion",           0, 50, 30)
w_dv  = st.sidebar.slider("Data volume (per GB)",   0, 30, 10)

SIGNAL_WEIGHTS["after_hours_ratio"] = w_ah
SIGNAL_WEIGHTS["overseas_ip"]       = w_oh
SIGNAL_WEIGHTS["log_deletion"]      = w_ld
SIGNAL_WEIGHTS["large_data_volume"] = w_dv

# ─────────────────────────────────────────────
# COMPUTE
# ─────────────────────────────────────────────
df_raw    = st.session_state.df_raw.copy()
df_scores = score_users(df_raw)
df_view   = df_scores[
    df_scores["risk_tier"].isin(tier_filter) &
    (df_scores["department"].isin(dept_filter) if dept_filter else True)
]

# ─────────────────────────────────────────────
# HEADER
# ─────────────────────────────────────────────
st.title("🔍 Insider Threat Scorer")
st.caption(f"Source: {st.session_state.src_label} · {len(df_raw):,} events · {df_scores['username'].nunique()} users analysed")

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Users analysed",   df_scores["username"].nunique())
c2.metric("Critical risk",    len(df_scores[df_scores["risk_tier"]=="CRITICAL"]))
c3.metric("High risk",        len(df_scores[df_scores["risk_tier"]=="HIGH"]))
c4.metric("Total events",     f"{len(df_raw):,}")
c5.metric("Overseas events",  int(df_scores["overseas_events"].sum()))

st.divider()

tab1, tab2, tab3, tab4 = st.tabs(["🏆 Leaderboard", "📊 Analytics", "🔬 User Deep-Dive", "📋 Raw Signals"])

# ─────────────────────────────────────────────
# TAB 1 — LEADERBOARD
# ─────────────────────────────────────────────
with tab1:
    top3 = df_scores.head(3)

    # Podium
    if len(top3) >= 3:
        p1, p2, p3 = st.columns(3)
        for col, i, cls, medal in [(p1,0,"podium-2","🔴"), (p2,1,"podium-1","🟠"), (p3,2,"podium-3","🔵")]:
            row = top3.iloc[i]
            tier_cls = f"r-{row['risk_tier'].lower()}"
            col.markdown(f"""
            <div class="{cls}">
              <div style="font-size:28px;">{medal}</div>
              <div style="font-size:16px; font-weight:500; margin:4px 0;">{row['username']}</div>
              <div style="font-size:12px; color:#666;">{row['department']} · {row['role']}</div>
              <div style="font-size:32px; font-weight:700; margin:8px 0; color:{row['color']};">{row['risk_score']}</div>
              <span class="risk-badge {tier_cls}">{row['risk_tier']}</span>
            </div>""", unsafe_allow_html=True)
        st.markdown("<br>", unsafe_allow_html=True)

    # Full ranked table
    st.subheader("All users ranked by risk score")

    def tier_badge(tier):
        cls = {"CRITICAL":"r-critical","HIGH":"r-high","MEDIUM":"r-medium","LOW":"r-low"}.get(tier,"r-low")
        return f'<span class="risk-badge {cls}">{tier}</span>'

    # Horizontal bar chart leaderboard
    fig_lb = go.Figure()
    df_lb  = df_view.sort_values("risk_score")
    fig_lb.add_trace(go.Bar(
        x=df_lb["risk_score"],
        y=df_lb["username"],
        orientation="h",
        marker_color=df_lb["color"],
        text=df_lb["risk_score"],
        textposition="outside",
        customdata=df_lb[["risk_tier","department","role"]].values,
        hovertemplate="<b>%{y}</b><br>Score: %{x}<br>Tier: %{customdata[0]}<br>Dept: %{customdata[1]}<extra></extra>",
    ))
    fig_lb.add_vline(x=80, line_dash="dot", line_color="#E24B4A", annotation_text="Critical",  annotation_position="top right", annotation_font_color="#E24B4A")
    fig_lb.add_vline(x=50, line_dash="dot", line_color="#EF9F27", annotation_text="High",      annotation_position="top right", annotation_font_color="#EF9F27")
    fig_lb.add_vline(x=25, line_dash="dot", line_color="#378ADD", annotation_text="Medium",    annotation_position="top right", annotation_font_color="#378ADD")
    fig_lb.update_layout(
        xaxis=dict(range=[0,115], title="Risk score (0–100)", showgrid=True, gridcolor="#F1EFE8"),
        yaxis=dict(title=""),
        plot_bgcolor="white", paper_bgcolor="white",
        margin=dict(t=10, b=10, l=10, r=60),
        height=max(300, len(df_lb) * 36 + 60),
    )
    st.plotly_chart(fig_lb, use_container_width=True)

    # Styled dataframe
    display_cols = ["username","department","role","risk_score","risk_tier",
                    "total_events","after_hours","failed_logins","data_gb","overseas_events"]
    df_display = df_view[display_cols].copy()

    def color_tier(val):
        return {
            "CRITICAL": "background-color:#FCEBEB; color:#791F1F; font-weight:600",
            "HIGH":     "background-color:#FAEEDA; color:#633806; font-weight:600",
            "MEDIUM":   "background-color:#E6F1FB; color:#0C447C; font-weight:600",
            "LOW":      "background-color:#EAF3DE; color:#27500A; font-weight:600",
        }.get(val, "")

    def color_score(val):
        if val >= 80: return "color:#791F1F; font-weight:700"
        if val >= 50: return "color:#633806; font-weight:600"
        if val >= 25: return "color:#0C447C; font-weight:500"
        return "color:#27500A"

    try:
        styled = df_display.style \
            .map(color_tier,   subset=["risk_tier"]) \
            .map(color_score,  subset=["risk_score"])
    except AttributeError:
        styled = df_display.style \
            .applymap(color_tier,   subset=["risk_tier"]) \
            .applymap(color_score,  subset=["risk_score"])

    st.dataframe(styled, use_container_width=True, hide_index=True,
        column_config={
            "username":       st.column_config.TextColumn("User"),
            "department":     st.column_config.TextColumn("Department"),
            "role":           st.column_config.TextColumn("Role"),
            "risk_score":     st.column_config.NumberColumn("Score", format="%d"),
            "risk_tier":      st.column_config.TextColumn("Tier"),
            "total_events":   st.column_config.NumberColumn("Events"),
            "after_hours":    st.column_config.NumberColumn("After-hours"),
            "failed_logins":  st.column_config.NumberColumn("Failed logins"),
            "data_gb":        st.column_config.NumberColumn("Data (GB)", format="%.2f"),
            "overseas_events":st.column_config.NumberColumn("Overseas"),
        })

    # Download button
    csv_out = df_display.to_csv(index=False).encode()
    st.download_button("Download scored results CSV", csv_out, "scored_users.csv", "text/csv")

# ─────────────────────────────────────────────
# TAB 2 — ANALYTICS
# ─────────────────────────────────────────────
with tab2:
    col_a, col_b = st.columns(2)

    with col_a:
        st.subheader("Risk distribution")
        tier_counts = df_scores["risk_tier"].value_counts().reindex(
            ["CRITICAL","HIGH","MEDIUM","LOW"]).dropna()
        tier_colors = {"CRITICAL":"#E24B4A","HIGH":"#EF9F27","MEDIUM":"#378ADD","LOW":"#639922"}
        fig_pie = px.pie(
            values=tier_counts.values, names=tier_counts.index,
            color=tier_counts.index, color_discrete_map=tier_colors, hole=0.45,
        )
        fig_pie.update_layout(paper_bgcolor="white", margin=dict(t=10,b=10,l=0,r=0), height=280)
        fig_pie.update_traces(textinfo="percent+label")
        st.plotly_chart(fig_pie, use_container_width=True)

    with col_b:
        st.subheader("Risk score by department")
        dept_avg = df_scores.groupby("department")["risk_score"].mean().sort_values(ascending=False)
        fig_dept = px.bar(
            x=dept_avg.index, y=dept_avg.values,
            color=dept_avg.values,
            color_continuous_scale=[[0,"#639922"],[0.25,"#378ADD"],[0.5,"#EF9F27"],[1,"#E24B4A"]],
            labels={"x":"Department","y":"Average risk score"},
        )
        fig_dept.update_layout(
            plot_bgcolor="white", paper_bgcolor="white",
            coloraxis_showscale=False,
            margin=dict(t=10,b=10,l=0,r=0), height=280,
        )
        st.plotly_chart(fig_dept, use_container_width=True)

    st.subheader("Signal heatmap — what's driving each user's score")
    signal_cols = ["after_hours","failed_logins","data_gb","overseas_events"]
    heat_df = df_scores.set_index("username")[signal_cols].copy()
    heat_norm = (heat_df - heat_df.min()) / (heat_df.max() - heat_df.min() + 1e-9)
    fig_heat = px.imshow(
        heat_norm.T,
        color_continuous_scale=[[0,"#EAF3DE"],[0.5,"#FAEEDA"],[1,"#FCEBEB"]],
        aspect="auto",
        labels=dict(x="User", y="Signal", color="Intensity"),
        x=heat_norm.index.tolist(),
        y=["After-hours events","Failed logins","Data volume (GB)","Overseas events"],
    )
    fig_heat.update_layout(
        paper_bgcolor="white", plot_bgcolor="white",
        margin=dict(t=10,b=10,l=140,r=10), height=240,
        coloraxis_showscale=False,
    )
    st.plotly_chart(fig_heat, use_container_width=True)

    col_c, col_d = st.columns(2)
    with col_c:
        st.subheader("After-hours vs risk score")
        fig_sc = px.scatter(
            df_scores, x="after_hours", y="risk_score",
            color="risk_tier", color_discrete_map=tier_colors,
            size="data_gb", size_max=30,
            hover_data=["username","department"],
            labels={"after_hours":"After-hours events","risk_score":"Risk score"},
        )
        fig_sc.update_layout(plot_bgcolor="white", paper_bgcolor="white",
                             margin=dict(t=10,b=10,l=0,r=0), height=280)
        st.plotly_chart(fig_sc, use_container_width=True)

    with col_d:
        st.subheader("Data volume vs overseas events")
        fig_sc2 = px.scatter(
            df_scores, x="overseas_events", y="data_gb",
            color="risk_tier", color_discrete_map=tier_colors,
            hover_data=["username","department","risk_score"],
            labels={"overseas_events":"Overseas events","data_gb":"Data (GB)"},
        )
        fig_sc2.update_layout(plot_bgcolor="white", paper_bgcolor="white",
                              margin=dict(t=10,b=10,l=0,r=0), height=280)
        st.plotly_chart(fig_sc2, use_container_width=True)

# ─────────────────────────────────────────────
# TAB 3 — USER DEEP-DIVE
# ─────────────────────────────────────────────
with tab3:
    user_list = df_scores["username"].tolist()
    selected  = st.selectbox("Select user to investigate", user_list,
                             format_func=lambda u: f"{u}  —  score {df_scores.loc[df_scores['username']==u,'risk_score'].iloc[0]}")

    row = df_scores[df_scores["username"] == selected].iloc[0]
    u_events = df_raw[df_raw["username"] == selected].copy()
    u_events["timestamp"] = pd.to_datetime(u_events["timestamp"], errors="coerce")
    u_events["hour"] = u_events["timestamp"].dt.hour

    tier_cls = {"CRITICAL":"r-critical","HIGH":"r-high","MEDIUM":"r-medium","LOW":"r-low"}[row["risk_tier"]]

    st.markdown(f"""
    <div style="background:var(--background-color,#fff); border:0.5px solid #ddd; border-radius:12px; padding:1.25rem; margin-bottom:1rem;">
      <div style="display:flex; align-items:center; gap:16px; flex-wrap:wrap;">
        <div style="width:52px;height:52px;border-radius:50%;background:#EEEDFE;display:flex;align-items:center;justify-content:center;font-size:18px;font-weight:600;color:#3C3489;">
          {"".join(p[0].upper() for p in selected.split(".")[:2])}
        </div>
        <div>
          <div style="font-size:18px;font-weight:500;">{selected}</div>
          <div style="font-size:13px;color:#666;">{row['department']} · {row['role']}</div>
        </div>
        <div style="margin-left:auto;text-align:center;">
          <div style="font-size:42px;font-weight:700;color:{row['color']};">{row['risk_score']}</div>
          <span class="risk-badge {tier_cls}">{row['risk_tier']}</span>
        </div>
      </div>
    </div>""", unsafe_allow_html=True)

    m1,m2,m3,m4 = st.columns(4)
    m1.metric("Total events",     row["total_events"])
    m2.metric("After-hours",      row["after_hours"])
    m3.metric("Failed logins",    row["failed_logins"])
    m4.metric("Data transferred", f"{row['data_gb']} GB")

    col_x, col_y = st.columns(2)
    with col_x:
        st.subheader("Activity by hour")
        hour_counts = u_events["hour"].value_counts().sort_index().reindex(range(24), fill_value=0)
        colors_h = ["#E24B4A" if (h<8 or h>=18) else "#378ADD" for h in range(24)]
        fig_h = go.Figure(go.Bar(x=list(range(24)), y=hour_counts.values, marker_color=colors_h))
        fig_h.add_vrect(x0=-0.5, x1=7.5,  fillcolor="#FCEBEB", opacity=0.15, line_width=0)
        fig_h.add_vrect(x0=17.5, x1=23.5, fillcolor="#FCEBEB", opacity=0.15, line_width=0)
        fig_h.update_layout(
            xaxis=dict(title="Hour of day", tickvals=list(range(0,24,2))),
            yaxis=dict(title="Events"),
            plot_bgcolor="white", paper_bgcolor="white",
            margin=dict(t=10,b=10,l=0,r=0), height=240,
            annotations=[dict(x=3.5, y=hour_counts.max()*1.05, text="⚠ After hours",
                              showarrow=False, font=dict(color="#A32D2D",size=11))]
        )
        st.plotly_chart(fig_h, use_container_width=True)

    with col_y:
        st.subheader("Actions breakdown")
        action_counts = u_events["action"].value_counts()
        action_colors = ["#E24B4A" if a in HIGH_RISK_ACTIONS else "#639922" for a in action_counts.index]
        fig_a = go.Figure(go.Bar(
            x=action_counts.values, y=action_counts.index,
            orientation="h", marker_color=action_colors,
            text=action_counts.values, textposition="outside",
        ))
        fig_a.update_layout(
            plot_bgcolor="white", paper_bgcolor="white",
            xaxis=dict(title="Count"),
            margin=dict(t=10,b=10,l=0,r=40), height=240,
        )
        st.plotly_chart(fig_a, use_container_width=True)

    # Signal breakdown
    st.subheader("Risk signal breakdown")
    signals = row["signals"]
    if signals:
        sig_df = pd.DataFrame([
            {"Signal": k, "Count / Value": str(v["count"]), "Points": v["points"]}
            for k, v in sorted(signals.items(), key=lambda x: -x[1]["points"])
        ])
        def color_pts(val):
            if val >= 20: return "color:#791F1F; font-weight:700"
            if val >= 10: return "color:#633806; font-weight:600"
            return "color:#0C447C"
        try:
            sig_styled = sig_df.style.map(color_pts, subset=["Points"])
        except AttributeError:
            sig_styled = sig_df.style.applymap(color_pts, subset=["Points"])
        st.dataframe(sig_styled,
                     use_container_width=True, hide_index=True)
    else:
        st.success("No risk signals detected for this user.")

    # Timeline
    st.subheader("Recent activity timeline")
    risky = u_events[u_events["action"].isin(HIGH_RISK_ACTIONS)].sort_values("timestamp", ascending=False).head(20)
    if risky.empty:
        st.info("No high-risk actions in the activity log.")
    else:
        show_cols = [c for c in ["timestamp","action","resource","ip_address","data_mb","success"] if c in risky.columns]
        st.dataframe(risky[show_cols].reset_index(drop=True), use_container_width=True, hide_index=True)

# ─────────────────────────────────────────────
# TAB 4 — RAW SIGNALS
# ─────────────────────────────────────────────
with tab4:
    st.subheader("Scoring engine — signal weights")
    weights_df = pd.DataFrame([
        {"Signal": k, "Points per event": v, "Category": "Action" if k.upper()==k else "Behavioural"}
        for k, v in SIGNAL_WEIGHTS.items()
    ]).sort_values("Points per event", ascending=False)
    st.dataframe(weights_df, use_container_width=True, hide_index=True)

    st.subheader("Risk tier thresholds")
    st.markdown("""
| Tier | Score range | Meaning |
|------|-------------|---------|
| 🔴 Critical | 80–100 | Immediate investigation required |
| 🟠 High     | 50–79  | Escalate to security team within 24 hr |
| 🔵 Medium   | 25–49  | Monitor and review weekly |
| 🟢 Low      | 0–24   | Normal behaviour, no action needed |
""")
    st.subheader("Expected CSV columns")
    st.markdown("""
| Column | Required | Description |
|--------|----------|-------------|
| `timestamp` | ✅ | ISO datetime e.g. `2026-06-22 03:14:00` |
| `username` | ✅ | User identifier |
| `action` | ✅ | Activity type (see signal weights above) |
| `ip_address` | ✅ | Source IP — private IPs excluded from overseas scoring |
| `department` | optional | Used for grouping and department analytics |
| `role` | optional | User role / job title |
| `data_mb` | optional | Data transferred in MB |
| `success` | optional | `true` / `false` — used for failed login scoring |
| `resource` | optional | File/resource path accessed |
""")

    with st.expander("Preview raw activity data"):
        st.dataframe(df_raw.head(50), use_container_width=True, hide_index=True)

st.divider()
st.caption("Insider Threat Scorer · Built with Streamlit · Part of the SOC Dashboard Series")

HIGH_RISK_ACTIONS = {
    "LOG_DELETE","PRIV_ESCALATION","OVERSEAS_LOGIN","BULK_EMAIL",
    "USB_CONNECT","DB_EXPORT","LARGE_DOWNLOAD","AFTER_HOURS_LOGIN","LOGIN_FAILED"
}
