# 🔍 Insider Threat Scorer

Upload any user activity CSV and instantly score every user on a 0–100 risk scale using behavioural signals. Built with Streamlit + Plotly.

## Features
- **CSV upload** — works with any activity log that has username, action, timestamp, IP
- **Scoring engine** — 15+ weighted signals: log deletions, overseas logins, after-hours activity, data exfil, privilege escalation, and more
- **Ranked leaderboard** — podium view for top 3, full bar chart + sortable table for all users
- **Analytics** — risk distribution pie, department heatmap, signal scatter plots
- **User deep-dive** — hourly activity chart, action breakdown, signal-by-signal score breakdown, risky event timeline
- **Adjustable weights** — sidebar sliders to tune scoring for your environment
- **Download results** — export scored CSV for reporting

## Quick Start

```bash
git clone https://github.com/YOUR_USERNAME/insider-threat-scorer.git
cd insider-threat-scorer
pip install -r requirements.txt
# generate the sample data first
python generate_sample.py
streamlit run app.py
```

## Expected CSV Format

| Column | Required | Description |
|--------|----------|-------------|
| `timestamp` | ✅ | ISO datetime |
| `username` | ✅ | User identifier |
| `action` | ✅ | Activity type |
| `ip_address` | ✅ | Source IP |
| `department` | optional | For grouping |
| `role` | optional | Job title |
| `data_mb` | optional | MB transferred |
| `success` | optional | true/false |

## Risk Scoring

| Tier | Score | Action |
|------|-------|--------|
| 🔴 Critical | 80–100 | Immediate investigation |
| 🟠 High | 50–79 | Escalate within 24 hr |
| 🔵 Medium | 25–49 | Monitor weekly |
| 🟢 Low | 0–24 | Normal behaviour |

## SOC Dashboard Series
- ✅ SOC SLA Dashboard
- ✅ Threat Intelligence Map
- ✅ Insider Threat Scorer  ← you are here
- 🔜 MTTR / MTTD Tracker
- 🔜 CVE Vulnerability Scanner
- 🔜 Log Anomaly Detector

## License
MIT
