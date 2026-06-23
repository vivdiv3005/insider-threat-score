"""Generates sample_activity.csv for the Insider Threat Scorer demo."""
import csv, random, math
from datetime import datetime, timedelta

random.seed(99)

USERS = [
    {"name": "alice.chen",    "dept": "Engineering",  "role": "Senior Dev",       "risk_profile": "low"},
    {"name": "bob.martin",    "dept": "Finance",       "role": "Accountant",       "risk_profile": "medium"},
    {"name": "carol.white",   "dept": "HR",            "role": "HR Manager",       "risk_profile": "low"},
    {"name": "dave.jones",    "dept": "Engineering",   "role": "Junior Dev",       "risk_profile": "high"},     # plant
    {"name": "eve.nguyen",    "dept": "Sales",         "role": "Account Exec",     "risk_profile": "medium"},
    {"name": "frank.brown",   "dept": "IT",            "role": "SysAdmin",         "risk_profile": "medium"},
    {"name": "grace.taylor",  "dept": "Legal",         "role": "Counsel",          "risk_profile": "low"},
    {"name": "hank.wilson",   "dept": "Engineering",   "role": "DevOps",           "risk_profile": "critical"}, # plant
    {"name": "iris.lee",      "dept": "Finance",       "role": "CFO",              "risk_profile": "low"},
    {"name": "jack.kumar",    "dept": "Sales",         "role": "Sales Director",   "risk_profile": "medium"},
    {"name": "karen.scott",   "dept": "IT",            "role": "Security Analyst", "risk_profile": "low"},
    {"name": "liam.adams",    "dept": "Engineering",   "role": "Architect",        "risk_profile": "high"},     # plant
]

ACTIONS = {
    "low":      ["FILE_READ","DB_QUERY","EMAIL_SEND","LOGIN_SUCCESS","LOGOUT","TOKEN_REFRESH","FILE_WRITE"],
    "medium":   ["FILE_READ","DB_QUERY","EMAIL_SEND","LOGIN_SUCCESS","LOGOUT","FILE_DOWNLOAD","CONFIG_VIEW","POLICY_CHECK"],
    "high":     ["FILE_DOWNLOAD","DB_EXPORT","LOGIN_FAILED","AFTER_HOURS_LOGIN","LARGE_DOWNLOAD","USB_CONNECT","CONFIG_CHANGE"],
    "critical": ["FILE_DOWNLOAD","DB_EXPORT","LOGIN_FAILED","AFTER_HOURS_LOGIN","LARGE_DOWNLOAD","USB_CONNECT",
                 "LOG_DELETE","PRIV_ESCALATION","BULK_EMAIL","CONFIG_CHANGE","OVERSEAS_LOGIN"],
}

BASE = datetime(2026, 6, 1, 8, 0, 0)
rows = []
for u in USERS:
    n_events = {"low":40,"medium":60,"high":90,"critical":120}[u["risk_profile"]]
    for i in range(n_events):
        profile = u["risk_profile"]
        action  = random.choice(ACTIONS[profile])
        # timing
        if profile in ("high","critical") and random.random() < 0.4:
            hour = random.choice([0,1,2,3,22,23])
        else:
            hour = random.randint(8,18)
        ts = BASE + timedelta(days=random.randint(0,21), hours=hour,
                              minutes=random.randint(0,59), seconds=random.randint(0,59))
        # data size
        if "LARGE" in action or "EXPORT" in action or "BULK" in action:
            mb = random.randint(500, 8000)
        elif "DOWNLOAD" in action:
            mb = random.randint(50, 2000)
        else:
            mb = random.randint(0, 50)
        # ip
        if profile == "critical" and random.random() < 0.3:
            ip = f"{random.choice(['185.220','91.108','194.165'])}.{random.randint(1,255)}.{random.randint(1,255)}"
        else:
            ip = f"10.0.{random.randint(0,5)}.{random.randint(1,50)}"
        rows.append({
            "timestamp":    ts.strftime("%Y-%m-%d %H:%M:%S"),
            "username":     u["name"],
            "department":   u["dept"],
            "role":         u["role"],
            "action":       action,
            "resource":     f"/data/{u['dept'].lower()}/doc_{random.randint(1000,9999)}.{'xlsx' if 'FINANCE' in u['dept'].upper() else 'pdf'}",
            "ip_address":   ip,
            "data_mb":      mb,
            "success":      "false" if "FAILED" in action else "true",
        })

random.shuffle(rows)
rows.sort(key=lambda r: r["timestamp"])

with open("/home/claude/insider-threat-scorer/sample_activity.csv","w",newline="") as f:
    w = csv.DictWriter(f, fieldnames=rows[0].keys())
    w.writeheader()
    w.writerows(rows)
print(f"Generated {len(rows)} rows for {len(USERS)} users")
