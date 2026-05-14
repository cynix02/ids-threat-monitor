# ⬡ IDS Threat Monitor

> A real-time Network Intrusion Detection System combining rule-based detection, behavioural analysis, and a trained ML model — with a live cybersecurity dashboard.

![Python](https://img.shields.io/badge/Python-3.12-blue?style=flat-square&logo=python)
![TensorFlow](https://img.shields.io/badge/TensorFlow-2.15-orange?style=flat-square&logo=tensorflow)
![Suricata](https://img.shields.io/badge/Suricata-7.0-red?style=flat-square)
![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit-ff4b4b?style=flat-square&logo=streamlit)
![PostgreSQL](https://img.shields.io/badge/Database-PostgreSQL-336791?style=flat-square&logo=postgresql)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)

---

## 🛡 Overview

This project is a fully functional IDS stack built as a Licence PFE in Network Security. It monitors live network traffic via Suricata, analyzes events through three detection layers, stores alerts in PostgreSQL, and visualizes everything in a real-time dashboard.

```
Network Traffic
      │
      ▼
 [ Suricata ]  ──── eve.json ────▶  [ Detector ]
                                         │
                          ┌──────────────┼──────────────┐
                          ▼              ▼              ▼
                    Rule-Based     Behavioural        ML Model
                    (SQLi/XSS/     (Rate/Scan         (CICIDS2017
                      LFI/...)      Detection)         trained)
                          │              │              │
                          └──────────────┴──────────────┘
                                         │
                                         ▼
                                  [ PostgreSQL ]
                                         │
                                         ▼
                              [ Streamlit Dashboard ]
                                         │
                                         ▼
                               [ Twilio SMS Alert ]
```

---

## ✨ Features

- **3-layer detection** — rules → behaviour → ML model
- **Trained on CICIDS2017** — industry-standard intrusion detection dataset
- **Real-time Suricata integration** — reads live `eve.json` feed
- **Live dashboard** — dark purple cybersecurity UI with 5 charts, live threat feed, and light/dark mode toggle
- **SMS alerting** — Twilio notifications for high-score and zero-day events
- **Alert management** — mitigate alerts directly from the dashboard
- **Zero-day detection** — ML confidence scoring with configurable thresholds
- **Behavioural analysis** — per-IP rate and scanning detection with TTL eviction

---

## 🖥 Dashboard Preview

| Dark Mode | Light Mode |
|---|---|
| Cyber-ops terminal aesthetic | Clean purple/lavender theme |
| Orbitron + Share Tech Mono fonts | Same fonts, inverted palette |

**Charts included:**
- Attack type distribution (donut)
- Attack timeline — last 2 hours (area)
- Alerts per hour (stacked bar)
- Top source IPs (horizontal bar)
- Confidence score distribution (violin)

---

## 🗂 Project Structure

```
ids-threat-monitor/
├── src/
│   ├── train.py          # ML training pipeline (CICIDS2017)
│   ├── detector.py       # Real-time detection engine
│   └── dashboard.py      # Streamlit monitoring UI
├── .env.example          # Environment variable template
├── requirements.txt      # Python dependencies
└── README.md
```

---

## ⚙️ Installation

### 1. Clone the repo
```bash
git clone https://github.com/cynix02/ids-threat-monitor.git
cd ids-threat-monitor
```

### 2. Create a virtual environment
```bash
python3 -m venv env
source env/bin/activate
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

### 4. Set up environment variables
```bash
cp .env.example .env
nano .env   # fill in your DB credentials, Twilio keys, dashboard password
```

### 5. Set up PostgreSQL
```bash
sudo apt install postgresql -y
sudo -u postgres createdb ids_db
sudo -u postgres createuser your_user
```

### 6. Install and start Suricata
```bash
sudo apt install suricata -y
sudo suricata -c /etc/suricata/suricata.yaml -i lo -D
```

### 7. Train the model
```bash
cd src
python3 train.py
# Produces: ids_model.keras, scaler.pkl, features.pkl
```

---

## 🚀 Running

**Terminal 1 — Detection engine:**
```bash
cd src
python3 detector.py
```

**Terminal 2 — Dashboard:**
```bash
cd src
streamlit run dashboard.py
# Open http://localhost:8501
```

---

## 🧪 Testing Detection

With Apache running (`sudo systemctl start apache2`), fire test attacks:

```bash
# SQL Injection
curl "http://localhost/?id=1+UNION+SELECT+username,password+FROM+users--"

# XSS
curl "http://localhost/?q=<script>alert('xss')</script>"

# LFI
curl "http://localhost/../../etc/passwd"

# Behavioural anomaly (rate-based)
for i in {1..150}; do curl -s "http://localhost/login?user=admin&pass=test$i"; done
```

---

## 🔧 Configuration

All configuration is via environment variables in `.env`:

| Variable | Description | Default |
|---|---|---|
| `DB_HOST` | PostgreSQL host | `localhost` |
| `DB_NAME` | Database name | `ids_db` |
| `DB_USER` | Database user | — |
| `DB_PASS` | Database password | — |
| `TWILIO_ACCOUNT_SID` | Twilio SID | — |
| `TWILIO_AUTH_TOKEN` | Twilio token | — |
| `TWILIO_FROM_NUMBER` | SMS sender | — |
| `TWILIO_TO_NUMBER` | SMS recipient | — |
| `DASHBOARD_USER` | Dashboard login | `admin` |
| `DASHBOARD_PASS` | Dashboard password | — |
| `DETECTION_THRESHOLD` | Min score to alert | `0.25` |
| `ZERO_DAY_THRESHOLD` | Zero-day score cutoff | `0.5` |
| `SMS_COOLDOWN_SEC` | Min seconds between SMS per IP | `300` |

---

## 🤖 ML Model

- **Dataset:** CICIDS2017 (Canadian Institute for Cybersecurity)
- **Architecture:** Dense neural network (128→64→32→1) with BatchNormalization and Dropout
- **Training:** Early stopping on AUC, class weight balancing for imbalanced data
- **Features:** 39 flow-level features extractable from Suricata eve.json
- **Output:** Binary classification (BENIGN=0 / ATTACK=1) with confidence score

---

## 📊 Detection Layers

| Layer | Method | Detects |
|---|---|---|
| Rule-based | Regex pattern matching | SQLi, XSS, LFI, Privilege escalation, Zero-day indicators |
| Behavioural | Per-IP rate & endpoint analysis (TTL cache) | Port scans, Brute force, DDoS |
| ML Model | Neural network on flow features | Unknown attack patterns, Anomalies |

---

## 🔮 Roadmap

- [ ] Docker Compose setup (one-command deploy)
- [ ] MITRE ATT&CK technique tagging
- [ ] GeoIP enrichment on source IPs
- [ ] PDF report export
- [ ] Auto-blocking via iptables on high-confidence detections
- [ ] Multi-user RBAC dashboard

---

## 👤 Author

**Ahmed Yassine Mhetli**
- GitHub: [@cynix02](https://github.com/cynix02)
- Email: ahmedyassine.mhetli@esprit.tn
- Project: Licence PFE — Network Security, ESPRIT

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.
