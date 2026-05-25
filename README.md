# IoT Camera Threat Detection System

A **network-based Intrusion Detection System (IDS)** for RTSP IP cameras. Detects six categories of real-world attacks against camera infrastructure, with structured JSON logging, a real-time SOC dashboard, and automated incident report generation.

> Built during internship at **Aneka Labs Private Limited**, Pune.

---

## 🔍 What It Does

Monitors RTSP camera network traffic and detects the following attack patterns via a **6-rule detection engine**:

| Rule | Attack Type | Description |
|---|---|---|
| 1 | **Brute-Force** | Repeated failed authentication attempts |
| 2 | **Credential Stuffing** | High-volume login attempts from multiple IPs |
| 3 | **Path Enumeration** | Scanning for known camera API endpoints |
| 4 | **Connection Flood** | Abnormal volume of simultaneous connections |
| 5 | **Unauthorized Stream Access** | Access to streams without valid credentials |
| 6 | **Replay Attacks** | Retransmission of captured authentication packets |

---

## 🖥️ SOC Dashboard

The real-time dashboard replicates core SOC analyst workflows:

- **Live alert feed** — triggers with rule name, source IP, severity, and timestamp
- **Alert triage** — severity-based classification (Low / Medium / High / Critical)
- **Log ingestion view** — structured JSON event stream
- **Incident report generation** — auto-generates downloadable reports per detection event

---

## 🛠️ Tech Stack

| Layer | Tools |
|---|---|
| Backend | Python, Flask |
| Network Layer | Socket Programming, RTSP Protocol |
| Logging | Structured JSON |
| Dashboard | HTML/CSS, JavaScript |
| Detection Engine | Custom 6-rule engine |

---

## 🚀 Getting Started

```bash
git clone https://github.com/Sidd-28/iot-camera-threat-detection
cd iot-camera-threat-detection
pip install -r requirements.txt
python app.py
```

Configure your target camera network in `config.py`, then open `http://localhost:5000` for the SOC dashboard.

---

## 📁 Project Structure

```
iot-camera-threat-detection/
├── app.py                  # Flask app + dashboard
├── config.py               # Camera network configuration
├── engine/
│   └── detection.py        # 6-rule detection engine
├── network/
│   └── monitor.py          # RTSP traffic monitor (socket)
├── logger/
│   └── json_logger.py      # Structured JSON logging
├── templates/
│   └── dashboard.html      # SOC dashboard UI
└── reports/                # Auto-generated incident reports
```

---

## 📌 Key Capabilities

- Passive network monitoring — no camera firmware modification required
- Real-time detection with sub-second alert latency
- JSON log schema compatible with external SIEM ingestion
- Automated incident documentation for audit trails
