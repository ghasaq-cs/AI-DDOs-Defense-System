# 🛡️ AI-Powered DDoS Detection & Mitigation System

An intelligent, real-time DDoS detection and automatic mitigation system 
built using Machine Learning (Random Forest) and network packet analysis.

---

## 📌 Overview

This system monitors live network traffic, detects DDoS attacks in real-time 
using an AI model trained on the CICDDoS2019 dataset, and automatically blocks 
malicious IPs using iptables — with zero human intervention.

---

## ✨ Features

- ✅ Real-time packet capture using Scapy
- ✅ AI-based classification (Random Forest, 100% accuracy)
- ✅ Trained on CICDDoS2019 real-world dataset
- ✅ Automatic IP blocking via iptables
- ✅ Self-learning — retrains on new attack patterns every 10 minutes
- ✅ Live scoring system (Normal / Suspicious / Attack)
- ✅ Full event logging (firewall_events.log)

---

## 🧠 How It Works
```
Network Traffic → Scapy Capture → Feature Extraction → 
Random Forest Model → Attack Decision → iptables Block
```

---

## 🗂️ Project Structure
```
├── defense.py          # Main defense system (real-time detection + blocking)
├── collect_data.py     # Captures live traffic and saves features to CSV
├── train_model.py      # Trains the Random Forest model
├── model.pkl           # Trained AI model
├── new_attacks.csv     # Self-learning data collected from live attacks
├── firewall_events.log # Log of all blocked IPs
└── smart_project/
    ├── ai/             # AI training scripts and models
    ├── logs/           # Network traffic logs
    └── website/        # Dashboard interface
```

---

## ⚙️ Requirements

- Ubuntu Server 24.04
- Python 3.x
- Scapy
- Scikit-learn
- Pandas / NumPy / Joblib

Install dependencies:
```bash
pip install scapy scikit-learn pandas numpy joblib
```

---

## 🚀 How to Run

**1. Train the model:**
```bash
python3 train_model.py
```

**2. Start the defense system:**
```bash
sudo python3 defense.py
```

**3. Collect new attack data (optional):**
```bash
sudo python3 collect_data.py
```

---

## 📊 Dataset

- **CICDDoS2019** — Canadian Institute for Cybersecurity
- Friday WorkingHours Afternoon DDoS
- ~225,000 samples (BENIGN + DDoS)
- 78 network flow features

---

## 🧪 Test Environment

| Component | Details |
|-----------|---------|
| Attacker  | Kali Linux 2025.4 (VirtualBox) |
| Defender  | Ubuntu Server 24.04 (VirtualBox) |
| Tool      | hping3 SYN/ACK/UDP Flood |
| Network   | VirtualBox Host-Only Adapter |

---

## 📈 Results

| Metric    | Score  |
|-----------|--------|
| Accuracy  | 100%   |
| Precision | 1.00   |
| Recall    | 1.00   |
| F1-Score  | 1.00   |

---

## 👨‍💻 Author

**Ghasq** — Computer Engineering, Cybersecurity Track  
Final Year Graduation Project — 2026
