import joblib
import numpy as np
import os
import time
import statistics
import warnings
import csv
import threading
from collections import defaultdict
from scapy.all import sniff, IP, TCP, UDP
from sklearn.ensemble import RandomForestClassifier

warnings.filterwarnings('ignore')

# ============================================================
# CONFIGURATION
# ============================================================
MODEL_PATH     = '/home/ghasq/model.pkl'
NEW_DATA_FILE  = '/home/ghasq/new_attacks.csv'
IFACE          = 'enp0s3'
WINDOW         = 2.0
BLOCK_THRESHOLD      = 40
SUSPICIOUS_THRESHOLD = 40
RETRAIN_INTERVAL     = 600  # 10 minutes

RED    = '\033[91m'
YELLOW = '\033[93m'
GREEN  = '\033[92m'
CYAN   = '\033[96m'
RESET  = '\033[0m'
BOLD   = '\033[1m'

# ============================================================
# LOAD MODEL
# ============================================================
try:
    model = joblib.load(MODEL_PATH)
    print(f"{GREEN}[SYSTEM] AI Model loaded successfully.{RESET}")
except:
    print(f"{RED}[ERROR] Model not found at {MODEL_PATH}{RESET}")
    exit()

blocked_ips = set()
flows = defaultdict(lambda: {
    'pkts': 0, 'bytes': 0, 'syn': 0, 'ack': 0,
    'fin': 0, 'rst': 0, 'start': time.time(),
    'sizes': [], 'iats': [], 'last_time': time.time()
})

# Create new_attacks.csv if not exists
if not os.path.exists(NEW_DATA_FILE):
    with open(NEW_DATA_FILE, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow([
            'duration','pkts','bytes','avg_size','std_size',
            'min_size','max_size','syn','ack','fin','rst',
            'pkt_rate','byte_rate','syn_ratio','ack_ratio',
            'avg_iat','std_iat','min_iat','max_iat',
            'f20','f21','f22','f23','f24','f25','f26','f27',
            'f28','f29','f30','f31','f32','f33','f34','f35',
            'f36','f37','f38','f39','f40','f41','f42','f43',
            'f44','f45','f46','f47','f48','f49','f50','f51',
            'f52','f53','f54','f55','f56','f57','f58','f59',
            'f60','f61','f62','f63','f64','f65','f66','f67',
            'f68','f69','f70','f71','f72','f73','f74','f75',
            'f76','f77','label'
        ])

print(f"{BOLD}{CYAN}")
print("=" * 55)
print("   SMART DEFENSE - SELF LEARNING AI SHIELD")
print("=" * 55)
print(f"{RESET}")
print(f"{GREEN}[INFO] Firewall flushed. Monitoring: {IFACE}{RESET}")
os.system("sudo iptables -F")

# ============================================================
# EXTRACT FEATURES
# ============================================================
def extract_features(stats, duration):
    pkts   = stats['pkts']
    sizes  = stats['sizes']
    iats   = stats['iats']

    avg_size = sum(sizes) / len(sizes) if sizes else 0
    std_size = statistics.stdev(sizes) if len(sizes) > 1 else 0
    avg_iat  = sum(iats) / len(iats) if iats else 0
    std_iat  = statistics.stdev(iats) if len(iats) > 1 else 0

    features = np.zeros(78)
    features[0]  = duration
    features[1]  = pkts
    features[2]  = stats['bytes']
    features[3]  = avg_size
    features[4]  = std_size
    features[5]  = min(sizes) if sizes else 0
    features[6]  = max(sizes) if sizes else 0
    features[7]  = stats['syn']
    features[8]  = stats['ack']
    features[9]  = stats['fin']
    features[10] = stats['rst']
    features[11] = pkts / duration if duration > 0 else 0
    features[12] = stats['bytes'] / duration if duration > 0 else 0
    features[13] = stats['syn'] / pkts if pkts > 0 else 0
    features[14] = stats['ack'] / pkts if pkts > 0 else 0
    features[15] = avg_iat
    features[16] = std_iat
    features[17] = min(iats) if iats else 0
    features[18] = max(iats) if iats else 0

    return features

# ============================================================
# SAVE FLOW TO CSV FOR RETRAINING
# ============================================================
def save_for_training(features, label):
    row = list(features) + [label]
    with open(NEW_DATA_FILE, 'a', newline='') as f:
        csv.writer(f).writerow(row)

# ============================================================
# SELF RETRAIN
# ============================================================
def retrain_model():
    global model
    while True:
        time.sleep(RETRAIN_INTERVAL)
        try:
            import pandas as pd
            df = pd.read_csv(NEW_DATA_FILE)

            if len(df) < 20:
                print(f"{YELLOW}[AI] Not enough data to retrain ({len(df)} samples).{RESET}")
                continue

            X = df.drop('label', axis=1).values
            y = df['label'].values

            print(f"{CYAN}[AI] Retraining model on {len(df)} samples...{RESET}")
            new_model = RandomForestClassifier(n_estimators=100, random_state=42)
            new_model.fit(X, y)

            joblib.dump(new_model, MODEL_PATH)
            model = new_model
            print(f"{GREEN}[AI] Model retrained and updated successfully!{RESET}")

        except Exception as e:
            print(f"{RED}[AI] Retrain failed: {e}{RESET}")

# Start retrain thread
retrain_thread = threading.Thread(target=retrain_model, daemon=True)
retrain_thread.start()

# ============================================================
# ANALYZE FLOW
# ============================================================
def analyze_flow(src_ip, stats, duration):
    if src_ip in blocked_ips:
        return

    pkts = stats['pkts']
    if pkts < 2:
        return

    pps      = pkts / duration if duration > 0 else 0
    features = extract_features(stats, duration)

    try:
        prediction = model.predict(features.reshape(1, -1))[0]
        proba      = model.predict_proba(features.reshape(1, -1))[0]
        confidence = round(proba[prediction] * 100, 1)
    except:
        prediction = 0
        confidence = 0

    # Score
    score = 0
    if prediction == 1:
        score += 60
    if pps > 100:
        score += 30
    elif pps > 50:
        score += 15
    if stats['syn'] > pkts * 0.8:
        score += 20
    score = min(score, 100)

    # Label for training
    label = 1 if score >= BLOCK_THRESHOLD else 0

    # Save for retraining
    save_for_training(features, label)

    # Display
    if score >= BLOCK_THRESHOLD:
        color  = RED
        status = "ATTACK"
    elif score >= SUSPICIOUS_THRESHOLD:
        color  = YELLOW
        status = "SUSPICIOUS"
    else:
        color  = GREEN
        status = "NORMAL"

    print(f"{color}[{status}]{RESET} {src_ip} | "
          f"Score:{score}/100 | "
          f"PPS:{round(pps,1)} | "
          f"SYN:{stats['syn']} | "
          f"AI:{confidence}% {'DDoS' if prediction==1 else 'Clean'}")

    # Block
    if score >= BLOCK_THRESHOLD and src_ip not in blocked_ips:
        print(f"\n{RED}{BOLD}[!!!!] ATTACK DETECTED! BLOCKING {src_ip}{RESET}\n")
        os.system(f"sudo iptables -A INPUT -s {src_ip} -j DROP")
        blocked_ips.add(src_ip)
        with open('firewall_events.log', 'a') as log:
            log.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} | BLOCKED | "
                      f"{src_ip} | Score:{score} | PPS:{round(pps,1)}\n")

# ============================================================
# PACKET HANDLER
# ============================================================
def packet_handler(pkt):
    if IP not in pkt:
        return

    src = pkt[IP].src

    if src.startswith("127.") or src == "0.0.0.0":
        return

    if src in blocked_ips:
        return

    stats = flows[src]
    now   = time.time()

    iat = now - stats['last_time']
    stats['iats'].append(iat)
    stats['last_time'] = now
    stats['pkts']  += 1
    stats['bytes'] += len(pkt)
    stats['sizes'].append(len(pkt))

    if TCP in pkt:
        flags = pkt[TCP].flags
        if flags & 0x02: stats['syn'] += 1
        if flags & 0x10: stats['ack'] += 1
        if flags & 0x01: stats['fin'] += 1
        if flags & 0x04: stats['rst'] += 1

    duration = now - stats['start']
    if duration >= WINDOW:
        analyze_flow(src, stats, duration)
        flows[src] = {
            'pkts': 0, 'bytes': 0, 'syn': 0, 'ack': 0,
            'fin': 0, 'rst': 0, 'start': now,
            'sizes': [], 'iats': [], 'last_time': now
        }

# ============================================================
# START
# ============================================================
print(f"{GREEN}[+] Listening on {IFACE}...{RESET}")
print(f"{CYAN}[AI] Auto-retrain every {RETRAIN_INTERVAL//60} minutes.{RESET}\n")
sniff(iface=IFACE, prn=packet_handler, store=0)