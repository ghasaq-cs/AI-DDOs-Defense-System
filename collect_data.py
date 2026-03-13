from scapy.all import sniff, IP, TCP, UDP
import csv
import time
from collections import defaultdict

OUTPUT_FILE = 'attack_data.csv'
WINDOW = 2.0

flows = defaultdict(lambda: {
    'pkts': 0, 'bytes': 0, 'syn': 0, 'ack': 0,
    'fin': 0, 'rst': 0, 'start': time.time(),
    'sizes': [], 'iats': [], 'last_time': time.time()
})

FEATURES = [
    'flow_duration','total_pkts','total_bytes','avg_pkt_size',
    'std_pkt_size','min_pkt_size','max_pkt_size','syn_count',
    'ack_count','fin_count','rst_count','pkt_rate','byte_rate',
    'syn_ratio','ack_ratio','avg_iat','std_iat','min_iat','max_iat',
    'label'
]

with open(OUTPUT_FILE, 'w', newline='') as f:
    csv.writer(f).writerow(FEATURES)

print("[+] Collecting attack data... Press Ctrl+C to stop.")
print(f"[+] Saving to: {OUTPUT_FILE}")

def get_label(src_ip):
    # IPs من Kali تعتبر هجوم
    return 1 if src_ip.startswith("192.168.56.10") else 0

def save_flow(key, stats):
    now = time.time()
    duration = now - stats['start']
    pkts = stats['pkts']
    sizes = stats['sizes']
    iats = stats['iats']

    if pkts < 2 or duration <= 0:
        return

    import statistics
    avg_size = sum(sizes) / len(sizes)
    std_size = statistics.stdev(sizes) if len(sizes) > 1 else 0
    avg_iat = sum(iats) / len(iats) if iats else 0
    std_iat = statistics.stdev(iats) if len(iats) > 1 else 0

    row = [
        round(duration, 4),
        pkts,
        stats['bytes'],
        round(avg_size, 2),
        round(std_size, 2),
        min(sizes),
        max(sizes),
        stats['syn'],
        stats['ack'],
        stats['fin'],
        stats['rst'],
        round(pkts / duration, 2),
        round(stats['bytes'] / duration, 2),
        round(stats['syn'] / pkts, 4),
        round(stats['ack'] / pkts, 4),
        round(avg_iat, 4),
        round(std_iat, 4),
        round(min(iats), 4) if iats else 0,
        round(max(iats), 4) if iats else 0,
        get_label(key[0])
    ]

    with open(OUTPUT_FILE, 'a', newline='') as f:
        csv.writer(f).writerow(row)

    label = "ATTACK" if get_label(key[0]) == 1 else "NORMAL"
    print(f"[{label}] {key[0]} → pkts:{pkts} | rate:{round(pkts/duration,1)}/s")

def packet_callback(pkt):
    if IP not in pkt:
        return

    src = pkt[IP].src
    dst = pkt[IP].dst

    if src.startswith("127."):
        return

    key = (src, dst)
    stats = flows[key]
    now = time.time()

    iat = now - stats['last_time']
    stats['iats'].append(iat)
    stats['last_time'] = now
    stats['pkts'] += 1
    stats['bytes'] += len(pkt)
    stats['sizes'].append(len(pkt))

    if TCP in pkt:
        flags = pkt[TCP].flags
        if flags & 0x02: stats['syn'] += 1
        if flags & 0x10: stats['ack'] += 1
        if flags & 0x01: stats['fin'] += 1
        if flags & 0x04: stats['rst'] += 1

    if now - stats['start'] >= WINDOW:
        save_flow(key, stats)
        flows[key] = {
            'pkts': 0, 'bytes': 0, 'syn': 0, 'ack': 0,
            'fin': 0, 'rst': 0, 'start': now,
            'sizes': [], 'iats': [], 'last_time': now
        }

sniff(iface="enp0s3", prn=packet_callback, store=0)