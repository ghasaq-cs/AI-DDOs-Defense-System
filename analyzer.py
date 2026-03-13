import os

LOG_FILE = "shield_events.log"

def generate_report():
    if not os.path.exists(LOG_FILE):
        print("\n[!] No log file found. You need to block an IP first!")
        return

    print("\n" + "="*50)
    print("   AI-DRIVEN SHIELD - FINAL SECURITY REPORT")
    print("="*50)

    attacks_count = 0
    unique_ips = set()
    reasons = []

    with open(LOG_FILE, "r") as f:
        for line in f:
            if "BLOCKED" in line:
                attacks_count += 1
                # Extracting IP and Reason for the report
                try:
                    parts = line.split(" - ")
                    ip_part = parts[0].split("IP: ")[1]
                    reason_part = parts[1].split(": ")[1]
                    unique_ips.add(ip_part)
                    reasons.append(reason_part)
                except:
                    pass
            print(f"ENTRY: {line.strip()}")

    print("-" * 50)
    print(f"STATISTICS:")
    print(f" -> Total Threats Neutralized: {attacks_count}")
    print(f" -> Unique Malicious IPs: {len(unique_ips)}")
    
    if unique_ips:
        print(f" -> List of Blocked IPs: {', '.join(unique_ips)}")
        print(f" -> Common Attack Type: {max(set(reasons), key=reasons.count) if reasons else 'N/A'}")
    
    print("="*50)
    print("   STATUS: SYSTEM SECURE & LOGGED")
    print("="*50 + "\n")

if __name__ == "__main__":
    generate_report()