from scapy.all import sniff, ARP
from datetime import datetime
import subprocess
import os

LOG_FILE = "arp_broadcasts.txt"

def log_arp_packet(packet):
    # Check if the packet has an ARP layer and is a broadcast
    if packet.haslayer(ARP) and packet.dst == "ff:ff:ff:ff:ff:ff":
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        op = "Request (Who-has)" if packet[ARP].op == 1 else "Reply (Is-at)"
        src_ip = packet[ARP].psrc
        src_mac = packet[ARP].hwsrc
        dst_ip = packet[ARP].pdst
        
        log_entry = f"[{timestamp}] {op} | {src_ip} ({src_mac}) -> Asking for {dst_ip}\n"
        
        # Print to console and append to the text file
        print(log_entry.strip())
        with open(LOG_FILE, "a") as f:
            f.write(log_entry)

if __name__ == "__main__":
    print(f"Sniffing ARP broadcasts... Saving to {LOG_FILE}")
    print("Press Ctrl+C to stop sniffing and open the log in Notepad.\n")
    
    # Create/clear the log file at the start
    with open(LOG_FILE, "w") as f:
        f.write("--- ARP Broadcast Log ---\n")

    try:
        # Filter strictly for ARP packets; store=0 prevents RAM buildup
        sniff(filter="arp", prn=log_arp_packet, store=0)
    except KeyboardInterrupt:
        print("\nSniffing stopped.")
        
        # Automatically open the file in Notepad (Windows)
        if os.name == "nt":
            subprocess.Popen(["notepad.exe", LOG_FILE])
        else:
            print(f"Log saved to {os.path.abspath(LOG_FILE)}")
