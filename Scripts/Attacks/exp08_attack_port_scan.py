#!/usr/bin/env python3
"""
Edge IoT Security Evaluation Framework
Experiment: EXP08 - Horizontal Network Scan and Reconnaissance
Author: Bryan E. Cisneros Andrade
Description: Automated multi-run script utilizing sequential low-level socket
             connections to simulate an aggressive TCP SYN port scan, evaluating
             perimeter detection filter boundaries and kernel state handling.
"""

import socket
import time
import os
from datetime import datetime

TARGET_IP = "192.168.57.30"
ITERACIONES = 10

def launch_fast_scan(iter_num):
    print(f"[+] [{iter_num}/10] Initializing high-rate SYN port scan burst...")

    # Capture exact timestamp entry prior to network transmission
    start_time = datetime.now()
    timestamp_str = start_time.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]

    # Iterating across a fast 100-port block to systematically trigger perimeter threshold configurations
    for port in range(1, 101):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.01) # Low micro-timeout parameters to replicate automated scanner behavior
        try:
            s.connect_ex((TARGET_IP, port)) # Dispatches raw transport segment
            s.close()
        except:
            s.close()

    print(f"[+] [{iter_num}/10] Scan iteration finalized. Origin timestamp: {timestamp_str}")
    return timestamp_str

if __name__ == "__main__":
    print("============================================================")
    print("AUTOMATED MULTI-RUN EXECUTION - EXP08 (PORT SCAN SYN)")
    print("============================================================")

    timestamps = []

    for i in range(1, ITERACIONES + 1):
        ts = launch_fast_scan(i)
        if ts:
            timestamps.append(ts)
        if i < ITERACIONES:
            # Mandating cooldown delays to verify perimeter tracking tables flushing windows
            print("[*] Waiting 12 seconds to reset engine detection filters...")
            time.sleep(12)

    # PERSISTENT FILESYSTEM SYNCHRONIZATION: Local caching initialization
    local_dir = "/home/vagrant/laboratorio_metricas"
    local_file = f"{local_dir}/timestamps_kali.txt"

    with open(local_file, "w") as f:
        for ts in timestamps:
            f.write(f"{ts}\n")

    # Secure target instantiation and data transfer execution utilizing privileged tasks
    os.system("sudo mkdir -p /vagrant/evidencias/ataque_8")
    os.system(f"sudo cp {local_file} /vagrant/evidencias/ataque_8/timestamps_kali.txt")

    print("============================================================")
    print("[+] Experiment EXP08 completed. Standardized dataset exported successfully.")
    print("============================================================")