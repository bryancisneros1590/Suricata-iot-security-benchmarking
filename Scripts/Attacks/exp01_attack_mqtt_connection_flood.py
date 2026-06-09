#!/usr/bin/env python3
"""
Edge IoT Security Evaluation Framework
Experiment: EXP01 - MQTT Connection Flood Anomalies
Author: Bryan E. Cisneros Andrade
Description: Automated multi-run script to evaluate gateway resource degradation
             and connection state tracking thresholds under high-rate transport stress.
"""

import socket
import time
import os
from datetime import datetime

TARGET_IP = "192.168.57.30"
TARGET_PORT = 1883
NUM_CONNECTIONS = 15  # Specific burst boundary to trigger perimetric rules
ITERACIONES = 10      # Mandatory iterations to establish statistical significance

def launch_flood(iter_num):
    start_time = datetime.now()
    timestamp_str = start_time.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]
    print(f"[+] [{iter_num}/10] Launching connection burst. Timestamp: {timestamp_str}")

    sockets = []
    for i in range(NUM_CONNECTIONS):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            s.connect((TARGET_IP, TARGET_PORT))
            sockets.append(s)
            time.sleep(0.01)  # Micro-delay to simulate rapid device registration
        except Exception:
            pass

    # Resource management: close sessions to prevent local file descriptor exhaustion
    for s in sockets:
        s.close()

    return timestamp_str

if __name__ == "__main__":
    print("============================================================")
    print("AUTOMATED MULTI-RUN EXECUTION - EXP01 (MQTT CONNECTION FLOOD)")
    print("============================================================")

    timestamps = []

    for i in range(1, ITERACIONES + 1):
        ts = launch_flood(i)
        timestamps.append(ts)
        if i < ITERACIONES:
            print("[*] Waiting 12 seconds for Suricata engine state reset...")
            time.sleep(12)  # Cooldown threshold to fully purge connection tracking tables

    # Exporting telemetry sync frames to shared deployment workspace
    os.makedirs("/vagrant/evidencias/ataque_1", exist_ok=True)
    with open("/vagrant/evidencias/ataque_1/timestamps_kali.txt", "w") as f:
        for ts in timestamps:
            f.write(f"{ts}\n")

    print("============================================================")
    print("[+] Experiment EXP01 completed. Timestamps exported to ataque_1.")
    print("============================================================")
