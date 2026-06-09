#!/usr/bin/env python3
"""
Edge IoT Security Evaluation Framework
Experiment: EXP03 - HTTP Firmware Upload Mutation Evasion
Author: Bryan E. Cisneros Andrade
Description: Automated multi-run script utilizing low-level socket emulation 
             to construct manual HTTP POST multipart/form-data payloads, testing 
             the perimeter DPI engine's ability to intercept signature mutations.
"""

import socket
import time
import os
from datetime import datetime

TARGET_IP = "192.168.57.30"
TARGET_PORT = 5000
ITERACIONES = 10

def build_http_post():
    # Low-level manual construction of an HTTP POST multipart/form-data request
    boundary = "---------------------------987654321012345"
    file_content = "Z" * 500 + "firmware_signature_block" + "Z" * 500

    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="firmware"; filename="update_compromised.bin"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n"
        f"{file_content}\r\n"
        f"--{boundary}--\r\n"
    )

    req = (
        f"POST /firmware HTTP/1.1\r\n"
        f"Host: {TARGET_IP}:{TARGET_PORT}\r\n"
        f"Content-Type: multipart/form-data; boundary={boundary}\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
        f"{body}"
    )
    return req.encode('utf-8')

def launch_http_attack(iter_num):
    packet = build_http_post()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.0)

    timestamp_str = None

    try:
        s.connect((TARGET_IP, TARGET_PORT))

        # CRITICAL METRIC SYNC: Capture exact injection timestamp prior to IPS enforcement
        start_time = datetime.now()
        timestamp_str = start_time.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]

        s.sendall(packet)
        
        # Force packet reading loop (blocking action triggers a timeout when IPS drops frames)
        s.recv(1024)
        print(f"[+] [{iter_num}/10] HTTP POST Firmware Mutation Sent (Full Stream Passed). Timestamp: {timestamp_str}")
        s.close()
        return timestamp_str

    except Exception as e:
        # MITIGATION PERSISTENCE: If packet was sent but timed out due to IPS inline dropping, preserve timestamp
        if timestamp_str:
            print(f"[+] [{iter_num}/10] Attack Mitigated by inline IPS (Timeout Detected). Timestamp Saved: {timestamp_str}")
            s.close()
            return timestamp_str
        else:
            print(f"[-] [{iter_num}/10] Network or infrastructure exception prior to dispatch: {e}")
            s.close()
            return None

if __name__ == "__main__":
    print("============================================================")
    print("AUTOMATED MULTI-RUN EXECUTION - EXP03 (HTTP FIRMWARE MUTATION)")
    print("============================================================")

    timestamps = []

    for i in range(1, ITERACIONES + 1):
        ts = launch_http_attack(i)
        if ts:
            timestamps.append(ts)
        if i < ITERACIONES:
            print("[*] Waiting 12 seconds for Suricata engine state reset...")
            time.sleep(12)

    # PERSISTENT STORAGE: Serialize telemetry indices locally on the node filesystem first
    local_dir = "/home/vagrant/laboratorio_metricas"
    local_file = f"{local_dir}/timestamps_kali.txt"

    with open(local_file, "w") as f:
        for ts in timestamps:
            f.write(f"{ts}\n")

    # Force synchronization with shared guest environment variables using elevated privileges
    os.system("sudo mkdir -p /vagrant/evidencias/ataque_3")
    os.system(f"sudo cp {local_file} /vagrant/evidencias/ataque_3/timestamps_kali.txt")

    print("============================================================")
    print("[+] Experiment EXP03 completed. Standardized dataset exported successfully.")
    print("============================================================")