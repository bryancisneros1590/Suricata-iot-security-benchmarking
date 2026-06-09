#!/usr/bin/env python3
"""
Edge IoT Security Evaluation Framework
Experiment: EXP02 - MQTT Large Payload Probing Anomalies
Author: Bryan E. Cisneros Andrade
Description: Automated packet-injection script utilizing raw low-level socket 
             encapsulation to construct manual MQTT PUBLISH packets, evaluating 
             DPI threshold parsing bounds without application-layer abstractions.
"""

import socket
import time
import os
from datetime import datetime

TARGET_IP = "192.168.57.30"
TARGET_PORT = 1883
ITERACIONES = 10

def build_mqtt_publish_large():
    # Low-level byte construction of a simplified MQTT PUBLISH control packet
    topic = b"home/iot/firmware_chunk"
    # Generating an anomalous 1050-byte payload padding to trigger deep inspection constraints
    payload = b"A" * 1050

    # MQTT Control Packet Type definition (PUBLISH packet indicator = 0x30)
    packet_type = 0x30
    variable_header = b"\x00" + bytes([len(topic)]) + topic + b"\x00\x01" # Topic length + name + Identifier mapping
    total_payload_len = len(variable_header) + len(payload)

    # Standard MQTT Remaining Length variable-byte encoding algorithm implementation
    remaining_length = bytearray()
    x = total_payload_len
    while x > 0:
        encoded_byte = x % 128
        x = x // 128
        if x > 0:
            encoded_byte = encoded_byte | 128
        remaining_length.append(encoded_byte)

    fixed_header = bytes([packet_type]) + remaining_length
    return fixed_header + variable_header + payload

def launch_large_payload(iter_num):
    packet = build_mqtt_publish_large()

    # Base transport layer socket setup: TCP Handshake initialization before data transmission
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5.0)

    try:
        s.connect((TARGET_IP, TARGET_PORT))

        # Atomic capture of the physical injection timestamp prior to packet transmission
        start_time = datetime.now()
        timestamp_str = start_time.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]

        # Dispatching raw binary payload sequence over established session
        s.sendall(packet)
        print(f"[+] [{iter_num}/10] MQTT Large Payload transmitted ({len(packet)} bytes). Timestamp: {timestamp_str}")

        time.sleep(0.1) # Micro-delay window to guarantee socket flushing parameters
        s.close()
        return timestamp_str
    except Exception as e:
        print(f"[-] [{iter_num}/10] Transmission connection failure: {e}")
        s.close()
        return None

if __name__ == "__main__":
    print("============================================================")
    print("AUTOMATED MULTI-RUN EXECUTION - EXP02 (MQTT LARGE PAYLOAD)")
    print("============================================================")

    timestamps = []

    for i in range(1, ITERACIONES + 1):
        ts = launch_large_payload(i)
        if ts:
            timestamps.append(ts)
        if i < ITERACIONES:
            print("[*] Waiting 12 seconds for Suricata engine state reset...")
            time.sleep(12) # Cooldown window to fully purge active connection tracking matrices

    # Workspace directory mapping for physical evidence serialization
    OUTPUT_DIR = "/vagrant/evidencias/ataque_2"
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    
    # Pre-run orchestration: purge residual files to eliminate historical artifacts
    OLD_FILE = os.path.join(OUTPUT_DIR, "timestamps_kali_mqtt.txt")
    if os.path.exists(OLD_FILE):
        os.remove(OLD_FILE)
        
    # Standardizing telemetry sync tracking file for the main extraction engine
    FINAL_FILE = os.path.join(OUTPUT_DIR, "timestamps_kali.txt")

    # Writing validated transaction timestamps
    with open(FINAL_FILE, "w") as f:
        for ts in timestamps:
            f.write(f"{ts}\n")

    print("============================================================")
    print("[+] Experiment EXP02 completed. Standardized dataset exported to ataque_2.")
    print("============================================================")