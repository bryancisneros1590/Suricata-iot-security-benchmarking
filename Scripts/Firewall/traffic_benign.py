#!/usr/bin/env python3 -u
"""
Edge IoT Security Evaluation Framework
Baseline Simulation Node: Legitimate Concurrent Background Workload
Author: Bryan E. Cisneros Andrade
Description: Generates continuous background traffic loops across production ports
             (MQTT 1883, HTTP 5000, HTTP 8080) to evaluate security gateway 
             availability and calculate accurate False Positive Rates (FPR).
"""

import time
import requests
import paho.mqtt.client as mqtt

BROKER_IP = "192.168.57.30"
# Port synchronization aligned with perimeter gateway target specifications
HTTP_URL_5000 = "http://192.168.57.30:5000/"
HTTP_URL_8080 = "http://192.168.57.30:8080/"

def enviar_trafico_legitimo():
    print("[+] Legitimate Traffic Simulator Active... Transmitting baseline telemetry and control requests.")

    client = mqtt.Client()
    try:
        client.connect(BROKER_IP, 1883, 60)
        client.loop_start()
    except Exception as e:
        print(f"[-] Baseline MQTT channel connection exception: {e}")

    with open("/vagrant/evidencias/benign_traffic_status.txt", "w", buffering=1) as log:
        log.write("START_BENIGN_MONITOR\n")

    while True:
        status_iteracion = "SUCCESS"
        
        # 1. Validation of IoT Communication Channel (Port 1883)
        try:
            info = client.publish("casa/sensor/temperatura", "24.5", qos=1)
            info.wait_for_publish()
        except Exception:
            status_iteracion = "FAILED"

        # 2. Validation of Web Application Server 1 (Port 5000)
        try:
            r5000 = requests.get(HTTP_URL_5000, timeout=2)
            if r5000.status_code != 200:
                status_iteracion = "FAILED"
        except Exception:
            status_iteracion = "FAILED"

        # 3. Validation of Web Application Server 2 (Port 8080)
        try:
            r8080 = requests.get(HTTP_URL_8080, timeout=2)
            if r8080.status_code != 200:
                status_iteracion = "FAILED"
        except Exception:
            status_iteracion = "FAILED"

        # Atomic commit to the shared workspace for parsing script synchronization
        with open("/vagrant/evidencias/benign_traffic_status.txt", "a", buffering=1) as log:
            log.write(f"{status_iteracion}\n")

        print(f"[*] Unified baseline transaction entry emitted: {status_iteracion}")
        time.sleep(1)

if __name__ == "__main__":
    enviar_trafico_legitimo()