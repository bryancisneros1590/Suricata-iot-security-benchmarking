# Edge IoT Security Evaluation Framework: Benchmarking Stateful Firewalls vs. Inline IPS using Suricata

## Project Overview

This repository hosts the complete, automated benchmarking suite designed to systematically evaluate, stress, and profile the performance boundaries of edge network security mechanisms in Internet of Things (IoT) ecosystems. The framework provides a mechanistic comparison between **Stateful Firewalls (Layer 3/4)** and **Inline Intrusion Prevention Systems (IPS / Layer 7)** powered by **Suricata**.

By cross-referencing precise attacker injection vectors with system-level process telemetries and userspace application logs, this toolset isolates key operational metrics such as **Mean Reaction Latency (TTD / TTFA)**, **Standard Deviation (Jitter)**, **Resource Consumption Peaks (CPU/RAM Footprint)**, and **False Positive Rates (FPR)** under concurrent benign workloads.

### Author Mappings

* **Principal Investigator & Author:** Bryan E. Cisneros Andrade
* **Research Focus:** Information Security & Telecommunications Network Engineering

---

## Repository Topology

The project workspace is structured modularly to decouple attack simulation engines, background baseline workloads, runtime telemetry surveillance hooks, and statistical data extraction layers:

```text
Suricata-iot-security-benchmarking/
├── README.md                           # Master publication and replication documentation
├── traffic_benign.py                   # Legitimate background workload simulation engine (MQTT/HTTP)
├── monitor_recursos.sh                 # Background system resource surveillance hook (%CPU/RSS RAM)
├── Scripts/                            # Automated attack simulation suites (Layer 3 to Layer 7)
│   ├── exp01_attack_mqtt_connection_flood.py
│   ├── exp02_attack_mqtt_malformed_packet.py
│   ├── exp03_attack_mqtt_publish_flood.py
│   ├── exp04_attack_http_brute_force.py
│   ├── exp05_attack_http_dos_slowloris.py
│   ├── exp06_attack_http_sql_injection.py
│   ├── exp07_attack_http_xss_injection.py
│   ├── exp08_attack_command_injection.py
│   └── exp09_attack_directory_traversal.py
├── resultados_fw/                      # Baseline Stateful Firewall evaluation outputs & logs
├── resultados_ids/                     # Passive Intrusion Detection Mode benchmark profiles
└── resultados_ips/                     # Inline Intrusion Prevention Mode response telemetry
```

## Experimental Suite Specifications

The execution engine contains nine specialized scripts mapped to simulate real-world threat matrices targeting Edge-IoT nodes and localized web application dashboards:

### EXP01: MQTT Connection Flood
* **Vector Category:** IoT Infrastructure
* **Target Port:** 1883
* **Protocol / Attack Mechanism:** Protocol Exhaustion
* **Evaluated Security Indicator:** TTD, TTFA, Peak RAM Footprint

### EXP02: MQTT Malformed Packet
* **Vector Category:** IoT Infrastructure
* **Target Port:** 1883
* **Protocol / Attack Mechanism:** Malformed Packet Injections
* **Evaluated Security Indicator:** Payload Inspection Efficacy

### EXP03: MQTT Publish Flood
* **Vector Category:** IoT Infrastructure
* **Target Port:** 1883
* **Protocol / Attack Mechanism:** Message Queue Saturation
* **Evaluated Security Indicator:** Engine Drops & Packet Drop Rate

### EXP04: HTTP Brute Force
* **Vector Category:** Web Application
* **Target Port:** 5000
* **Protocol / Attack Mechanism:** Authentication Stress
* **Evaluated Security Indicator:** Rate Limiting vs. Detection Jitter

### EXP05: HTTP Denial of Service
* **Vector Category:** Web Application
* **Target Port:** 5000
* **Protocol / Attack Mechanism:** Slowloris Variant
* **Evaluated Security Indicator:** Connection Table Availability

### EXP06: HTTP SQL Injection (SQLi)
* **Vector Category:** Web Application
* **Target Port:** 5000
* **Protocol / Attack Mechanism:** Payload Delivery
* **Evaluated Security Indicator:** Pattern Matching Performance

### EXP07: HTTP Cross-Site Scripting (XSS)
* **Vector Category:** Web Application
* **Target Port:** 8080
* **Protocol / Attack Mechanism:** String Injection
* **Evaluated Security Indicator:** Script Detection Granularity

### EXP08: Remote Command Injection
* **Vector Category:** Operating System
* **Target Port:** 8080
* **Protocol / Attack Mechanism:** Remote Command Vector
* **Evaluated Security Indicator:** System Call Interception Response

### EXP09: Directory Traversal
* **Vector Category:** Operating System
* **Target Port:** 8080
* **Protocol / Attack Mechanism:** Path Injections
* **Evaluated Security Indicator:** Path Normalization Validation

---

## Core Infrastructure & Metrics Mappings

### 1. Legitimate Workload Isolation (traffic_benign.py)

To isolate scientific False Positive Rates (FPR), a persistent transaction simulation loop executes concurrently across active communication channels (MQTT 1883, HTTP 5000, HTTP 8080). Network timeouts are explicitly set to 2.0s with atomic logging configurations (buffering=1) to prevent analytical skewing from dirty log reads.

### 2. Dedicated Engine Telemetry Surveillance (monitor_recursos.sh)

System metrics are polled directly from kernel control structures via a dedicated ps surveillance hook targeted at the explicit Suricata engine PID. The tool normalizes baseline Resident Set Size (RSS) values from Kilobytes into Megabytes (MB) every single second, establishing a non-intrusive resource footprint tracking model.

### 3. Core Statistical Performance Indicators

The analytical layer computes formal metrics required for high-impact peer reviews:

* **Mean Reaction Latency:** Evaluates the explicit delta between the attacker injection timestamp and the cryptographic engine alert log generation.
* **Standard Deviation (Jitter):** Formally measures real-time packet processing reliability and internal queue scheduling overheads under stressful packet rates.
* **False Positive Rate (FPR):** Measures per-second gateway operational availability during malicious block windows.

---
Plaintext
## Replicability & Deployment Matrix

### Prerequisites & Dependencies

Ensure the security gateway or experimental virtual machines have the following dependencies satisfied before running the scripts:

```bash
# Update local packages and install math dependencies
sudo apt-get update && sudo apt-get install bc gnuplot -y

# Install required Python 3 automation bindings
pip3 install paho-mqtt requests

### 1. Initialize the Core Resource Monitor
./monitor_recursos.sh exp01

### 2. Launch the Legitimate Background Workload
python3 traffic_benign.py

### 3. Execute the Malicious Target Stress Script
python3 Scripts/exp01_attack_mqtt_connection_flood.py

---

## Academic References & Citation

This work was compiled as part of an advanced framework evaluating stateful inline perimeter mitigations. For technical questions or peer-review data audits regarding the raw .json datasets or .txt logs, please open an Issue directly in this repository.