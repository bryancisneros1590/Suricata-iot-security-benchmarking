#!/bin/bash
# ==============================================================================
# Edge IoT Security Evaluation Framework
# Process Telemetry Surveillance Hook: Dedicated Suricata Engine Profiler
# Author: Bryan E. Cisneros Andrade
# Description: Dynamically tracks and maps exclusive CPU performance and memory 
#              footprint metrics (%CPU, RSS) of the active Suricata PID, ensuring
#              non-intrusive runtime dataset serialization for master analytics.
# ==============================================================================

EXP_NAME=$1

if [ -z "$EXP_NAME" ]; then
    echo "[-] Usage: ./monitor_recursos.sh <attack_folder_name>"
    exit 1
fi

OUTPUT_DIR="/vagrant/evidencias/${EXP_NAME,,}/"
mkdir -p "$OUTPUT_DIR"
OUTPUT_FILE="${OUTPUT_DIR}perfil_recursos.txt"

# Resolve active Suricata daemon PID dynamically
SURICATA_PID=$(pidof suricata)

if [ -z "$SURICATA_PID" ]; then
    echo "[-] Telemetry Error: Suricata engine daemon is not executing. Initialize the engine first."
    exit 1
fi

echo "============================================================" > "$OUTPUT_FILE"
echo "SURICATA DAEMON PROCESS RESOURCE PROFILING - $EXP_NAME" >> "$OUTPUT_FILE"
echo "============================================================" >> "$OUTPUT_FILE"
echo "Monitoring Target Suricata PID: $SURICATA_PID" >> "$OUTPUT_FILE"
echo "Capture Initialization Date: $(date '+%Y-%m-%d %H:%M:%S')" >> "$OUTPUT_FILE"
echo "------------------------------------------------------------" >> "$OUTPUT_FILE"

echo "[+] Initializing background runtime profiling execution for: $EXP_NAME..."
echo "[*] The analytics engine will dynamically process this dataset upon execution termination."

trap ctrl_c INT TERM

function ctrl_c() {
    echo -e "\n[+] Gracefully terminating Suricata resource surveillance hook..."
    exit 0
}

while true; do
    # Capture telemetry metrics directly from process control tables
    STATS=$(ps -p $SURICATA_PID -o %cpu,rss --no-headers 2>/dev/null)

    if [ -z "$STATS" ]; then
        echo "[-] Telemetry Exception: Target Suricata engine process terminated unexpectedly." >> "$OUTPUT_FILE"
        exit 1
    fi

    CURRENT_CPU=$(echo $STATS | awk '{print $1}')
    CURRENT_RAM_KB=$(echo $STATS | awk '{print $2}')

    # Cast baseline Resident Set Size (RSS) Kilobytes into Megabytes for scientific analysis
    CURRENT_RAM_MB=$(echo "scale=2; $CURRENT_RAM_KB / 1024" | bc -l)

    # REPOSITORAL STANDARD: Serialize output matching exact string schemas expected by parsing nodes
    echo "CPU: $CURRENT_CPU% | RAM: $CURRENT_RAM_MB MB" >> "$OUTPUT_FILE"

    sleep 1
done