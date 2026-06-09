#!/bin/bash
# ==============================================================================
# Edge IoT Security Evaluation Framework
# System Telemetry Surveillance Hook: Traditional Stateful Firewall Node
# Author: Bryan E. Cisneros Andrade
# Description: Continuously samples low-level kernel processing structures and 
#              volatile memory states via vmstat/free, generating standardized 
#              performance indicators for the main statistical engines.
# ==============================================================================

EXP_ID=$1
if [ -z "$EXP_ID" ]; then
    EXP_ID="fw_generic_run"
fi

EVIDENCIAS_DIR="/vagrant/evidencias/$EXP_ID"
mkdir -p "$EVIDENCIAS_DIR"
OUTPUT_FILE="$EVIDENCIAS_DIR/perfil_recursos.txt"

echo "[+] [FIREWALL TELEMETRY MONITOR] Initializing resource profiling collection for: $EXP_ID..."
echo "[+] Target log synchronization interface set to: $OUTPUT_FILE"

# Infinite monitoring execution loop utilizing 1-second sampling windows
while true; do
    TIMESTAMP=$(date "+%Y-%m-%d %H:%M:%S")
    
    # Extract structural processor state flags utilizing standard vmstat distributions
    # fields mapping -> us: user residency, sy: system/kernel context, wa: io_wait latency
    VMSTAT_LINE=$(vmstat 1 2 | tail -n 1)
    CPU_USER=$(echo $VMSTAT_LINE | awk '{print $13}')
    CPU_SYS=$(echo $VMSTAT_LINE | awk '{print $14}')
    CPU_WAIT=$(echo $VMSTAT_LINE | awk '{print $16}')
    
    # Synthesize total aggregated CPU load to maintain tracking compatibility with the parsing engine
    CPU_TOTAL=$((CPU_USER + CPU_SYS + CPU_WAIT))
    
    # Sample real-time volatile memory allocation metrics mapped in Megabytes
    RAM_USED=$(free -m | awk '/Mem:/ {print $3}')
    
    # Serialize telemetry sync data into target shared workspace log structures
    # Preserves advanced breakdown indicators (us/sy/wa) for fine-grained kernel audit reviews
    echo "$TIMESTAMP | CPU:$CPU_TOTAL% | RAM:$RAM_USED MB | Detail:[us:$CPU_USER%, sy:$CPU_SYS%, wa:$CPU_WAIT%]" >> "$OUTPUT_FILE"
    
    sleep 1
done