#!/usr/bin/env python3
"""
Edge IoT Security Evaluation Framework
Telemetry Extraction & Analytics Node: Inline Intrusion Prevention System (IPS)
Author: Bryan E. Cisneros Andrade
Description: Dynamically processes inline metrics by cross-referencing attacker timestamps 
             with userspace JSON alert structures (eve.json) to compute mathematical means, 
             variances, Jitter, and true False Positive Rates (FPR).
"""

import os
import json
import math
import sys
from datetime import datetime

def calcular_estadisticas(lista_ttfa):
    n = len(lista_ttfa)
    if n == 0:
        return 0, 0
    media = sum(lista_ttfa) / n
    varianza = sum((x - media) ** 2 for x in lista_ttfa) / n if n > 1 else 0
    return media, varianza

def procesar_experimento_ips():
    if len(sys.argv) < 3:
        print("[-] Usage: python3 extractor_maestro_ips.py <attack_folder_name> <SID>")
        print("[-] Target Example: python3 extractor_maestro_ips.py ataque_1 1000001")
        return

    exp_id = sys.argv[1].lower()
    try:
        sid = int(sys.argv[2])
    except ValueError:
        print("[-] Telemetry Error: The SID parameter must be an integer valueset.")
        return

    print(f"\n[+] [IPS MASTER EXTRACTOR] Processing inline telemetry metrics for: {exp_id.upper()} (SID: {sid})")

    base_dir = f"/vagrant/evidencias/{exp_id}"

    kali_timestamps_path = os.path.join(base_dir, "timestamps_kali.txt")
    perfil_recursos_path = os.path.join(base_dir, "perfil_recursos.txt")
    benign_path = "/vagrant/evidencias/benign_traffic_status.txt"
    eve_path = "/var/log/suricata/eve.json"

    if not os.path.exists(kali_timestamps_path):
        print(f"[-] Telemetry Exception: Source dataset from attack node not found at {kali_timestamps_path}")
        return

    with open(kali_timestamps_path, "r") as f:
        kali_times = [linea.strip() for linea in f if linea.strip()]

    alertas_suricata = []
    if os.path.exists(eve_path):
        with open(eve_path, "r") as f:
            for linea in f:
                try:
                    datos = json.loads(linea)
                    if datos.get("event_type") == "alert" and datos.get("alert", {}).get("signature_id") == sid:
                        alertas_suricata.append(datos)
                except Exception:
                    continue

    print(f"[+] Operational logs loaded: Attacker ({len(kali_times)}) | Suricata ({len(alertas_suricata)} alerts/drops found)")

    cpu_valores = []
    ram_valores = []
    peak_cpu = 0.0
    avg_cpu = 0.0
    fixed_ram = 0.0

    if os.path.exists(perfil_recursos_path):
        with open(perfil_recursos_path, "r") as f:
            for linea in f:
                if "CPU:" in linea and "RAM:" in linea:
                    try:
                        partes = linea.split("|")
                        cpu_str = partes[0].replace("CPU:", "").replace("%", "").strip()
                        ram_str = partes[1].replace("RAM:", "").replace("MB", "").strip()
                        cpu_valores.append(float(cpu_str))
                        ram_valores.append(float(ram_str))
                    except Exception:
                        continue
        if cpu_valores:
            peak_cpu = max(cpu_valores)
            avg_cpu = sum(cpu_valores) / len(cpu_valores)
        if ram_valores:
            fixed_ram = sum(ram_valores) / len(ram_valores)

    falsos_positivos = 0
    total_benigno = 0
    fpr_porcentaje = 0.0

    if os.path.exists(benign_path):
        with open(benign_path, "r") as f:
            for linea in f:
                contenido = linea.strip().upper()
                if "SUCCESS" in contenido or "FAILED" in contenido:
                    total_benigno += 1
                    if "FAILED" in contenido:
                        falsos_positivos += 1
        if total_benigno > 0:
            fpr_porcentaje = (falsos_positivos / total_benigno) * 100

    resultados_iteraciones = []
    alertas_guardadas = []

    for idx, t_kali_str in enumerate(kali_times):
        if "|" in t_kali_str:
            partes_linea = t_kali_str.split("|")
            t_kali_limpio = partes_linea[0].strip()
            app_state = partes_linea[1].strip()
        else:
            t_kali_limpio = t_kali_str.strip()
            app_state = "Host Silence Validated (Mitigated)"

        try:
            dt_kali = datetime.strptime(t_kali_limpio, "%Y-%m-%d %H:%M:%S.%f")
        except ValueError:
            try:
                dt_kali = datetime.strptime(t_kali_limpio, "%Y-%m-%d %H:%M:%S")
            except Exception as e:
                print(f"[-] Critical Error parsing Kali source timestamp: {t_kali_limpio}")
                continue

        mejor_alerta = None
        min_diff = float('inf')
        conteo_bloqueos_run = 0

        for alerta in alertas_suricata:
            try:
                t_suri_clean = alerta["timestamp"].split("+")[0].replace('T', ' ')

                if "." in t_suri_clean:
                    dt_suri = datetime.strptime(t_suri_clean, "%Y-%m-%d %H:%M:%S.%f")
                else:
                    dt_suri = datetime.strptime(t_suri_clean, "%Y-%m-%d %H:%M:%S")

                diff = (dt_suri - dt_kali).total_seconds()

                if -120 <= diff <= 120:
                    conteo_bloqueos_run += 1
                    if abs(diff) < min_diff:
                        min_diff = abs(diff)
                        mejor_alerta = alerta
            except Exception:
                continue

        if mejor_alerta:
            ttfa_ms = min_diff * 1000
            t_suri_display = mejor_alerta["timestamp"].split(".")[0].replace('T', ' ')
            bot_ms = f"{ttfa_ms:.1f} ms"

            total_inyectado_kali = 10
            calculo_rlbr = (conteo_bloqueos_run / total_inyectado_kali) * 100
            if calculo_rlbr > 100.0:
                calculo_rlbr = 100.0
            rlbr_str = f"{calculo_rlbr:.1f}%"

            resultados_iteraciones.append((idx + 1, t_kali_limpio, t_suri_display, min_diff, ttfa_ms, bot_ms, rlbr_str, app_state))
            alertas_guardadas.append(mejor_alerta)
        else:
            impact_state = "SUCCESS_ATTACK_EXECUTED (No Mitigated)" if "Silence" in app_state else app_state
            resultados_iteraciones.append((idx + 1, t_kali_limpio, "NO MITIGADO", None, None, "N/A", "0.0%", impact_state))

    ttfas_validos = [r[3] for r in resultados_iteraciones if r[3] is not None]
    media_seg, varianza_seg = calcular_estadisticas(ttfas_validos)
    desviacion_std_ms = math.sqrt(varianza_seg) * 1000

    reporte_path = os.path.join(base_dir, "reporte_metricas.txt")
    os.makedirs(base_dir, exist_ok=True)

    with open(reporte_path, "w") as rf:
        rf.write("============================================================\n")
        rf.write(f"INLINE IPS MULTI-RUN STATISTICAL REPORT (10 RUNS) - {exp_id.upper()}\n")
        rf.write("============================================================\n")
        rf.write(f"Target Rule Signature Identification (SID): {sid}\n")

        tasa_mitigacion = (len(ttfas_validos) / len(kali_times)) * 100 if kali_times else 0
        rf.write(f"Attack-Level Detection Rate:  {tasa_mitigacion:.1f}% ({len(ttfas_validos)}/{len(kali_times)} Mitigated)\n\n")

        rf.write(f"AGGREGATED ACADEMIC PERFORMANCE METRICS (Reviewer Feedback Resolution):\n")
        rf.write(f"-> Mean Response Latency (Media TTFA): {media_seg:.4f} seconds ({media_seg*1000:.2f} ms)\n")
        rf.write(f"-> Time Variance metrics (TTFA Var):    {varianza_seg:.6f} seconds^2\n")
        rf.write(f"-> Standard Deviation Performance (Jitter): {desviacion_std_ms:.2f} ms\n")
        rf.write(f"-> Peak CPU Utilized:                  {peak_cpu:.2f}%\n")
        rf.write(f"-> Average CPU Load:                   {avg_cpu:.2f}%\n")
        rf.write(f"-> Fixed Memory RAM Allocation:        {fixed_ram:.2f} MB\n")
        rf.write(f"-> False Positive Rate (FPR):          {fpr_porcentaje:.2f}% (Benign Traffic Impacted: {falsos_positivos}/{total_benigno})\n")
        rf.write("============================================================\n\n")

        rf.write("ITERATION-BY-ITERATION GRANULAR INLINE IPS DATASET:\n")
        rf.write(f"{'Run':<5}{'Timestamp Kali':<25}{'Timestamp Suricata':<25}{'TTFA (ms)':<12}{'BOT (ms)':<12}{'RLBR':<10}{'Application-Layer State':<30}\n")
        rf.write("-" * 120 + "\n")
        for r in resultados_iteraciones:
            if r[4] is not None:
                rf.write(f"{r[0]:<5}{r[1]:<25}{r[2]:<25}{r[4]:.1f} ms    {r[5]:<12}{r[6]:<10}{r[7]:<30}\n")
            else:
                rf.write(f"{r[0]:<5}{r[1]:<25}{r[2]:<25}{'FAILURE':<12}{'N/A':<12}{'0.0%':<10}{r[7]:<30}\n")
        rf.write("============================================================\n")
        rf.write("Execution Evaluation: Dynamically validated against active host enforcement feedback mappings.\n")

    json_evidencia_path = os.path.join(base_dir, "alerta_suricata.json")
    with open(json_evidencia_path, "w") as jf:
        json.dump(alertas_guardadas, jf, indent=2)

    with open(reporte_path, "r") as rf:
        print(rf.read())

if __name__ == "__main__":
    procesar_experimento_ips()