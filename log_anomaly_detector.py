#!/usr/bin/env python3
"""
log_anomaly_detector.py — Analiza un log de autenticación tipo /var/log/auth.log
y detecta posibles ataques de fuerza bruta: IPs con muchos intentos fallidos
en una ventana de tiempo corta.

Uso:
    python3 generate_sample_log.py         # genera un log sintético de prueba
    python3 log_anomaly_detector.py sample_auth.log
    python3 log_anomaly_detector.py sample_auth.log --threshold 10 --window 5
"""

import argparse
import re
from collections import defaultdict
from datetime import datetime

LINE_RE = re.compile(
    r"^(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2}).*"
    r"(?P<status>Accepted|Failed) password for (?P<user>\S+) from (?P<ip>[\d.]+)"
)

MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
)}


def parse_line(line: str, year: int):
    m = LINE_RE.search(line)
    if not m:
        return None
    d = m.groupdict()
    month = MONTHS.get(d["month"], 1)
    ts = datetime.strptime(f"{year}-{month}-{d['day']}-{d['time']}", "%Y-%m-%d-%H:%M:%S")
    return {
        "timestamp": ts,
        "status": d["status"],
        "user": d["user"],
        "ip": d["ip"],
    }


def detect_bruteforce(events: list, threshold: int, window_minutes: int):
    """Agrupa intentos fallidos por IP y detecta ráfagas dentro de una ventana de tiempo."""
    failed_by_ip = defaultdict(list)
    for e in events:
        if e["status"] == "Failed":
            failed_by_ip[e["ip"]].append(e["timestamp"])

    alerts = []
    for ip, timestamps in failed_by_ip.items():
        timestamps.sort()
        # ventana deslizante simple
        for i in range(len(timestamps)):
            window_end = timestamps[i]
            count = sum(
                1 for t in timestamps
                if window_end - t <= __import__("datetime").timedelta(minutes=window_minutes) and t <= window_end
            )
            if count >= threshold:
                alerts.append((ip, count, window_end))
                break  # una alerta por IP es suficiente
    return alerts, failed_by_ip


def main():
    parser = argparse.ArgumentParser(description="Detecta posibles ataques de fuerza bruta en un log de auth.")
    parser.add_argument("logfile", help="Ruta al archivo de log (formato tipo auth.log de OpenSSH)")
    parser.add_argument("--threshold", type=int, default=10, help="Intentos fallidos mínimos para alertar (default: 10)")
    parser.add_argument("--window", type=int, default=5, help="Ventana de tiempo en minutos (default: 5)")
    parser.add_argument("--year", type=int, default=datetime.now().year, help="Año a asumir (el log no lo incluye)")
    args = parser.parse_args()

    events = []
    with open(args.logfile) as f:
        for line in f:
            parsed = parse_line(line, args.year)
            if parsed:
                events.append(parsed)

    print(f"Líneas de autenticación procesadas: {len(events)}")

    alerts, failed_by_ip = detect_bruteforce(events, args.threshold, args.window)

    print("\nResumen de intentos fallidos por IP:")
    for ip, timestamps in sorted(failed_by_ip.items(), key=lambda x: -len(x[1])):
        print(f"  {ip}: {len(timestamps)} intento(s) fallido(s)")

    if alerts:
        print(f"\n[!] {len(alerts)} IP(s) sospechosa(s) de fuerza bruta (>= {args.threshold} fallos en {args.window} min):")
        for ip, count, ts in alerts:
            print(f"  - {ip}: {count} intentos fallidos, detectado alrededor de {ts}")
    else:
        print("\nNo se detectaron patrones de fuerza bruta con los umbrales actuales.")


if __name__ == "__main__":
    main()
