#!/usr/bin/env python3
"""
generate_sample_log.py — Genera un archivo sample_auth.log SINTÉTICO
(datos inventados, no de un sistema real) para poder probar
log_anomaly_detector.py sin depender de logs reales.
"""

import random
from datetime import datetime, timedelta

NORMAL_IPS = ["192.168.1.10", "192.168.1.11", "192.168.1.12", "10.0.0.5"]
ATTACKER_IPS = ["203.0.113.44", "198.51.100.23"]
USERS = ["jperez", "mgomez", "admin", "root", "svc_backup"]


def make_line(ts: datetime, ip: str, user: str, success: bool) -> str:
    status = "Accepted password" if success else "Failed password"
    return f"{ts.strftime('%b %d %H:%M:%S')} server sshd[1234]: {status} for {user} from {ip} port 51822 ssh2"


def main():
    lines = []
    start = datetime(2026, 9, 24, 8, 0, 0)

    # Tráfico normal: logins ocasionales exitosos
    t = start
    for _ in range(20):
        t += timedelta(minutes=random.randint(2, 15))
        ip = random.choice(NORMAL_IPS)
        user = random.choice(USERS[:3])
        lines.append(make_line(t, ip, user, success=True))

    # Ataque de fuerza bruta: muchos intentos fallidos desde una IP en poco tiempo
    t = start + timedelta(hours=1)
    for _ in range(60):
        t += timedelta(seconds=random.randint(1, 5))
        lines.append(make_line(t, ATTACKER_IPS[0], "admin", success=False))

    # Segundo atacante, más lento pero constante
    t = start + timedelta(hours=2)
    for _ in range(15):
        t += timedelta(minutes=1)
        lines.append(make_line(t, ATTACKER_IPS[1], "root", success=False))

    lines.sort()  # orden cronológico aproximado
    with open("sample_auth.log", "w") as f:
        f.write("\n".join(lines) + "\n")

    print(f"Generado sample_auth.log con {len(lines)} líneas (datos sintéticos).")


if __name__ == "__main__":
    main()
