#!/usr/bin/env python3
"""
port_scanner.py — Escáner de puertos TCP con banner grabbing.

USO ÉTICO: solo escanea hosts que te pertenezcan o para los que tengas
autorización explícita. Escanear redes ajenas sin permiso puede ser ilegal.

Ejemplo:
    python3 port_scanner.py 127.0.0.1 --ports 1-1024
    python3 port_scanner.py 192.168.1.10 --ports 22,80,443,8080
"""

import argparse
import socket
import sys
import threading
from datetime import datetime
from queue import Queue

# Puertos comunes y su servicio asociado, para dar contexto en el reporte
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 8080: "HTTP-alt",
}

print_lock = threading.Lock()
open_ports = []


def parse_ports(port_arg: str):
    """Convierte '1-1024' o '22,80,443' en una lista de enteros."""
    ports = set()
    for part in port_arg.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)


def grab_banner(sock: socket.socket) -> str:
    """Intenta leer un banner del servicio (best-effort, no bloqueante por mucho tiempo)."""
    try:
        sock.settimeout(1.0)
        banner = sock.recv(1024).decode(errors="ignore").strip()
        return banner[:120] if banner else ""
    except Exception:
        return ""


def scan_port(target: str, port: int, timeout: float):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((target, port))
        if result == 0:
            service = COMMON_PORTS.get(port, "desconocido")
            banner = grab_banner(sock)
            with print_lock:
                open_ports.append((port, service, banner))
                info = f" | banner: {banner}" if banner else ""
                print(f"[+] Puerto {port:>5}/tcp ABIERTO  ({service}){info}")
    except Exception:
        pass
    finally:
        sock.close()


def worker(target: str, timeout: float, queue: Queue):
    while not queue.empty():
        port = queue.get()
        scan_port(target, port, timeout)
        queue.task_done()


def main():
    parser = argparse.ArgumentParser(description="Escáner de puertos TCP con banner grabbing.")
    parser.add_argument("target", help="Host o IP a escanear (usa solo hosts propios/autorizados)")
    parser.add_argument("--ports", default="1-1024", help="Rango o lista de puertos, ej: 1-1024 o 22,80,443")
    parser.add_argument("--threads", type=int, default=100, help="Número de hilos concurrentes (default: 100)")
    parser.add_argument("--timeout", type=float, default=0.5, help="Timeout por puerto en segundos (default: 0.5)")
    args = parser.parse_args()

    try:
        target_ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"[!] No se pudo resolver el host: {args.target}")
        sys.exit(1)

    ports = parse_ports(args.ports)
    print(f"Escaneando {args.target} ({target_ip})")
    print(f"Puertos: {len(ports)} | Hilos: {args.threads} | Inicio: {datetime.now().strftime('%H:%M:%S')}\n")

    queue = Queue()
    for p in ports:
        queue.put(p)

    threads = []
    for _ in range(min(args.threads, len(ports) or 1)):
        t = threading.Thread(target=worker, args=(target_ip, args.timeout, queue), daemon=True)
        t.start()
        threads.append(t)

    for t in threads:
        t.join()

    print(f"\nEscaneo completo: {len(open_ports)} puerto(s) abierto(s) de {len(ports)} analizados.")


if __name__ == "__main__":
    main()
