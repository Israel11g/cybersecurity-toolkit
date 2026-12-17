#!/usr/bin/env python3
"""
password_strength_checker.py — Evalúa la fortaleza de una contraseña
usando entropía, patrones comunes y comparación contra una lista de
contraseñas filtradas frecuentemente (offline, no consulta APIs externas).

Uso:
    python3 password_strength_checker.py
    python3 password_strength_checker.py --password "MiClave123!"
"""

import argparse
import getpass
import math
import re
import string

# Lista corta de contraseñas comunes/filtradas para demo.
# En producción se usaría un dataset real como rockyou.txt o la API de
# "Have I Been Pwned" (k-anonimato), sin enviar la contraseña completa.
COMMON_PASSWORDS = {
    "123456", "password", "12345678", "qwerty", "123456789",
    "12345", "1234", "111111", "1234567", "dragon",
    "123123", "baseball", "abc123", "football", "monkey",
    "letmein", "696969", "shadow", "master", "666666",
    "qwertyuiop", "123321", "mustang", "123qwe", "password1",
}


def calculate_entropy(password: str) -> float:
    """Entropía aproximada en bits, según el tamaño del alfabeto usado."""
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(rf"[{re.escape(string.punctuation)}]", password):
        pool += len(string.punctuation)
    if pool == 0:
        return 0.0
    return len(password) * math.log2(pool)


def check_patterns(password: str) -> list:
    """Detecta patrones débiles comunes."""
    issues = []
    if re.search(r"(.)\1{2,}", password):
        issues.append("Contiene caracteres repetidos 3+ veces seguidas (ej: 'aaa')")
    if re.search(r"(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef)", password.lower()):
        issues.append("Contiene una secuencia obvia (ej: '1234', 'abcd')")
    if password.lower() in COMMON_PASSWORDS:
        issues.append("Está en la lista de contraseñas más filtradas/usadas")
    if len(password) < 8:
        issues.append("Tiene menos de 8 caracteres")
    if password.isdigit() or password.isalpha():
        issues.append("Usa un solo tipo de carácter (solo letras o solo números)")
    return issues


def classify(entropy: float, issues: list) -> str:
    if issues and any("filtradas" in i or "menos de 8" in i for i in issues):
        return "MUY DÉBIL"
    if entropy < 28:
        return "DÉBIL"
    if entropy < 50:
        return "MODERADA"
    if entropy < 70:
        return "FUERTE"
    return "MUY FUERTE"


def analyze(password: str):
    entropy = calculate_entropy(password)
    issues = check_patterns(password)
    strength = classify(entropy, issues)

    print(f"\nLongitud:        {len(password)} caracteres")
    print(f"Entropía estimada: {entropy:.1f} bits")
    print(f"Clasificación:    {strength}")

    if issues:
        print("\nProblemas detectados:")
        for issue in issues:
            print(f"  - {issue}")
    else:
        print("\nNo se detectaron patrones débiles comunes.")

    print("\nRecomendaciones:")
    print("  - Usa una frase larga (passphrase) de 4+ palabras en vez de una palabra con sustituciones")
    print("  - Combina mayúsculas, minúsculas, números y símbolos")
    print("  - No reutilices contraseñas entre servicios; usa un gestor de contraseñas")


def main():
    parser = argparse.ArgumentParser(description="Evalúa la fortaleza de una contraseña.")
    parser.add_argument("--password", help="Contraseña a evaluar (si se omite, se pide de forma oculta)")
    args = parser.parse_args()

    password = args.password or getpass.getpass("Ingresa la contraseña a evaluar (no se mostrará): ")
    analyze(password)


if __name__ == "__main__":
    main()
