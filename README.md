# 🔐 Cybersecurity Toolkit

Conjunto de herramientas en Python para tareas básicas de seguridad ofensiva y defensiva: escaneo de puertos, evaluación de contraseñas y detección de fuerza bruta en logs de autenticación.

> ⚠️ **Uso ético:** el escáner de puertos solo debe usarse contra hosts propios o con autorización explícita. Escanear redes de terceros sin permiso puede ser ilegal en tu jurisdicción.

## 🧰 Herramientas incluidas

### 1. `port_scanner.py`
Escáner de puertos TCP multi-hilo con banner grabbing (intenta identificar el servicio que corre en cada puerto abierto).

```bash
python3 port_scanner.py 127.0.0.1 --ports 1-1024
python3 port_scanner.py 192.168.1.10 --ports 22,80,443,8080 --threads 200
```

### 2. `password_strength_checker.py`
Evalúa la fortaleza de una contraseña por entropía, patrones débiles y comparación contra una lista de contraseñas comunes/filtradas.

```bash
python3 password_strength_checker.py --password "MiClave123!"
# o, sin pasar la contraseña como argumento (más seguro, no queda en el historial de la shell):
python3 password_strength_checker.py
```

### 3. `log_anomaly_detector.py`
Analiza un log de autenticación estilo OpenSSH (`/var/log/auth.log`) y detecta posibles ataques de fuerza bruta: IPs con muchos intentos fallidos en una ventana de tiempo corta.

```bash
python3 generate_sample_log.py        # genera sample_auth.log con datos SINTÉTICOS de prueba
python3 log_anomaly_detector.py sample_auth.log --threshold 10 --window 5
```

## 📦 Requisitos

Solo librería estándar de Python 3.8+. No requiere `pip install`.

## 📁 Estructura

```
cybersecurity-toolkit/
├── port_scanner.py
├── password_strength_checker.py
├── log_anomaly_detector.py
├── generate_sample_log.py
└── README.md
```

## 🗺️ Próximos pasos

- Agregar detección de escaneo de puertos (contraparte defensiva del escáner)
- Exportar reportes del escáner a JSON/CSV
- Integrar con la API de Have I Been Pwned (k-anonimato) para verificar filtraciones reales sin exponer la contraseña completa
