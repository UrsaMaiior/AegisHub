# AegisHub

Toolkit modular de ciberseguridad desarrollado en Python con interfaz en consola (`rich`) y persistencia local en SQLite (`aegishub.db`).

## Módulos incluidos

### 1. Analizador de Seguridad Web (`modules/web_analyzer.py`)
- Audita 6 cabeceras HTTP de seguridad (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` y `Permissions-Policy`).
- Calcula un puntaje de seguridad sobre **100**.
- Valida el certificado **SSL/TLS** mostrando el emisor y los días restantes antes del vencimiento.
- Guarda cada análisis en la tabla `web_scans`.

### 2. Monitor de Red Local (`modules/network_monitor.py`)
- Descubre dispositivos activos en la subred local (`/24`) mediante peticiones **ARP** con `scapy`.
- Resuelve *hostnames* cuando la red lo permite y muestra IP y MAC sin recortes.
- Permite gestionar estados en la tabla `known_devices` (individual, por lista, rango o `todos`):
  - **CONOCIDO**: dispositivo autorizado con alias.
  - **SOSPECHA**: marcado para seguimiento con nota personalizada.
  - **DESCONOCIDO**: sin registrar o con estado revocado.
- Registra el historial en la tabla `network_scans`.

## Tecnologías

- **Python 3**
- **Requests** — peticiones HTTP/HTTPS
- **Scapy** — escaneo ARP en red local
- **Rich** — tablas y paneles en consola
- **SQLite3** — persistencia local (`aegishub.db`)

## Requisitos previos (Windows)

Para usar el **Monitor de Red Local** en Windows es necesario instalar **Npcap** (`https://npcap.com/#download`) marcando la casilla:
> `Install Npcap in WinPcap API-compatible Mode`

## Instalación y uso

```powershell
# 1. Clonar el repositorio
git clone [https://github.com/UrsaMaiior/AegisHub.git](https://github.com/UrsaMaiior/AegisHub.git)
cd AegisHub

# 2. Crear y activar el entorno virtual
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Instalar dependencias
pip install -r requirements.txt

# 4. Ejecutar el menú principal
python main.py
```

## Estructura del proyecto

```text
AegisHub/
├── core/
│   └── database.py          # Esquema y conexión SQLite
├── modules/
│   ├── web_analyzer.py      # Proyecto A: Analizador HTTP y SSL
│   └── network_monitor.py   # Proyecto B: Monitor de red local ARP
├── docs/
│   ├── assets/              # Capturas de evidencia QA
│   ├── proyecto_a_qa.md     # Log QA del Analizador Web
│   └── proyecto_b_qa.md     # Log QA del Monitor de Red
├── main.py                  # Menú principal unificado
├── requirements.txt
└── README.md
```

## Evidencia QA

- [QA Log — Proyecto A (Analizador Web)](docs/proyecto_a_qa.md)
- [QA Log — Proyecto B (Monitor de Red Local)](docs/proyecto_b_qa.md)