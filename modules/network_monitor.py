import socket
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table
from scapy.all import ARP, Ether, conf, srp

# Permite importar core.database al ejecutar este archivo directamente
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.database import get_connection, init_db

console = Console()
conf.verb = 0  # Silencia los logs internos de Scapy


def get_local_subnet() -> str:
    """Detecta la IP local de salida y devuelve la subred /24."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
    parts = local_ip.split(".")
    return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"


def resolve_hostname(ip: str) -> str:
    """Intenta resolver el nombre del dispositivo; si no responde, devuelve 'N/A'."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except socket.herror:
        return "N/A"


def get_known_devices() -> dict[str, str]:
    """Obtiene el diccionario {mac_address: alias} desde SQLite."""
    init_db()
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT mac_address, alias FROM known_devices WHERE is_trusted = 1"
        ).fetchall()
    return {row["mac_address"].lower(): row["alias"] for row in rows}


def scan_network(subnet: str) -> list[dict]:
    """Escanea la red local usando peticiones ARP."""
    arp_request = ARP(pdst=subnet)
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = broadcast / arp_request

    answered, _ = srp(packet, timeout=2, retry=1)
    known = get_known_devices()
    devices = []

    for _, received in answered:
        ip = received.psrc
        mac = received.hwsrc.lower()
        hostname = resolve_hostname(ip)
        alias = known.get(mac)
        status = f"CONOCIDO ({alias})" if alias else "DESCONOCIDO"

        devices.append({
            "ip": ip,
            "mac": mac,
            "hostname": hostname,
            "status": status,
        })

    return sorted(devices, key=lambda d: list(map(int, d["ip"].split("."))))


def save_network_scan(devices: list[dict]) -> None:
    """Guarda los dispositivos detectados en la tabla network_scans."""
    init_db()
    with get_connection() as conn:
        conn.executemany(
            """
            INSERT INTO network_scans (mac_address, ip_address, hostname, status)
            VALUES (?, ?, ?, ?)
            """,
            [(d["mac"], d["ip"], d["hostname"], d["status"]) for d in devices],
        )
        conn.commit()


def print_report(subnet: str, devices: list[dict]) -> None:
    """Muestra los dispositivos encontrados en una tabla en consola."""
    console.print(f"\n[bold cyan]Escaneo de red local:[/bold cyan] {subnet}")
    console.print(f"[bold]Dispositivos detectados:[/bold] {len(devices)}\n")

    table = Table(title="Dispositivos Activos en Red")
    table.add_column("IP", style="bold")
    table.add_column("MAC")
    table.add_column("Hostname")
    table.add_column("Estado")

    for d in devices:
        color = "green" if d["status"].startswith("CONOCIDO") else "yellow"
        table.add_row(
            d["ip"],
            d["mac"],
            d["hostname"],
            f"[{color}]{d['status']}[/{color}]",
        )

    console.print(table)


if __name__ == "__main__":
    subnet = get_local_subnet()
    console.print(f"[dim]Escaneando {subnet}...[/dim]")
    found = scan_network(subnet)
    save_network_scan(found)
    print_report(subnet, found)
    console.print("[dim]Resultados guardados en aegishub.db[/dim]\n")