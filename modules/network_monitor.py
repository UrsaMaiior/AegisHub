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


def get_device_registry() -> dict[str, tuple[str, int]]:
    """Obtiene {mac_address: (alias, is_trusted)} desde SQLite."""
    init_db()
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT mac_address, alias, is_trusted FROM known_devices WHERE is_trusted IN (1, 2)"
        ).fetchall()
    return {
        row["mac_address"].lower(): (row["alias"], row["is_trusted"])
        for row in rows
    }


def set_device_status(mac: str, alias: str, status_code: int) -> None:
    """Registra o actualiza el estado: 1 = CONOCIDO, 2 = SOSPECHA/SEGUIMIENTO."""
    init_db()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO known_devices (mac_address, alias, is_trusted)
            VALUES (?, ?, ?)
            ON CONFLICT(mac_address) DO UPDATE SET
                alias = excluded.alias,
                is_trusted = excluded.is_trusted
            """,
            (mac.lower(), alias.strip(), status_code),
        )
        conn.commit()


def revoke_device(mac: str) -> None:
    """Revoca autorización o marca de seguimiento (vuelve a DESCONOCIDO)."""
    init_db()
    with get_connection() as conn:
        conn.execute(
            "UPDATE known_devices SET is_trusted = 0 WHERE mac_address = ?",
            (mac.lower(),),
        )
        conn.commit()


def scan_network(subnet: str) -> list[dict]:
    """Escanea la red local usando peticiones ARP."""
    arp_request = ARP(pdst=subnet)
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = broadcast / arp_request

    answered, _ = srp(packet, timeout=2, retry=1)
    registry = get_device_registry()
    devices = []

    for _, received in answered:
        ip = received.psrc
        mac = received.hwsrc.lower()
        hostname = resolve_hostname(ip)

        if mac in registry:
            alias, code = registry[mac]
            if code == 1:
                status = f"CONOCIDO ({alias})"
            else:
                status = f"SOSPECHA ({alias})"
        else:
            status = "DESCONOCIDO"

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
    """Muestra los dispositivos encontrados en una tabla en consola sin recortar MAC."""
    console.print(f"\n[bold cyan]Escaneo de red local:[/bold cyan] {subnet}")
    console.print(f"[bold]Dispositivos detectados:[/bold] {len(devices)}\n")

    table = Table(title="Dispositivos Activos en Red")
    table.add_column("#", style="dim", justify="right")
    table.add_column("IP", style="bold", no_wrap=True)
    table.add_column("MAC", no_wrap=True)
    table.add_column("Hostname")
    table.add_column("Estado")

    for idx, d in enumerate(devices, start=1):
        if d["status"].startswith("CONOCIDO"):
            color = "green"
        elif d["status"].startswith("SOSPECHA"):
            color = "bold red"
        else:
            color = "yellow"

        table.add_row(
            str(idx),
            d["ip"],
            d["mac"],
            d["hostname"],
            f"[{color}]{d['status']}[/{color}]",
        )

    console.print(table)


def parse_selection(raw_input: str, max_len: int) -> list[int]:
    """Convierte entradas como '1, 3, 5', '1-3' o 'todos' en una lista de índices (0-based)."""
    raw_input = raw_input.strip().lower()
    if raw_input in ("todos", "all", "*"):
        return list(range(max_len))

    indices = set()
    for part in raw_input.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            bounds = part.split("-", 1)
            if bounds[0].strip().isdigit() and bounds[1].strip().isdigit():
                start, end = int(bounds[0]), int(bounds[1])
                for n in range(min(start, end), max(start, end) + 1):
                    if 1 <= n <= max_len:
                        indices.add(n - 1)
        elif part.isdigit():
            n = int(part)
            if 1 <= n <= max_len:
                indices.add(n - 1)

    return sorted(indices)


def prompt_selection(found: list[dict], action_label: str) -> list[int]:
    """Muestra ejemplos de selección y devuelve los índices elegidos."""
    console.print(
        "[dim]Ejemplos: '2' (uno) | '1, 3, 5' (varios) | '1-3' (rango) |"
        " 'todos' (toda la lista)[/dim]"
    )
    raw_sel = input(f"Número(s) a {action_label} (#1-{len(found)}): ").strip()
    selected = parse_selection(raw_sel, len(found))
    if not selected:
        console.print("[red]Selección inválida.[/red]")
    return selected


def run_monitor() -> None:
    subnet = get_local_subnet()
    while True:
        console.print(f"\n[dim]Escaneando {subnet}...[/dim]")
        found = scan_network(subnet)
        save_network_scan(found)
        print_report(subnet, found)
        console.print("[dim]Resultados guardados en aegishub.db[/dim]\n")

        console.print(
            "[bold]Opciones:[/bold] "
            "[1] Autorizar | "
            "[2] Marcar sospecha/seguimiento | "
            "[3] Revocar estado | "
            "[4] Volver a escanear | "
            "[5] Salir"
        )
        choice = input("Elige una opción: ").strip()

        if choice == "1":
            if not found:
                console.print("[yellow]No hay dispositivos para autorizar.[/yellow]")
                continue
            for idx in prompt_selection(found, "autorizar"):
                target = found[idx]
                default_alias = (
                    target["hostname"]
                    if target["hostname"] != "N/A"
                    else f"Equipo-{target['ip']}"
                )
                alias = input(
                    f"Alias para #{idx + 1} {target['mac']} ({target['hostname']})"
                    f" [Enter = '{default_alias}']: "
                ).strip()
                final_alias = alias if alias else default_alias
                set_device_status(target["mac"], final_alias, 1)
                console.print(
                    f"[green]✓ {target['ip']} guardado como CONOCIDO ({final_alias}).[/green]"
                )

        elif choice == "2":
            if not found:
                console.print("[yellow]No hay dispositivos para marcar.[/yellow]")
                continue
            for idx in prompt_selection(found, "marcar"):
                target = found[idx]
                note = input(
                    f"Motivo o nota para #{idx + 1} {target['mac']} ({target['hostname']})"
                    " [Enter = 'En revisión']: "
                ).strip()
                final_note = note if note else "En revisión"
                set_device_status(target["mac"], final_note, 2)
                console.print(
                    f"[bold red]! {target['ip']} marcado como SOSPECHA ({final_note}).[/bold red]"
                )

        elif choice == "3":
            if not found:
                console.print("[yellow]No hay dispositivos en la lista.[/yellow]")
                continue
            for idx in prompt_selection(found, "revocar"):
                target = found[idx]
                if not target["status"].startswith("DESCONOCIDO"):
                    revoke_device(target["mac"])
                    console.print(
                        f"[yellow]✕ Estado revocado para {target['ip']} ({target['mac']}).[/yellow]"
                    )
                else:
                    console.print(
                        f"[dim]- {target['ip']} ya estaba como DESCONOCIDO.[/dim]"
                    )

        elif choice == "4":
            continue
        else:
            break


if __name__ == "__main__":
    run_monitor()