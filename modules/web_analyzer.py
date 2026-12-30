import socket
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests
from rich.console import Console
from rich.table import Table

# Permite importar core.database al ejecutar este archivo directamente
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.database import get_connection, init_db

console = Console()

SECURITY_HEADERS = {
    "Strict-Transport-Security": (
        "Activa HSTS para forzar conexiones HTTPS y proteger contra ataques de"
        " downgrade."
    ),
    "Content-Security-Policy": (
        "Define políticas de seguridad para controlar qué recursos pueden"
        " cargarse en la página."
    ),
    "X-Frame-Options": (
        "Evita que la página sea cargada en un iframe, protegiendo contra"
        " ataques de clickjacking."
    ),
    "X-Content-Type-Options": (
        "Evita que el navegador interprete tipos de contenido incorrectos,"
        " protegiendo contra ataques de tipo MIME."
    ),
    "Referrer-Policy": (
        "Controla qué información de referencia se envía al navegar a otros"
        " sitios."
    ),
    "Permissions-Policy": (
        "Permite controlar qué APIs y características del navegador pueden ser"
        " utilizadas por la página."
    ),
}


def normalize_url(raw_url: str) -> str:
    """Agrega el esquema 'https://' si no está presente en la URL."""
    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def check_ssl_certificate(hostname: str) -> dict:
    """Obtiene el emisor y los días restantes del certificado SSL/TLS."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()

        # Extraer el nombre de la organización emisora
        issuer_dict = dict(x[0] for x in cert.get("issuer", ()))
        issuer = issuer_dict.get("organizationName") or issuer_dict.get(
            "commonName", "Desconocido"
        )

        # Calcular días restantes hasta el vencimiento
        not_after_str = cert.get("notAfter")
        expiry_date = datetime.strptime(
            not_after_str, "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=timezone.utc)
        days_left = (expiry_date - datetime.now(timezone.utc)).days

        return {"issuer": issuer, "days_left": days_left, "valid": days_left >= 0}
    except Exception as exc:
        return {"issuer": f"Error SSL ({exc})", "days_left": -1, "valid": False}


def analyze_headers(raw_url: str) -> dict | None:
    """Analiza las cabeceras HTTP de seguridad y el certificado SSL."""
    url = normalize_url(raw_url)
    parse = urlparse(url)

    if not parse.netloc:
        console.print(f"[red]URL inválida: {raw_url}[/red]")
        return None

    try:
        response = requests.get(url, timeout=10, allow_redirects=True)
    except requests.exceptions.RequestException as exc:
        console.print(f"[red]No se pudo conectar a {url}:[/red] {exc}")
        return None

    headers = response.headers
    present = []
    missing = []

    for header, recommendation in SECURITY_HEADERS.items():
        if header in headers:
            present.append((header, headers[header]))
        else:
            missing.append((header, recommendation))

    total = len(SECURITY_HEADERS)
    score = int((len(present) / total) * 100)

    final_host = urlparse(response.url).hostname or parse.hostname
    ssl_info = (
        check_ssl_certificate(final_host)
        if response.url.startswith("https://")
        else {"issuer": "Sin HTTPS", "days_left": -1, "valid": False}
    )

    return {
        "url": response.url,
        "status_code": response.status_code,
        "score": score,
        "present": present,
        "missing": missing,
        "ssl": ssl_info,
    }


def save_scan_to_db(result: dict) -> None:
    """Guarda el resultado del análisis en la tabla web_scans de SQLite."""
    init_db()
    missing_names = ", ".join(header for header, _ in result["missing"])
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO web_scans (url, score, missing_headers, ssl_issuer, ssl_days_left)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                result["url"],
                result["score"],
                missing_names,
                result["ssl"]["issuer"],
                result["ssl"]["days_left"],
            ),
        )
        conn.commit()


def print_report(result: dict) -> None:
    """Muestra el resultado en consola incluyendo estado SSL."""
    console.print(
        f"\n[bold cyan]Análisis de:[/bold cyan] {result['url']} (HTTP"
        f" {result['status_code']})"
    )

    score_color = (
        "green"
        if result["score"] >= 80
        else "yellow" if result["score"] >= 50 else "red"
    )
    console.print(
        f"[bold]Puntaje de seguridad:[/bold] [{score_color}]{result['score']} /"
        f" 100[/{score_color}]"
    )

    ssl_info = result["ssl"]
    ssl_color = "green" if ssl_info["days_left"] > 15 else "yellow" if ssl_info["days_left"] >= 0 else "red"
    console.print(
        f"[bold]Certificado SSL:[/bold] {ssl_info['issuer']} | "
        f"[{ssl_color}]{ssl_info['days_left']} días restantes[/{ssl_color}]\n"
    )

    table = Table(title="Cabeceras de Seguridad")
    table.add_column("Cabecera", style="bold")
    table.add_column("Estado")
    table.add_column("Detalle / Recomendación")

    for header, value in result["present"]:
        table.add_row(
            header,
            "[green]PRESENTE[/green]",
            value[:60] + ("..." if len(value) > 60 else ""),
        )

    for header, rec in result["missing"]:
        table.add_row(header, "[red]AUSENTE[/red]", rec)

    console.print(table)


if __name__ == "__main__":
    target = input("Ingrese la URL a analizar (ej github.com): ")
    analysis_result = analyze_headers(target)
    if analysis_result:
        save_scan_to_db(analysis_result)
        print_report(analysis_result)
        console.print("[dim]Escaneo guardado en aegishub.db[/dim]\n")