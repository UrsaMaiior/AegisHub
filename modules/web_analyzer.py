from urllib.parse import urlparse
import requests
from rich.console import Console
from rich.table import Table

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


def analyze_headers(raw_url: str) -> dict | None:
  """Analiza las cabeceras HTTP de seguridad de una URL."""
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

  return {
      "url": response.url,
      "status_code": response.status_code,
      "score": score,
      "present": present,
      "missing": missing,
  }


def print_report(result: dict) -> None:
  """Muestra el resultado en una tabla limpia en consola."""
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
      f" 100[/{score_color}]\n"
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
    print_report(analysis_result)