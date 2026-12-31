from rich.console import Console
from rich.panel import Panel

from core.database import init_db
from modules import network_monitor, web_analyzer

console = Console()


def show_banner() -> None:
    console.print(
        Panel.fit(
            "[bold cyan]AegisHub[/bold cyan] — Toolkit Modular de Ciberseguridad\n"
            "[dim]Análisis Web (HTTP/SSL) • Monitoreo de Red Local (ARP)[/dim]",
            border_style="cyan",
        )
    )


def run_web_analyzer() -> None:
    target = input("\nIngrese la URL a analizar (ej github.com): ").strip()
    if not target:
        console.print("[yellow]URL vacía. Volviendo al menú...[/yellow]")
        return
    analysis_result = web_analyzer.analyze_headers(target)
    if analysis_result:
        web_analyzer.save_scan_to_db(analysis_result)
        web_analyzer.print_report(analysis_result)
        console.print("[dim]Escaneo guardado en aegishub.db[/dim]\n")


def main() -> None:
    init_db()
    while True:
        console.print()
        show_banner()
        console.print("[bold]1.[/bold] Analizador de Seguridad Web (HTTP & SSL)")
        console.print("[bold]2.[/bold] Monitor de Red Local (ARP & Dispositivos)")
        console.print("[bold]3.[/bold] Salir\n")

        choice = input("Elige una opción (1-3): ").strip()

        if choice == "1":
            run_web_analyzer()
        elif choice == "2":
            network_monitor.run_monitor()
        elif choice == "3":
            console.print("[dim]Saliendo de AegisHub...[/dim]")
            break
        else:
            console.print("[red]Opción inválida. Elige 1, 2 o 3.[/red]")


if __name__ == "__main__":
    main()