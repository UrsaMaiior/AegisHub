import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "aegishub.db"


def get_connection() -> sqlite3.Connection:
  """Retorna una conexión a la base de datos SQLite de AegisHub."""
  conn = sqlite3.connect(DB_PATH)
  conn.row_factory = sqlite3.Row
  return conn


def init_db() -> None:
  """Crea las tablas base si aún no existen."""
  with get_connection() as conn:
    cursor = conn.cursor()

    # Proyecto A: Analizador de Cabeceras HTTP y SSL
    cursor.execute("""
            CREATE TABLE IF NOT EXISTS web_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                score INTEGER NOT NULL,
                missing_headers TEXT,
                ssl_issuer TEXT,
                ssl_days_left INTEGER,
                scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

    # Proyecto B: Dispositivos conocidos / autorizados en red local
    cursor.execute("""
            CREATE TABLE IF NOT EXISTS known_devices (
                mac_address TEXT PRIMARY KEY,
                alias TEXT NOT NULL,
                is_trusted INTEGER DEFAULT 1,
                first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

    # Proyecto B: Historial de escaneos de red
    cursor.execute("""
            CREATE TABLE IF NOT EXISTS network_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mac_address TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                hostname TEXT,
                status TEXT NOT NULL,
                scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

    conn.commit()


if __name__ == "__main__":
  init_db()
  print(f"Base de datos inicializada correctamente en: {DB_PATH}")