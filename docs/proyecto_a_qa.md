# QA Log — Proyecto A: Analizador de Seguridad Web (`web_analyzer.py`)

Registro de pruebas ejecutadas el 29/12/2026 verificando cabeceras HTTP de seguridad, validación de certificado SSL/TLS y persistencia en SQLite (`aegishub.db`).

## Resumen de resultados

| URL | HTTP | Puntaje | Emisor SSL | Días restantes | Cabeceras faltantes |
| :--- | :---: | :---: | :--- | :---: | :--- |
| `https://www.youtube.com/` | 200 | **83 / 100** | Google Trust Services | 54 | `Referrer-Policy` |
| `https://github.com/` | 200 | **83 / 100** | Let's Encrypt | 87 | `Permissions-Policy` |
| `https://www.lacaja.com.pe/` | 200 | **0 / 100** | Sectigo Limited | 49 | Todas (6/6) |

## Salida de consola

```text
(.venv) PS D:\Proyectos\AegisHub> python modules/web_analyzer.py
Ingrese la URL a analizar (ej github.com): [https://www.youtube.com/](https://www.youtube.com/)

Análisis de: [https://www.youtube.com/](https://www.youtube.com/) (HTTP 200)
Puntaje de seguridad: 83 / 100
Certificado SSL: Google Trust Services | 54 días restantes

                                        Cabeceras de Seguridad
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Cabecera                  ┃ Estado   ┃ Detalle / Recomendación                                     ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ Strict-Transport-Security │ PRESENTE │ max-age=31536000                                            │
│ Content-Security-Policy   │ PRESENTE │ require-trusted-types-for 'script', base-uri                │
│                           │          │ 'self';object-s...                                          │
│ X-Frame-Options           │ PRESENTE │ SAMEORIGIN                                                  │
│ X-Content-Type-Options    │ PRESENTE │ nosniff                                                     │
│ Permissions-Policy        │ PRESENTE │ ch-ua-arch=*, ch-ua-bitness=*, ch-ua-full-version=*,        │
│                           │          │ ch-ua-f...                                                  │
│ Referrer-Policy           │ AUSENTE  │ Controla qué información de referencia se envía al navegar  │
│                           │          │ a otros sitios.                                             │
└───────────────────────────┴──────────┴─────────────────────────────────────────────────────────────┘
Escaneo guardado en aegishub.db

(.venv) PS D:\Proyectos\AegisHub> python modules/web_analyzer.py
Ingrese la URL a analizar (ej github.com): [https://github.com/](https://github.com/)

Análisis de: [https://github.com/](https://github.com/) (HTTP 200)
Puntaje de seguridad: 83 / 100
Certificado SSL: Let's Encrypt | 87 días restantes

                                        Cabeceras de Seguridad
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Cabecera                  ┃ Estado   ┃ Detalle / Recomendación                                     ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ Strict-Transport-Security │ PRESENTE │ max-age=31536000; includeSubdomains; preload                │
│ Content-Security-Policy   │ PRESENTE │ default-src 'none'; base-uri 'self'; child-src              │
│                           │          │ github.github...                                            │
│ X-Frame-Options           │ PRESENTE │ deny                                                        │
│ X-Content-Type-Options    │ PRESENTE │ nosniff                                                     │
│ Referrer-Policy           │ PRESENTE │ origin-when-cross-origin, strict-origin-when-cross-origin   │
│ Permissions-Policy        │ AUSENTE  │ Permite controlar qué APIs y características del navegador  │
│                           │          │ pueden ser utilizadas por la página.                        │
└───────────────────────────┴──────────┴─────────────────────────────────────────────────────────────┘
Escaneo guardado en aegishub.db

(.venv) PS D:\Proyectos\AegisHub> python modules/web_analyzer.py
Ingrese la URL a analizar (ej github.com): [https://www.lacaja.com.pe/](https://www.lacaja.com.pe/)

Análisis de: [https://www.lacaja.com.pe/](https://www.lacaja.com.pe/) (HTTP 200)
Puntaje de seguridad: 0 / 100
Certificado SSL: Sectigo Limited | 49 días restantes

                             Cabeceras de Seguridad
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Cabecera                  ┃ Estado  ┃ Detalle / Recomendación                ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ Strict-Transport-Security │ AUSENTE │ Activa HSTS para forzar conexiones     │
│                           │         │ HTTPS y proteger contra ataques de     │
│                           │         │ downgrade.                             │
│ Content-Security-Policy   │ AUSENTE │ Define políticas de seguridad para     │
│                           │         │ controlar qué recursos pueden cargarse │
│                           │         │ en la página.                          │
│ X-Frame-Options           │ AUSENTE │ Evita que la página sea cargada en un  │
│                           │         │ iframe, protegiendo contra ataques de  │
│                           │         │ clickjacking.                          │
│ X-Content-Type-Options    │ AUSENTE │ Evita que el navegador interprete      │
│                           │         │ tipos de contenido incorrectos,        │
│                           │         │ protegiendo contra ataques de tipo     │
│                           │         │ MIME.                                  │
│ Referrer-Policy           │ AUSENTE │ Controla qué información de referencia │
│                           │         │ se envía al navegar a otros sitios.    │
│ Permissions-Policy        │ AUSENTE │ Permite controlar qué APIs y           │
│                           │         │ características del navegador pueden   │
│                           │         │ ser utilizadas por la página.          │
└───────────────────────────┴─────────┴────────────────────────────────────────┘
Escaneo guardado en aegishub.db
```

## Evidencia visual

### Análisis 1
![Captura 1](assets/Captura_01.png)

### Análisis 2
![Captura 2](assets/Captura_02.png)