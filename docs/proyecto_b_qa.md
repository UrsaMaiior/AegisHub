# QA Log — Proyecto B: Monitor de Red Local (`network_monitor.py`)

Registro de pruebas ejecutadas el 30/12/2026 verificando el descubrimiento ARP con Scapy en la subred `192.168.0.0/24`, persistencia en SQLite (`aegishub.db`) y gestión de estados (`CONOCIDO`, `SOSPECHA` y `DESCONOCIDO`).

## Resumen de pruebas ejecutadas

| Prueba | Acción realizada | Resultado esperado | Estado |
| :--- | :--- | :--- | :---: |
| **Prueba 1** | Escaneo inicial en limpio + autorización múltiple (`1, 2, 3, 4, 5, 7, 9`) usando alias por defecto | 9 equipos detectados; los 7 seleccionados pasan a `CONOCIDO` y los 2 restantes quedan `DESCONOCIDO` | OK |
| **Prueba 2** | Revocación de estado sobre `#6` (`192.168.0.173`, `8c:2a:85:87:96:81`) | El dispositivo vuelve de `CONOCIDO` a `DESCONOCIDO` en el siguiente escaneo | OK |
| **Prueba 3** | Marcado múltiple (`6, 7, 8`) como sospecha/seguimiento con la nota `Seguimiento` | Los 3 dispositivos sin hostname (`N/A`) pasan a `SOSPECHA (Seguimiento)` | OK |

---

## Salida de consola

### Prueba 1: Escaneo inicial y autorización por grupo

```text
(.venv) PS D:\Proyectos\AegisHub> python modules/network_monitor.py

Escaneando 192.168.0.0/24...

Escaneo de red local: 192.168.0.0/24
Dispositivos detectados: 9

                           Dispositivos Activos en Red                           
┏━━━┳━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━┓
┃ # ┃ IP            ┃ MAC               ┃ Hostname                ┃ Estado      ┃
┡━━━╇━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━┩
│ 1 │ 192.168.0.1   │ f0:4b:8a:66:2f:cf │ arrisatom               │ DESCONOCIDO │
│ 2 │ 192.168.0.23  │ 44:f7:9f:7d:cb:7b │ Raccoon                 │ DESCONOCIDO │
│ 3 │ 192.168.0.27  │ 4a:43:e2:df:e5:a8 │ A56-de-Luis-Antonio-11  │ DESCONOCIDO │
│ 4 │ 192.168.0.155 │ 36:bc:e5:2f:d3:07 │ motorola-edge-50-fusion │ DESCONOCIDO │
│ 5 │ 192.168.0.156 │ aa:9f:65:c1:f6:47 │ Redmi-Pad-Pro           │ DESCONOCIDO │
│ 6 │ 192.168.0.170 │ f4:fc:49:41:d4:2c │ N/A                     │ DESCONOCIDO │
│ 7 │ 192.168.0.173 │ 8c:2a:85:87:96:81 │ N/A                     │ DESCONOCIDO │
│ 8 │ 192.168.0.221 │ cc:22:93:0c:51:59 │ N/A                     │ DESCONOCIDO │
│ 9 │ 192.168.0.224 │ 1e:5a:3c:61:a6:7b │ moto-g54-5G             │ DESCONOCIDO │
└───┴───────────────┴───────────────────┴─────────────────────────┴─────────────┘
Resultados guardados en aegishub.db

Opciones: [1] Autorizar | [2] Marcar sospecha/seguimiento | [3] Revocar estado | [4] Volver a escanear | [5] Salir
Elige una opción: 1
Ejemplos: '2' (uno) | '1, 3, 5' (varios) | '1-3' (rango) | 'todos' (toda la lista)
Número(s) a autorizar (#1-9): 1, 2, 3, 4, 5, 7, 9
✓ 192.168.0.1 guardado como CONOCIDO (arrisatom).
✓ 192.168.0.23 guardado como CONOCIDO (Raccoon).
✓ 192.168.0.27 guardado como CONOCIDO (A56-de-Luis-Antonio-11).
✓ 192.168.0.155 guardado como CONOCIDO (motorola-edge-50-fusion).
✓ 192.168.0.156 guardado como CONOCIDO (Redmi-Pad-Pro).
✓ 192.168.0.173 guardado como CONOCIDO (Equipo-192.168.0.173).
✓ 192.168.0.224 guardado como CONOCIDO (moto-g54-5G).

Escaneando 192.168.0.0/24...

Escaneo de red local: 192.168.0.0/24
Dispositivos detectados: 9

                                      Dispositivos Activos en Red                                       
┏━━━┳━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ # ┃ IP            ┃ MAC               ┃ Hostname                ┃ Estado                             ┃
┡━━━╇━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ 1 │ 192.168.0.1   │ f0:4b:8a:66:2f:cf │ arrisatom               │ CONOCIDO (arrisatom)               │
│ 2 │ 192.168.0.23  │ 44:f7:9f:7d:cb:7b │ Raccoon                 │ CONOCIDO (Raccoon)                 │
│ 3 │ 192.168.0.27  │ 4a:43:e2:df:e5:a8 │ A56-de-Luis-Antonio-11  │ CONOCIDO (A56-de-Luis-Antonio-11)  │
│ 4 │ 192.168.0.155 │ 36:bc:e5:2f:d3:07 │ motorola-edge-50-fusion │ CONOCIDO (motorola-edge-50-fusion) │
│ 5 │ 192.168.0.156 │ aa:9f:65:c1:f6:47 │ Redmi-Pad-Pro           │ CONOCIDO (Redmi-Pad-Pro)           │
│ 6 │ 192.168.0.170 │ f4:fc:49:41:d4:2c │ N/A                     │ DESCONOCIDO                        │
│ 7 │ 192.168.0.173 │ 8c:2a:85:87:96:81 │ N/A                     │ CONOCIDO (Equipo-192.168.0.173)    │
│ 8 │ 192.168.0.221 │ cc:22:93:0c:51:59 │ N/A                     │ DESCONOCIDO                        │
│ 9 │ 192.168.0.224 │ 1e:5a:3c:61:a6:7b │ moto-g54-5G             │ CONOCIDO (moto-g54-5G)             │
└───┴───────────────┴───────────────────┴─────────────────────────┴────────────────────────────────────┘
Resultados guardados en aegishub.db
```

### Prueba 2: Revocación de estado

```text
Opciones: [1] Autorizar | [2] Marcar sospecha/seguimiento | [3] Revocar estado | [4] Volver a escanear | [5] Salir
Elige una opción: 3
Ejemplos: '2' (uno) | '1, 3, 5' (varios) | '1-3' (rango) | 'todos' (toda la lista)
Número(s) a revocar (#1-8): 6
✕ Estado revocado para 192.168.0.173 (8c:2a:85:87:96:81).

Escaneando 192.168.0.0/24...

Escaneo de red local: 192.168.0.0/24
Dispositivos detectados: 8

                                      Dispositivos Activos en Red                                       
┏━━━┳━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ # ┃ IP            ┃ MAC               ┃ Hostname                ┃ Estado                             ┃
┡━━━╇━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ 1 │ 192.168.0.1   │ f0:4b:8a:66:2f:cf │ arrisatom               │ CONOCIDO (arrisatom)               │
│ 2 │ 192.168.0.23  │ 44:f7:9f:7d:cb:7b │ Raccoon                 │ CONOCIDO (Raccoon)                 │
│ 3 │ 192.168.0.27  │ 4a:43:e2:df:e5:a8 │ A56-de-Luis-Antonio-11  │ CONOCIDO (A56-de-Luis-Antonio-11)  │
│ 4 │ 192.168.0.155 │ 36:bc:e5:2f:d3:07 │ motorola-edge-50-fusion │ CONOCIDO (motorola-edge-50-fusion) │
│ 5 │ 192.168.0.156 │ aa:9f:65:c1:f6:47 │ Redmi-Pad-Pro           │ CONOCIDO (Redmi-Pad-Pro)           │
│ 6 │ 192.168.0.170 │ f4:fc:49:41:d4:2c │ N/A                     │ DESCONOCIDO                        │
│ 7 │ 192.168.0.173 │ 8c:2a:85:87:96:81 │ N/A                     │ DESCONOCIDO                        │
│ 8 │ 192.168.0.221 │ cc:22:93:0c:51:59 │ N/A                     │ DESCONOCIDO                        │
└───┴───────────────┴───────────────────┴─────────────────────────┴────────────────────────────────────┘
Resultados guardados en aegishub.db
```

### Prueba 3: Marcado múltiple como sospecha / seguimiento

```text
Opciones: [1] Autorizar | [2] Marcar sospecha/seguimiento | [3] Revocar estado | [4] Volver a escanear | [5] Salir
Elige una opción: 2
Ejemplos: '2' (uno) | '1, 3, 5' (varios) | '1-3' (rango) | 'todos' (toda la lista)
Número(s) a marcar (#1-9): 6, 7, 8
Motivo o nota para #6 f4:fc:49:41:d4:2c (N/A) [Enter = 'En revisión']: Seguimiento 
! 192.168.0.170 marcado como SOSPECHA (Seguimiento).
Motivo o nota para #7 8c:2a:85:87:96:81 (N/A) [Enter = 'En revisión']: Seguimiento
! 192.168.0.173 marcado como SOSPECHA (Seguimiento).
Motivo o nota para #8 cc:22:93:0c:51:59 (N/A) [Enter = 'En revisión']: Seguimiento
! 192.168.0.221 marcado como SOSPECHA (Seguimiento).

Escaneando 192.168.0.0/24...

Escaneo de red local: 192.168.0.0/24
Dispositivos detectados: 6

                                     Dispositivos Activos en Red                                      
┏━━━┳━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ # ┃ IP            ┃ MAC               ┃ Hostname               ┃ Estado                            ┃
┡━━━╇━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ 1 │ 192.168.0.1   │ f0:4b:8a:66:2f:cf │ arrisatom              │ CONOCIDO (arrisatom)              │
│ 2 │ 192.168.0.23  │ 44:f7:9f:7d:cb:7b │ Raccoon                │ CONOCIDO (Raccoon)                │
│ 3 │ 192.168.0.27  │ 4a:43:e2:df:e5:a8 │ A56-de-Luis-Antonio-11 │ CONOCIDO (A56-de-Luis-Antonio-11) │
│ 4 │ 192.168.0.170 │ f4:fc:49:41:d4:2c │ N/A                    │ SOSPECHA (Seguimiento)            │
│ 5 │ 192.168.0.173 │ 8c:2a:85:87:96:81 │ N/A                    │ SOSPECHA (Seguimiento)            │
│ 6 │ 192.168.0.221 │ cc:22:93:0c:51:59 │ N/A                    │ SOSPECHA (Seguimiento)            │
└───┴───────────────┴───────────────────┴────────────────────────┴───────────────────────────────────┘
Resultados guardados en aegishub.db
```

## Evidencia visual

*(Opcional: si guardaste tus capturas en `docs/assets/`, enlázalas aquí)*

```markdown
### Prueba 1: Autorización por grupo
![Prueba 1](assets/network_prueba_1.png)

### Prueba 2: Revocación de estado
![Prueba 2](assets/network_prueba_2.png)

### Prueba 3: Marcado de sospecha / seguimiento
![Prueba 3](assets/network_prueba_3.png)
```