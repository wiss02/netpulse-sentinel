# NetPulse Sentinel

Centro de operaciones de red (**NOC**) ligero y asíncrono diseñado para **monitoreo activo de latencia TCP/HTTP**, auditoría preventiva de **certificados criptográficos SSL/TLS (X.509)** y registro histórico de disponibilidad (*Uptime*) con **Python (`asyncio`, `socket`, `ssl`, `sqlite3`)** y **FastAPI**.

## Problema de Ingeniería que Resuelve

Las caídas silenciosas de microservicios, la degradación de latencia en red y el vencimiento inesperado de certificados HTTPS/TLS generan interrupciones críticas en producción. **NetPulse Sentinel** ejecuta barridos multiprotocolo concurrentes sin requerir privilegios `root` ni agentes pesados, consolidando telemetría de Capa 4 (TCP) y Capa 7 (TLS/HTTP) en un panel NOC en vivo.

## Arquitectura y Módulos

- `app/scanner.py` — Motor asíncrono de sondas TCP (`probe_tcp_port`), inspector de certificados X.509 (`inspect_tls_cert`), verificador HTTP (`probe_http_status`) y persistencia de series de disponibilidad en SQLite.
- `app/main.py` — API REST con FastAPI (`/api/health`, `/api/targets`, `/api/scan`, `/api/history`) y panel web NOC interactivo en modo oscuro con gráfico de latencia en HTML5 Canvas.
- `tests/test_sentinel.py` — Suite automatizada de pruebas unitarias y de integración REST.
- `Dockerfile` — Imagen ligera de producción lista para despliegue continuo en servidores Linux o VPS.

## Niveles de Umbral Operativo

| Capa / Sonda | Estado Óptimo | Advertencia / Degradación | Crítico / Caído |
| :--- | :--- | :--- | :--- |
| **Transporte TCP** | Menos de 250 ms (`ONLINE`) | 250 ms a 800 ms (`DEGRADED`) | Timeout o rechazo (`DOWN`) |
| **Seguridad SSL/TLS** | Más de 30 días (`SECURE`) | 1 a 30 días (`WARNING`) | Vencido o inválido (`EXPIRED`) |
| **Aplicación HTTP/S** | Códigos 200 a 399 (`HEALTHY`) | Respuesta lenta | Error 4xx/5xx o sin conexión (`CRITICAL`) |

## Ejecución Rápida

```bash
pip install -r requirements.txt
pytest -v
uvicorn app.main:app --reload --port 8000
```

Despliegue con contenedor Docker:

```bash
docker build -t netpulse-sentinel .
docker run -d -p 8000:8000 --name netpulse-noc netpulse-sentinel
```

Desarrollado por **Wilson René Chura Quispe** (`@wiss02`) — Ingeniería de Sistemas./TLS con Python, FastAPI y SQLite
