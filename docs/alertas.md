# Alertas

El cliente elige en **Ajustes → Alertas** a dónde avisarle (webhook, correo) y de qué
eventos. La pantalla **Alertas** de la consola muestra las activas y el historial de
avisos enviados, con el resultado de cada canal.

## Eventos

| Evento | De dónde sale | Se activa cuando | Se resuelve cuando |
|---|---|---|---|
| `despliegue_fallido` | historial de despliegues del cliente | el último despliegue terminado (ok o error) falló | un despliegue posterior termina bien |
| `caida` | `kubectl get deployment <app>` (sondas de salud) | dos revisiones seguidas (2 min) con réplicas deseadas y ninguna disponible | vuelve a haber al menos una réplica disponible |
| `consumo` | Prometheus, consultas fijas por namespace | peticiones por minuto, CPU o memoria reservada por encima del 80 % del plan o de la cuota | baja del 80 % |
| `certificado` | `kubectl get certificate` (cert-manager) | `status.notAfter` a menos de 14 días | el certificado se renueva |

Cada problema es una **clave** (`consumo:rpm`, `certificado:siman-tls`...) con estado
`activa` o `resuelta` en `/opt/paas/alertas/<ns>/estado.json`. Solo se avisa al pasar a
`activa`: mientras sigue activa no se repite, aunque vuelva a fallar otro despliegue.
Al resolverse se manda un aviso de resolución, que es otro mensaje, para que quien
recibió el primero sepa que ya no tiene que actuar. Si una fuente no responde
(Prometheus caído, kubectl con error) la alerta no se da por resuelta.

## Servicio

`panel/alertas.py` corre como `paas-admin` cada minuto (`paas-alertas.timer`). Lee
`alertas.json` de la carpeta de cada cliente y lo revalida. El namespace sale de la
tabla `CLIENTES` según la carpeta, nunca del archivo. Cada aviso queda en
`/opt/paas/alertas/<ns>/historial.jsonl` (644, lo lee el panel).

Instalación:

```bash
sudo install -d -o paas-admin -g paas-admin -m 755 /opt/paas/alertas
sudo install -o paas-admin -g paas-admin -m 750 panel/alertas.py /opt/paas/alertas.py
sudo install -o paas-cliente -g paas-cliente -m 750 panel/consola_alertas.py /var/lib/paas-web/
sudo cp systemd/paas-alertas.service systemd/paas-alertas.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now paas-alertas.timer
```

## Webhook

`POST` con `Content-Type: application/json`:

```json
{"evento": "caida", "estado": "activa", "proyecto": "almacenes-siman",
 "namespace": "almacenes-siman", "mensaje": "Ninguna de las 2 replicas ...",
 "fecha": "2026-10-22T21:40:00", "consola": "http://..."}
```

`estado` es `activa`, `resuelta` o `prueba`. Cabeceras: `X-PaaS-Evento` y
`X-PaaS-Firma: sha256=<hex>`, el HMAC-SHA256 del cuerpo exacto con el secreto del
proyecto (Ajustes → Alertas, Mostrar o Copiar). Para comprobarlo:

```python
import hmac, hashlib
esperada = "sha256=" + hmac.new(secreto.encode(), cuerpo_crudo, hashlib.sha256).hexdigest()
hmac.compare_digest(esperada, cabecera)
```

### Protección SSRF

El webhook sale del servidor de la plataforma, que ve la red interna (minikube,
la API de Kubernetes, Prometheus). Por eso:

- Solo `https` y solo el puerto 443. `http` (puerto 80) se puede permitir con
  `PAAS_ALERTAS_HTTP=1`; por defecto está desactivado.
- Sin usuario ni contraseña en la URL y sin fragmento.
- Se rechazan los nombres internos (`localhost`, `.local`, `.svc`, `.cluster.local`...).
- El nombre se resuelve y **todas** las direcciones tienen que ser públicas: se
  rechazan loopback, privadas, link-local (incluido `169.254.169.254`), CGNAT,
  multicast, reservadas, IPv4 dentro de IPv6 y las de `PAAS_IPS_BLOQUEADAS` (el
  servidor y minikube).
- La conexión se hace a la IP ya validada, con el nombre solo para `Host` y SNI, así
  que un cambio de DNS entre la validación y la conexión (DNS rebinding) no sirve.
- No se siguen redirecciones: un 3xx cuenta como fallo.
- Tiempo máximo de 5 s y solo se leen 4 KB de la respuesta.

El panel aplica las mismas reglas que no necesitan resolver nombres antes de
guardar; la resolución final la hace siempre el servicio.

## Correo

Está implementado con `smtplib` (STARTTLS) pero **desactivado** mientras no se
defina `PAAS_SMTP_HOST` en la unidad del servicio y en la del panel (y, si hace falta,
`PAAS_SMTP_PUERTO`, `PAAS_SMTP_USUARIO`, `PAAS_SMTP_CLAVE`, `PAAS_SMTP_REMITENTE`).
Mientras tanto la pantalla lo dice y el historial anota el canal como desactivado; la
dirección queda guardada para cuando se active.

## Probar

El botón **Enviar prueba** deja `prueba.json` en la carpeta del cliente; el servicio
lo atiende en el siguiente minuto y lo anota en el historial con estado `prueba`.

```bash
python -m unittest tests.test_alertas -v
```
