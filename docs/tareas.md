# Tareas programadas

El cliente define tareas en la pestaña **Tareas** de su proyecto: nombre, expresión cron,
comando y la imagen (la misma de su aplicación u otra imagen pública). La plataforma crea
un `CronJob` de Kubernetes por tarea en el namespace del cliente.

## Piezas

| Pieza | Usuario | Qué hace |
|---|---|---|
| `panel/consola_tareas.py` | `paas-cliente` | Pantalla. Escribe `tareas.json` y `ejecutar.json` en la carpeta del cliente de la sesión. Solo lee el estado. |
| `panel/tareas.py` | `paas-admin` | Servicio `paas-tareas` (timer cada minuto). Reconcilia los `CronJob`, atiende "Ejecutar ahora" y guarda el estado y la salida. También es la biblioteca de cron que usa el panel. |
| `/opt/paas/tareas/<ns>/` | `paas-admin`, grupo `paas-cliente` (2750) | `estado.json` y `salidas/<tarea>.log` (640). La salida puede contener datos sensibles que imprima el comando: solo el panel la lee. |

El namespace sale siempre de la tabla `CLIENTES` según la carpeta del cliente, nunca de
`tareas.json`: un cliente no puede crear ni lanzar tareas en otro inquilino.

## El CronJob

- `schedule`: la expresión del cliente, validada por `tareas.analizar_cron`.
- `timeZone`: `PAAS_ZONA_TAREAS` (por omisión `America/El_Salvador`, UTC-6 sin horario de
  verano). Requiere Kubernetes 1.27 o posterior. La pantalla calcula la próxima ejecución en
  la misma zona.
- `concurrencyPolicy: Forbid`, `startingDeadlineSeconds: 300`, 3 ejecuciones correctas y 3
  fallidas en el historial.
- Cada ejecución: `backoffLimit: 0`, `activeDeadlineSeconds: 900` (15 minutos),
  `restartPolicy: Never`, sin token de la cuenta de servicio, 50m de CPU y 64 MiB
  reservados, con límite de 250m y 256 MiB.
- El comando corre como `/bin/sh -c "<comando>"`.
- Variables: las mismas `env` del `values.yaml` del cliente y las de sus bases de datos
  disponibles por `secretKeyRef`, igual que la aplicación. Las contraseñas nunca van en texto.
- Los pods de la tarea no llevan la etiqueta `app`, para que el `Service` de la aplicación
  no les mande tráfico.

## Reglas

- Nombre: `^[a-z][a-z0-9-]{1,30}[a-z0-9]$`. Comando: hasta 1000 caracteres.
- Cron de 5 campos, con rangos, listas, pasos, nombres en inglés (`mon`, `jan`) y las macros
  `@hourly`, `@daily`, `@weekly`, `@monthly` y `@yearly`. Intervalo mínimo: 5 minutos.
  Una expresión que nunca se cumple (31 de febrero) se rechaza.
- Imagen de otra fuente: la misma validación que `image.repository`; no se admiten imágenes
  `paas/` de otro inquilino.

## Cuota y plan

- `PLANES[cliente]["maxTareas"]` (3 por omisión): tareas definidas. Las que sobran quedan
  "rechazadas" y no se crean.
- `PLANES[cliente]["maxTareasSimultaneas"]` (1 por omisión): ejecuciones a la vez entre
  tareas distintas. "Ejecutar ahora" se rechaza si ya se alcanzó; si dos horarios coinciden,
  el servicio corta la ejecución más nueva y la anota como cancelada con el motivo.
- Antes de crear una tarea o lanzarla a mano se comprueba la `ResourceQuota` del namespace
  (pods, CPU y memoria, reservada y límite). Si no cabe una ejecución, la tarea queda
  rechazada con el recurso que falta.

## Instalación

```bash
sudo install -o paas-admin -g paas-admin -m 750 panel/tareas.py /opt/paas/tareas.py
sudo install -o paas-cliente -g paas-cliente -m 750 panel/tareas.py panel/consola_tareas.py /var/lib/paas-web/
sudo install -d -o paas-admin -g paas-cliente -m 2750 /opt/paas/tareas
sudo cp systemd/paas-tareas.service systemd/paas-tareas.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now paas-tareas.timer
```

El panel necesita `tareas.py` junto a `consola_tareas.py`: de ahí toma el analizador de cron.

## Pruebas

```bash
python -m unittest tests.test_tareas -v
```
