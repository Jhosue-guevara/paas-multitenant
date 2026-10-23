# Redis administrado

Redis se crea desde **Bases de datos** igual que PostgreSQL y MySQL: el cliente elige
el motor, el nombre y el prefijo de las variables; la plataforma genera la contraseña,
despliega el servicio y espera a que responda antes de inyectarlo.

## Persistencia

Se elige al crearlo y no se cambia después (para cambiarla, se elimina y se crea de nuevo).

| Opción | Qué hace | Para qué |
|---|---|---|
| Activada | AOF (`appendonly yes`, `appendfsync everysec`) en un volumen de 1Gi. Sin desalojo (`noeviction`). | Sesiones y datos que no deben perderse en un reinicio. |
| Desactivada | Solo memoria (`emptyDir`, `save ""`, `appendonly no`). Desaloja las claves menos usadas (`allkeys-lru`). | Caché: más rápido y sin consumir disco; se vacía al reiniciar. |

En los dos modos el tope de memoria es `maxmemory 192mb`, por debajo del límite de 256Mi del contenedor.

## Variables

Con el prefijo `CACHE` la aplicación recibe:

```
CACHE_HOST      db-<nombre>.<namespace>.svc.cluster.local
CACHE_PORT      6379
CACHE_PASSWORD  (generada)
CACHE_URL       redis://:<contraseña>@<host>:6379/0
CACHE_NAME      0         número de base lógica
CACHE_USER      default   usuario predeterminado de Redis 6+
```

`NAME` y `USER` existen porque el chart inyecta las mismas seis claves para todos los motores;
en Redis tienen esos valores fijos y no hace falta usarlos.

## Dónde vive la contraseña

- En el Secret `db-<nombre>`, con las claves de conexión y un `redis.conf` con `requirepass`.
- `redis.conf` se monta como archivo de solo lectura en `/etc/redis`; el proceso arranca con
  `redis-server /etc/redis/redis.conf`, así que la contraseña no aparece en los argumentos
  del proceso ni en el spec del StatefulSet.
- La sonda de disponibilidad usa `redis-cli ping` con `REDISCLI_AUTH`, que viene del Secret:
  tampoco va en la línea de comandos.

## Eliminación

Igual que las otras bases: se redespliega la aplicación sin las variables y se borran el
StatefulSet, el Service, el Secret y, si había persistencia, el volumen.

## Cuota

Redis cuenta como una de las 2 bases del plan y pide lo mismo que las otras
(50m/128Mi de reserva, 250m/256Mi de límite). Sin persistencia no consume volumen ni
`requests.storage`. Con la cuota de `manifiestos/01-gobernanza.yaml`, en almacenes-siman
`services: 4` ya queda lleno con la aplicación, la base anterior y dos bases administradas.
