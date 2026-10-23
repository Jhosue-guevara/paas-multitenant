# Catálogo de aplicaciones

El cliente instala aplicaciones listas desde la consola (pestaña Catálogo): elige una, pone un
nombre y un subdominio, y la plataforma hace el resto con lo que dice la definición.

## Definiciones

Viven en la zona del administrador, `/opt/paas/catalogo/<id>.json` (644). Se agregan o se quitan
entradas sin desplegar la plataforma: el panel y el watcher leen la carpeta en cada uso. El
repositorio trae las iniciales en `catalogo/`: WordPress (con MariaDB), Adminer, pgAdmin,
Uptime Kuma y code-server.

| Clave | Contenido |
|---|---|
| `id` | igual al nombre del archivo, `^[a-z][a-z0-9-]{1,30}[a-z0-9]$` |
| `nombre`, `descripcion` | textos de la tarjeta |
| `categoria` | `bases-de-datos`, `herramientas`, `contenido` o `analitica` |
| `icono` | slug de `panel/estatico/iconos` (Simple Icons); vacío o desconocido: monograma |
| `imagen` | `repositorio:version` concreta; se rechaza `latest` y cualquier imagen `paas/` |
| `puerto`, `salud` | puerto del contenedor y ruta de la comprobación de salud (por omisión `/`) |
| `env` | lista de `{nombre, valor}`, `{nombre, generar: "secreto"}` o `{nombre, desde_base: HOST\|PORT\|NAME\|USER\|PASSWORD\|URL}` |
| `volumen` | `null` o `{ruta, tamano: "NGi" (hasta 10), fsGroup}` |
| `base` | `null` o `{motor: postgresql\|mysql\|mariadb\|redis}` |
| `recursos` | `requests` y `limits` de `cpu` (en `m`, hasta 1000m) y `memory` (en `Mi`, hasta 1024Mi) |
| `mostrar` | credenciales que ve el cliente: `[{etiqueta, variable}]`, solo de variables generadas o con valor |
| `notas` | texto opcional para el formulario |

Una definición inválida se ignora y se anota en la bitácora; el resto del catálogo sigue
funcionando.

## Instalación

1. El panel escribe el estado deseado en la carpeta del cliente de la sesión, `apps.json`
   (`{id, nombre, subdominio}`), como máximo 4 aplicaciones. Valida el subdominio contra el
   registro de dominios y contra el de la aplicación principal.
2. El watcher reconcilia en cada vuelta. El namespace sale de su tabla de clientes por la carpeta,
   nunca del archivo. Antes de crear nada:
   - el subdominio no puede ser de otro cliente, de la aplicación principal ni de otro servicio;
   - la ResourceQuota del namespace debe admitir los pods, services, PVC, almacenamiento, CPU y
     memoria de la aplicación y de su base. Si no cabe, queda **rechazada** con el recurso exacto
     y se reintenta cada 10 minutos.
3. Las variables `generar: "secreto"` se crean en el Secret `cat-<nombre>` (por la entrada
   estándar de kubectl, nunca en argv) y las que el cliente debe ver se guardan en
   `/opt/paas/catalogo-estado/<ns>/<nombre>.json` (640, carpeta 2750 con grupo paas-cliente).
4. Si la definición pide base, se crea con el mismo mecanismo que las bases administradas
   (`db-cat-<nombre>`), pero fuera de `bases.json`: no se inyecta en la aplicación principal ni
   ocupa su cupo de bases. La aplicación espera a que la base responda.
5. Se instala un release de Helm aparte, `<release>-app-<nombre>`, con el chart de la plataforma:
   réplica única, sin escalado, los recursos de la definición, su volumen (PVC propio) y su
   subdominio con certificado. Las credenciales llegan por `secretKeyRef`; el values no las
   contiene. No recibe las variables de entorno de la aplicación principal.

El estado de cada aplicación queda en `/opt/paas/catalogo-estado/<ns>.json` (644): en cola,
creando la base, desplegando, activa, rechazada, error o eliminando.

## Eliminación

Al quitarla de `apps.json`: `helm uninstall` (borra Deployment, Service, Ingress y PVC), el
Secret de la aplicación, el StatefulSet, Service, Secret y volumen de su base, el subdominio del
registro y las credenciales. El estado solo se borra cuando `kubectl get` confirma que no queda
nada; si algo falla, se reintenta.

## Notas sobre las iniciales

- **WordPress** usa MariaDB 11.4 (motor `mariadb` de las bases). La primera visita pide crear el
  usuario administrador.
- **pgAdmin** entra con `admin@example.com` y la contraseña generada que se ve en la consola. Su
  imagen no tiene ícono en Simple Icons: la tarjeta muestra un monograma.
- **code-server** guarda los archivos en `/home/coder` (volumen de 2 GiB, `fsGroup` 1000).
- La instalación las descuenta de la cuota del plan: en un namespace casi lleno quedarán
  rechazadas con el motivo, como cualquier otro servicio.

## Instalación en el servidor

`catalogo.py` va junto al watcher y junto al panel (lo importan los dos) y `consola_catalogo.py`
junto al panel. Hay que copiar `catalogo/*.json` a `/opt/paas/catalogo/` (644) y crear
`/opt/paas/catalogo-estado` (2750, paas-admin:paas-cliente; el panel lee con el grupo
paas-cliente que le da `SupplementaryGroups` en su unidad). El chart agrega `templates/pvc.yaml` y las claves
`envSecretos` y `volumen`; producción no cambia porque vienen vacías.
