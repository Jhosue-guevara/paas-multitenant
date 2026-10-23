# PaaS multi-inquilino sobre Kubernetes

Plataforma como servicio construida sobre un clúster de Kubernetes de tres nodos.
Dos empresas salvadoreñas, Súper Selectos y Almacenes Simán, comparten la misma
infraestructura sin poder verse entre sí, cada una con su cuota de recursos y su
propio panel de autoservicio.

![Arquitectura](docs/arquitectura-paas.png)

## Qué resuelve

El cliente no administra servidores. Entra a un panel web, llena un formulario con
el nombre de su aplicación, la imagen del contenedor, las variables de entorno y el
dominio que quiere, y la plataforma se encarga del resto: genera los manifiestos,
despliega con Helm, enruta el tráfico y aplica los límites de su plan.

Nunca ve un `Deployment`, nunca entra por SSH, nunca sabe que Kubernetes existe.

## Estructura

```
.
├── panel/
│   ├── panel.py              Panel de autoservicio: portada, acceso, consola y administración
│   ├── consola_*.py          Una pantalla de la consola cada uno (registros, métricas, bases,
│   │                         facturación, vistas previas, terminal, alertas, tareas, llaves...)
│   ├── estatico/             Imágenes de la portada y del acceso
│   ├── watcher.py            Servicio que detecta cambios, despliega y revierte con Helm
│   ├── previas.py            Vistas previas de los pull requests (lo importa el watcher)
│   ├── deteccion_lenguaje.py Dockerfile propuesto cuando el repositorio no trae uno
│   ├── llaves.py             Llaves de despliegue para repositorios privados (timer)
│   ├── facturacion.py        Registro de uso por hora y cierre de facturas (timer)
│   ├── alertas.py            Alertas por webhook o correo (timer)
│   ├── tareas.py             Tareas programadas como CronJob (timer)
│   └── registros.py          Servicio de solo lectura: registros de pods e Ingress y consola web
├── chart/
│   └── paas-app-chart/   Plantilla de Helm: el cliente solo toca values.yaml
├── manifiestos/
│   ├── 01-gobernanza.yaml            Cuotas, límites por defecto y aislamiento
│   ├── 02-aplicaciones.yaml          Nginx para un cliente, PostgreSQL para el otro
│   ├── 03-excepciones-plataforma.yaml  Puertas para monitoreo e Ingress
│   ├── 04-emisor-autofirmado.yaml      ClusterIssuer de cert-manager para TLS
│   └── 05-lectura-registros.yaml       Cuenta de solo lectura para el servicio de registros
├── dashboards/
│   └── paas-multitenant.json         Tablero de Grafana filtrado por $namespace
├── systemd/              Servicios y timers para que todo arranque solo
└── docs/                 Detalle de alertas, tareas, Redis, detección de lenguaje y llaves
```

## Arquitectura de seguridad

La pieza central del diseño es que **el panel web nunca toca el clúster**.

| Componente | Usuario | Puede hacer | No puede hacer |
|---|---|---|---|
| Panel web | `paas-cliente` | Escribir el `values.yaml` del cliente autenticado | Leer el chart, ejecutar helm, hablar con Kubernetes |
| Servicio de despliegue | `paas-admin` | Leer el chart, ejecutar `helm upgrade` y `helm rollback` | Recibir tráfico de red |
| Servicio de registros | `paas-lectura` | Listar pods y leer sus registros en los inquilinos y en `ingress-nginx` | Crear, borrar o ejecutar nada; leer `kube-system` o secrets |

Si alguien compromete el panel, lo peor que consigue es editar un archivo de texto
que vuelve a validarse antes de desplegarse. El `kubeconfig` vive en otro usuario,
en otro proceso, sin puerto abierto.

Los permisos del sistema de archivos refuerzan la separación:

```
/opt/paas/                        711  paas-admin   atravesable, no listable
├── charts/paas-app-chart/        750  paas-admin   el cliente no lo ve
├── clientes/<cliente>/                             la escriben panel y watcher: todo lo
│   ├── values.yaml               660  paas-admin:paas-edicion   que hay aqui es dato del cliente
│   ├── historial.json            664  paas-admin   lo escribe el watcher, lo lee el panel
│   ├── repositorio.json               paas-cliente repositorio de GitHub conectado; el watcher lo revalida
│   └── build/                         paas-cliente subida y solicitud.json; el watcher solo lee
├── dominios.json                 644  paas-admin   registro de dominios: el panel lo lee,
│                                                   solo el watcher lo escribe
├── construcciones.json           600  paas-admin   solicitudes ya construidas
├── repositorios.json             600  paas-admin   ultimo commit construido e intentado por cliente
└── .kube/config                  600  paas-admin

/opt/paas/clientes/<cliente>/revertir.json         paas-cliente revision pedida; el watcher la valida y la borra

/opt/paas-lectura/                750  paas-lectura
├── registros.py                  750  paas-lectura
└── kubeconfig                    600  paas-lectura token de la cuenta de solo lectura

/run/paas-registros/              750  paas-lectura:paas-registros   lo crea systemd
└── registros.sock                660  paas-lectura:paas-registros   paas-cliente es del grupo

/var/lib/paas-web/
├── panel.py                      750  paas-cliente
├── consola_registros.py          750  paas-cliente
├── consola_metricas.py           750  paas-cliente
└── editable/values.yaml          ->   enlace simbólico al archivo del cliente
```

## Validación en tres capas

Los topes del plan se comprueban tres veces, en lugares distintos:

1. **El navegador** limita los campos con `max`, para guiar al usuario.
2. **El panel** revalida en el servidor, porque el navegador se puede saltar.
3. **El servicio de despliegue** vuelve a revisar el archivo antes de ejecutar helm,
   por si alguien lo editó por otra vía.

```
$ curl -X POST .../guardar -d "maxReplicas=50&rpm=99999"
El maximo de replicas debe estar entre 1 y 5.
El limite de peticiones debe estar entre 1 y 600.
```

## Despliegue desde GitHub

Como en Render, el cliente puede conectar un repositorio en **Ajustes → Imagen →
Conectar un repositorio de GitHub**: pega la URL y, si quiere, la rama. Los
repositorios que ya conectó quedan en una lista para volver a usarlos con un clic.

No hace falta cuenta ni token de GitHub, porque solo se admiten **repositorios
públicos de github.com**: el watcher habla con GitHub por https como cualquier `git
clone`. Render y Vercel instalan una *GitHub App* que les avisa por webhook de cada
push; este servidor no es accesible desde Internet, así que la plataforma pregunta
cada minuto con `git ls-remote` en qué commit está la rama (una consulta de pocos
bytes) y, si avanzó, reconstruye y despliega.

1. El panel guarda la conexión en `repositorio.json` y escribe en el `values.yaml`
   la imagen `paas/<namespace>/<app>` con la etiqueta `git`, que significa "el último
   commit construido".
2. El watcher resuelve el commit, clona solo ese commit (`--depth 1`), comprueba el
   árbol (sin enlaces simbólicos, tope de 100 MB y 20 000 archivos, 2 minutos de
   descarga, `Dockerfile` en la raíz) y lo construye con el mismo `docker build`, el
   mismo analizador de Dockerfile y el mismo almacén aislado que una subida.
3. Helm recibe la imagen `paas/<namespace>/<app>:git-<sha>`. El historial del cliente
   anota la rama, el SHA corto y el mensaje del commit.

Un commit que falla no se reintenta cada minuto: se espera al siguiente. Un cambio de
configuración sin commit nuevo reutiliza la imagen ya construida; "Redesplegar"
reconstruye. Git corre sin configuración del sistema, sin ayudantes de credenciales,
solo con https y sin seguir redirecciones.

## Registros y monitorización

La consola del cliente muestra los registros de su aplicación, sus métricas y su
historial con reversión, sin que el panel reciba credenciales del clúster y sin que el
cliente entre a Grafana.

```
navegador ── panel (paas-cliente) ──socket Unix──> paas-registros (paas-lectura) ──> API de Kubernetes
                     │                                   cuenta paas-lectura: get/list pods, get pods/log
                     ├──HTTP──> Prometheus               consultas fijas con namespace="<el de la sesión>"
                     └──revertir.json──> watcher (paas-admin) ──> helm rollback
```

- **Registros.** El panel pide las líneas a `paas-registros` por
  `/run/paas-registros/registros.sock`. Solo pueden conectarse los miembros del grupo
  `paas-registros`. El servicio usa la cuenta `paas-lectura`
  (`manifiestos/05-lectura-registros.yaml`), que solo puede listar pods y leer sus
  registros en los namespaces de los inquilinos y en `ingress-nginx`, gracias a un
  `RoleBinding` en cada uno. Vuelve a comprobar que el namespace sea de un inquilino y
  que el pod sea de esa aplicación. De los registros del Ingress solo entrega las
  líneas cuyo upstream es exactamente `[<namespace>-<app>-80]`.
- **Métricas.** El panel consulta Prometheus (`PAAS_PROMETHEUS`) con consultas
  armadas en el servidor a partir del namespace de la sesión. Ningún parámetro de la
  petición llega a la consulta.
- **Reversión.** El panel deja `revertir.json` con el número de revisión en la carpeta
  del cliente. El watcher toma el namespace y el release de esa carpeta, no del archivo.
  Antes de ejecutar `helm rollback`, comprueba que la revisión estuvo activa y que sus
  valores todavía cumplen el plan y los dominios.

Instalación, después del paso 6:

```bash
sudo useradd -r -M -d /opt/paas-lectura -s /usr/sbin/nologin paas-lectura
sudo groupadd -f paas-registros
sudo usermod -aG paas-registros paas-lectura
sudo usermod -aG paas-registros paas-cliente      # el panel puede conectarse al socket

kubectl apply -f manifiestos/05-lectura-registros.yaml
sudo install -d -o paas-lectura -g paas-lectura -m 750 /opt/paas-lectura
sudo install -o paas-lectura -g paas-lectura -m 750 panel/registros.py /opt/paas-lectura/
sudo scripts/kubeconfig-lectura.sh               # escribe el kubeconfig y prueba los permisos

sudo cp systemd/paas-registros.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now paas-registros
sudo systemctl restart paas-panel                 # toma el grupo nuevo y PAAS_PROMETHEUS
```

`kubeconfig-lectura.sh` termina con `kubectl auth can-i`: debe poder leer registros
en los inquilinos y en `ingress-nginx`, y no debe poder leer `kube-system`, borrar
pods, ejecutar comandos ni leer secrets. Si minikube cambia de dirección al
reiniciarse, `scripts/reparar.sh` vuelve a ejecutarlo. Antes de reiniciar el panel,
ajuste `PAAS_PROMETHEUS` en `systemd/paas-panel.service`.

## Aislamiento entre inquilinos

Con Calico como CNI, las `NetworkPolicy` se aplican de verdad:

```
$ kubectl exec -n super-selectos deploy/sitio -- ping -c 3 <ip-de-siman>
3 packets transmitted, 0 packets received, 100% packet loss

$ kubectl exec -n super-selectos deploy/sitio -- ping -c 3 <ip-del-mismo-namespace>
3 packets transmitted, 3 packets received, 0% packet loss
```

Bloquea entre inquilinos, permite dentro del inquilino, y abre excepciones
controladas para el monitoreo y el balanceador.

## Puesta en marcha

### 1. Clúster

```bash
minikube start --driver=docker --nodes=3 --cpus=2 --memory=2200mb --cni=calico
minikube addons enable metrics-server
```

Calico es obligatorio: el CNI por defecto acepta las `NetworkPolicy` pero no las aplica.

### 2. Gobernanza y aplicaciones

```bash
kubectl apply -f manifiestos/01-gobernanza.yaml
kubectl apply -f manifiestos/02-aplicaciones.yaml
```

### 3. Ingress y monitoreo

```bash
helm repo add ingress-nginx https://kubernetes.github.io/ingress-nginx
helm install ingress-nginx ingress-nginx/ingress-nginx -n ingress-nginx --create-namespace \
  --set controller.service.type=NodePort \
  --set controller.service.nodePorts.http=30080 \
  --set controller.ingressClassResource.default=true

helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
helm install prometheus prometheus-community/kube-prometheus-stack -n monitoring --create-namespace

kubectl apply -f manifiestos/03-excepciones-plataforma.yaml
```

### 4. Certificados

cert-manager emite el certificado de cada Ingress que tiene `dominio.tls: true`. El
laboratorio no tiene dominio público, así que se usa un emisor autofirmado:

```bash
helm repo add jetstack https://charts.jetstack.io --force-update
helm install cert-manager jetstack/cert-manager -n cert-manager --create-namespace \
  --set crds.enabled=true
kubectl -n cert-manager rollout status deploy/cert-manager-webhook --timeout=180s

kubectl apply -f manifiestos/04-emisor-autofirmado.yaml
kubectl get clusterissuer paas-autofirmado     # READY debe ser True
```

En versiones de cert-manager anteriores a la 1.15 la opción es `--set installCRDs=true`.

Cada cliente elige el emisor en `dominio.emisor` de su `values.yaml`, pero solo entre
los que ofrece la plataforma. Los define la unidad del watcher (y la del panel, que
avisa antes de guardar):

```ini
Environment=PAAS_EMISOR_TLS=paas-autofirmado      # el de por defecto
Environment=PAAS_EMISORES_TLS=paas-autofirmado    # los permitidos, separados por comas
```

Un emisor que no está en la lista se rechaza si el cliente activó TLS; sin TLS el chart
no lo usa y se despliega con el de por defecto. Para ofrecer otro (por ejemplo un
`letsencrypt-prod` cuando haya dominio público) hay que crear el `ClusterIssuer` y
añadirlo a `PAAS_EMISORES_TLS` en las dos unidades.

### 5. Usuarios y permisos

```bash
sudo useradd -r -m -d /opt/paas -s /usr/sbin/nologin paas-admin
sudo useradd -r -m -d /var/lib/paas-web -s /usr/sbin/nologin paas-cliente
sudo groupadd -f paas-edicion
sudo usermod -aG paas-edicion paas-cliente
```

### 6. Panel y servicio de despliegue

```bash
sudo -u paas-cliente python3 /var/lib/paas-web/panel.py --crear-cliente
sudo systemctl enable --now paas-panel paas-watcher
```

El panel queda en `http://<servidor>:8088`: sin sesión muestra la página pública de la
plataforma, y la consola está en `/entrar`. El servidor necesita `git`, `ssh` y `ssh-keygen`
instalados y salida a `github.com` por los puertos 443 y 22.

### 7. Servicios con timer y tareas de una sola vez

El sincronizador instala los archivos y las unidades, pero no enciende servicios nuevos.
`scripts/activar-servicios.sh` hace lo que falta, se puede repetir sin efectos y termina con
una comprobación de cada pieza:

```bash
sudo bash ~/paas-multitenant/scripts/activar-servicios.sh
```

La documentación de cada componente está en `docs/`: [alertas](docs/alertas.md),
[tareas](docs/tareas.md), [Redis](docs/redis.md), [detección de lenguaje](docs/deteccion.md)
y [llaves de despliegue](docs/llaves.md).

## Monitoreo

El tablero de Grafana (`dashboards/paas-multitenant.json`) se filtra con la variable
`$namespace` y muestra, por inquilino: consumo de CPU y RAM desde cAdvisor, disco
contratado, porcentaje de cada cuota consumida y el costo proyectado a 30 días con
tarifas de 0.05 USD por núcleo-hora, 0.01 por GB-hora de RAM y 0.002 por GB-hora de disco.

## Bases de datos administradas

Cada cliente puede crear hasta 2 bases (PostgreSQL 16 o MySQL 8.4) desde la pestaña
Bases de datos de su proyecto. El panel solo escribe lo que el cliente pidió en
`bases.json`, dentro de su carpeta; el watcher hace el trabajo en el clúster y deja el
estado real en la zona del administrador:

```
/opt/paas/bases/                 2750  paas-admin:paas-cliente   setgid: lo nuevo hereda el grupo
                                                                 (igual: /opt/paas/tareas y /opt/paas/catalogo-estado;
                                                                 el panel lee con SupplementaryGroups=paas-cliente)
└── <namespace>/
    ├── estado.json               640  creando | inicializando | disponible | error | eliminando
    └── <base>.json               640  credenciales, solo para mostrarlas en el panel
```

Antes de arrancar el watcher con esta versión:

```bash
sudo install -d -o paas-admin -g paas-cliente -m 2750 /opt/paas/bases
```

**Creación.** El watcher genera la contraseña y aplica con `kubectl apply -f -` (por la
entrada estándar, nunca en la línea de comandos) un Secret `db-<base>`, un Service y un
StatefulSet con un volumen de 1Gi, todos con la etiqueta `paas-base=<base>`. La sonda
de disponibilidad (`pg_isready` o `mysqladmin ping` contra 127.0.0.1) no pasa mientras
el motor inicializa, porque los dos arrancan un servidor temporal sin red. La base
figura como **Inicializando** hasta que el StatefulSet tiene `readyReplicas=1`; si no
lo logra en 5 minutos queda en **Error**, con el último evento de Kubernetes como motivo.

**Inyección.** Cuando la base está disponible, la aplicación se redespliega con las
variables `<PREFIJO>_HOST`, `_PORT`, `_NAME`, `_USER`, `_PASSWORD` y `_URL`. El cliente
elige el prefijo al crearla (por defecto `DB`, el que leen las aplicaciones de prueba)
y no se puede cambiar después. El values que recibe Helm solo lleva el nombre del
Secret y el prefijo (`basesDeDatos`); `templates/deployment.yaml` arma cada variable con
`valueFrom.secretKeyRef`. La contraseña no aparece en el `values.yaml` del cliente ni
en el que recibe Helm. El cliente no puede escribir `basesDeDatos` (el watcher rechaza
la clave), y una variable suya que choque con las inyectadas se rechaza en los dos
sentidos: al crear la base y al desplegar.

**Eliminación.** Al quitarla, la aplicación se redespliega sin sus variables y después
se borran el StatefulSet, el Service, el Secret y el volumen (`kubectl delete ... -l
paas-base=<base>`); el estado y las credenciales se retiran solo cuando `kubectl get`
confirma que no queda nada. Una reversión a una revisión que usaba una base ya
eliminada se rechaza.

**Aislamiento.** El namespace sale de la carpeta del cliente (`CLIENTES` en el watcher,
la sesión en el panel), nunca de `bases.json` ni de la petición; los nombres de base se
validan antes de formar cualquier ruta.

La cuota de almacenes-siman sube a 3 PVC, 4 Services y 4Gi de almacenamiento para
admitir las 2 bases del plan junto a lo que ya usa (`manifiestos/01-gobernanza.yaml`).
Cada base pide 50m y 128Mi, con un límite de 250m y 256Mi.

## Comprobación de salud

El `values.yaml` admite un bloque opcional (los archivos anteriores siguen siendo
válidos sin él):

```yaml
salud:
  ruta: "/"      # debe responder 2xx o 3xx
  puerto: 0      # 0 = el puerto de la aplicación
```

El chart lo convierte en una `readinessProbe` (decide si el pod recibe tráfico) y una
`livenessProbe` más tolerante (reinicia el contenedor solo tras varios fallos
seguidos). Como Helm despliega con `--atomic --timeout 5m`, una versión cuyos pods
nunca pasan la comprobación falla y Helm vuelve a la anterior; el historial lo anota
como "La aplicación no pasó la comprobación de salud (<ruta> en el puerto <p>) a
tiempo; se mantuvo la versión anterior." Si la aplicación no responde en `/` (por
ejemplo, una API que solo atiende `/api/...`), hay que indicar una ruta que sí responda.

## Facturación

La factura no se calcula consultando Prometheus al abrir la pantalla: Prometheus
guarda los datos por tiempo limitado y una factura emitida no debe cambiar.

```
paas-facturacion.timer (cada hora, minuto 5)
  └── /opt/paas/facturacion.py  (paas-admin)
        ├── registra la hora cerrada de cada inquilino   uso/<ns>/<YYYY-MM>.jsonl
        └── cierra los meses anteriores al actual        facturas/<ns>/<YYYY-MM>.json
panel (paas-cliente)  ── solo lee esos archivos, nunca Prometheus
```

- **Registro de uso.** Cada hora UTC cerrada (HH:00 a HH+1:00) se consulta con
  `time` = fin de la hora: núcleo-horas de CPU (`rate(...[1h])`), GB-hora de memoria
  (promedio de la hora) y GB-hora de disco reservado por los PVC. Es una línea por hora,
  añadida con `fsync`. Una hora ya registrada no se repite. Si el servidor estuvo
  apagado, se rellenan las horas que falten de las últimas 48, mientras Prometheus las
  conserve. Una hora sin datos de CPU ni de memoria no se inventa: queda fuera y la
  factura la cuenta como "sin datos", que no se cobra.
- **Cierre.** Al pasar el mes, sus registros se consolidan en una factura `cerrada` con
  el desglose (concepto, cantidad, precio unitario, importe), el total, las horas
  registradas y sin datos, y una copia completa de la tarifa aplicada. La factura se
  crea una sola vez (temporal + `link`, que falla si ya existe) y nunca se reescribe:
  cambiar las tarifas o perder los registros no la altera. El mes en curso no se cierra.
- **Redondeo.** Cada importe es cantidad × precio unitario, redondeado a centavos con
  medio hacia arriba. El total es la suma de los importes ya redondeados.
- **Tarifas.** `/opt/paas/facturacion/tarifas.json` (644, editable por el administrador):

  ```json
  {"version": "2026-11", "vigente_desde": "2026-11-01", "moneda": "USD",
   "cpu_nucleo_hora": "0.05", "ram_gb_hora": "0.01", "disco_gb_hora": "0.002"}
  ```

  Sin ese archivo, o si no es válido, se usan esos mismos valores por defecto. Una tarifa
  nueva se aplica a la estimación del mes en curso y a los cierres siguientes, nunca a
  una factura ya cerrada.
- **Pantallas.** El cliente ve en su proyecto, en `Facturación`, la estimación del mes en
  curso, marcada como estimación, y sus facturas cerradas con el detalle y la tarifa
  aplicada, descargables en JSON o CSV. El administrador ve en `/admin` los totales de
  todos los inquilinos, su consumo en vivo frente a la capacidad del clúster y todas las
  facturas, siempre en solo lectura.

Instalación:

```bash
sudo install -d -o paas-admin -g paas-admin -m 755 /opt/paas/facturacion
sudo systemctl enable --now paas-facturacion.timer
sudo systemctl start paas-facturacion.service      # primera corrida: rellena 48 horas
sudo journalctl -u paas-facturacion -n 20
```

Pruebas: `python -m unittest tests.test_facturacion -v`.

## Consola web

La pestaña **Consola** del proyecto abre una terminal interactiva dentro de un
contenedor del cliente, como la shell de Render. El cliente elige el pod si hay
varias réplicas y pulsa Conectar.

```
navegador --WebSocket--> panel (paas-cliente) --socket Unix--> paas-registros --kubectl exec -i -t--> pod
```

- **Sin credenciales en el panel.** El panel solo une el WebSocket del navegador
  con el servicio `paas-registros`, el mismo de los registros. Ese servicio abre
  `kubectl exec -i -t` bajo un pty con la cuenta `paas-lectura`, a la que
  `manifiestos/05-lectura-registros.yaml` agrega solo `pods/exec` (create y get)
  y solo en `super-selectos` y `almacenes-siman`. No hay permiso de exec en
  `kube-system`, `ingress-nginx` ni `paas-plataforma`, ni de attach.
  `scripts/kubeconfig-lectura.sh` lo comprueba con `kubectl auth can-i`.
- **El namespace sale de la sesión.** De la petición solo se toma el pod, y solo
  si está en la lista de pods de la aplicación del cliente; el servicio lo vuelve
  a comprobar. Un `namespace` en la URL o en los mensajes del WebSocket se ignora.
  El panel exige que el `Origin` del WebSocket sea el mismo sitio (contra
  CSWSH), tramas enmascaradas y un tope de tamaño.
- **Shell.** Se prueba `/bin/bash` y después `/bin/sh` (la imagen
  `python:3.12-slim` tiene sh pero no bash). Si no hay ninguna, la pantalla lo
  dice en lugar de fallar en silencio.
- **Terminal.** xterm.js fijado por versión e integridad SRI desde jsdelivr:
  desplazamiento hacia atrás de 5000 líneas, copiar y pegar (Ctrl+Shift+C/V y
  botones) y redimensionado al tamaño de la ventana.
- **Topes.** Dos consolas a la vez por inquilino. La sesión se cierra tras 10
  minutos sin escribir, con un aviso un minuto antes; el servicio aplica el mismo
  tope por su cuenta.
- **Rastro.** Cada apertura queda en `consola.jsonl` de la carpeta del cliente
  (pod, shell, usuario, inicio, fin, duración y motivo de cierre), que el panel
  muestra en la pestaña y en Despliegues, y en el registro del servicio
  (`journalctl -u paas-registros`).

Tras actualizar el manifiesto: `kubectl apply -f manifiestos/05-lectura-registros.yaml`
y `sudo scripts/kubeconfig-lectura.sh` para comprobar los permisos.

## Vistas previas

Como en Render y Vercel, cada pull request abierto del repositorio conectado puede tener
su propia copia de la aplicación. Se activan por cliente en **Ajustes → Vistas previas**
y se ven en la pestaña **Vistas previas** del proyecto.

- **Detección.** El watcher consulta `GET /repos/<dueño>/<repo>/pulls?state=open` de la
  API pública de GitHub cada 5 minutos por cliente. Sin token el cupo es de 60 peticiones
  por hora por IP: se envía `If-None-Match` con el ETag guardado (un 304 no gasta cupo) y,
  si quedan menos de 10 peticiones, se espera hasta el reinicio que anuncia GitHub.
- **Despliegue.** Por cada PR se clona su rama del repositorio conectado, se construye con
  el mismo analizador y el mismo almacén aislado que producción (imagen
  `paas/<ns>/<app>-pr-<n>:git-<sha>`) y se instala el release `<release>-pr-<n>` con el
  subdominio `<app>-pr-<n>.<dominio base>`. A lo sumo una construcción por vuelta.
- **Recursos mínimos.** Réplica única sin escalado, `requests` 50m/64Mi y `limits`
  200m/256Mi, 60 peticiones por minuto, sin dominio propio ni TLS.
- **Cuota.** Antes de crear se comprueba la `ResourceQuota` del namespace (pods, services,
  CPU y memoria) y el tope de vistas previas simultáneas (`maxPrevias` en `PLANES`, 3 por
  omisión). Si no cabe, queda **Rechazada** con el recurso que falta.
- **Sin base de datos.** No se inyectan las bases administradas y no se heredan las
  variables que parecen de conexión a una base (`DB_*`, `DATABASE_*`, `PG*`, `MYSQL_*`,
  `POSTGRES_*`, `REDIS_*`...). El resto de las variables sí se heredan. La pantalla lo dice.
- **Forks.** Un PR cuya rama vive en otro repositorio no se despliega: correría código de
  terceros con las variables del cliente. Aparece como "Desde un fork".
- **Limpieza.** Al cerrarse o fusionarse el PR, al apagar el interruptor o al eliminarla
  a mano: `helm uninstall`, comprobación de que no quede Deployment, Service ni Ingress,
  liberación del subdominio y `minikube image rm` de la imagen. Si algo falla queda en
  "Eliminando" y se reintenta en la vuelta siguiente. Una vista previa eliminada a mano no
  vuelve hasta el próximo commit de la rama.
- **Aislamiento.** El repositorio sale de la conexión del cliente validada por el watcher;
  el namespace, de la carpeta. El panel solo escribe `previas.json` (interruptor) y
  `previas-eliminar.json` (números de PR) en la carpeta del cliente de la sesión, y lee
  `/opt/paas/previas/<ns>.json` (644, lo escribe el watcher).

## Contraseña de la base de Simán

La base `bd-almacenes-siman` (manifiestos/02) es anterior al aprovisionamiento automático.
Su Secret `postgres-cred` ya no está en el repositorio, porque el repositorio es público y la
contraseña de ejemplo quedó en su historial. Para cambiarla en el servidor:

```bash
NUEVA=$(openssl rand -base64 24 | tr -d '/+=')
kubectl exec -n almacenes-siman deploy/bd-almacenes-siman --   psql -U siman -d inventario -c "ALTER USER siman PASSWORD '$NUEVA';"
kubectl create secret generic postgres-cred -n almacenes-siman   --from-literal=POSTGRES_PASSWORD="$NUEVA" --from-literal=POSTGRES_USER=siman   --from-literal=POSTGRES_DB=inventario --dry-run=client -o yaml | kubectl apply -f -
echo "$NUEVA"
```

Si la aplicación de Simán tiene la contraseña en sus variables de entorno, actualícela en la
consola (Ajustes, Variables de entorno). Lo recomendable es crear una base administrada desde
la consola, migrar los datos y retirar esta.

## Limitaciones conocidas

**Métricas de volumen.** minikube usa `hostPath` para los PVC, y el kubelet no publica
`kubelet_volume_stats_*` para ese tipo. El uso real de disco se mide con `du` dentro del
pod; el tablero muestra el disco contratado y la tasa de escritura. En un clúster con
almacenamiento de nube las métricas aparecen solas.

**Red por inquilino.** Kubernetes 1.33 retiró las métricas `container_network_*` de
cAdvisor. El tráfico se mide a nivel de nodo con node-exporter.

**Cuota de almacenamiento.** La `ResourceQuota` limita cuánto disco puede *reservar* el
inquilino, no cuánto puede *escribir* dentro de lo reservado. Con `hostPath` no hay
sistema de archivos independiente que imponga el límite.

## Contexto

Trabajo para la asignatura de Informática en la Nube. Súper Selectos y Almacenes Simán
son empresas reales usadas como escenario de clase; nada de esto se conecta con sus
sistemas.
