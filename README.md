# PaaS multi-inquilino sobre Kubernetes

Plataforma como servicio construida sobre un clúster de Kubernetes de tres nodos.
Dos empresas salvadoreñas — Súper Selectos y Almacenes Simán — comparten la misma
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
│   ├── panel.py          Panel de autoservicio con login por cliente
│   └── watcher.py        Servicio que detecta cambios y despliega con Helm
├── chart/
│   └── paas-app-chart/   Plantilla de Helm: el cliente solo toca values.yaml
├── manifiestos/
│   ├── 01-gobernanza.yaml            Cuotas, límites por defecto y aislamiento
│   ├── 02-aplicaciones.yaml          Nginx para un cliente, PostgreSQL para el otro
│   ├── 03-excepciones-plataforma.yaml  Puertas para monitoreo e Ingress
│   └── 04-emisor-autofirmado.yaml      ClusterIssuer de cert-manager para TLS
├── dashboards/
│   └── paas-multitenant.json         Tablero de Grafana filtrado por $namespace
├── systemd/              Servicios para que todo arranque solo
└── docs/
```

## Arquitectura de seguridad

La pieza central del diseño es que **el panel web nunca toca el clúster**.

| Componente | Usuario | Puede hacer | No puede hacer |
|---|---|---|---|
| Panel web | `paas-cliente` | Escribir el `values.yaml` del cliente autenticado | Leer el chart, ejecutar helm, hablar con Kubernetes |
| Servicio de despliegue | `paas-admin` | Leer el chart, ejecutar `helm upgrade` | Recibir tráfico de red |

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

/var/lib/paas-web/
├── panel.py                      750  paas-cliente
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
plataforma, y la consola está en `/entrar`. El servidor necesita `git` instalado y salida
a `github.com` por el puerto 443.

## Monitoreo

El tablero de Grafana (`dashboards/paas-multitenant.json`) se filtra con la variable
`$namespace` y muestra, por inquilino: consumo de CPU y RAM desde cAdvisor, disco
contratado, porcentaje de cada cuota consumida y el costo proyectado a 30 días con
tarifas de 0.05 USD por núcleo-hora, 0.01 por GB-hora de RAM y 0.002 por GB-hora de disco.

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
