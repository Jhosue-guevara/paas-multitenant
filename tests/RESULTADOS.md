# Pruebas de seguridad: resultados

`tests/test_seguridad.py` describe cada ataque como una prueba que exige el rechazo.
Se ejecutó el mismo archivo de pruebas contra tres versiones del código
(variable `PAAS_CODIGO`):

| Versión | Qué contiene | Pasan | Fallan | Omitidas |
|---|---|---|---|---|
| `e4e1c2e` | Antes de los arreglos | 5 | 26 | 4 |
| `6c7af02` | Primer arreglo: registro de dominios leyendo el YAML con expresiones regulares | 26 | 5 | 4 |
| actual | Lectura única, formato estricto y registro sembrado desde el clúster | 31 | 0 | 4 |

Las 5 que pasan en todas las versiones son de control: comprueban que el uso
legítimo sigue funcionando (un nombre libre se guarda, un contexto normal se acepta,
una solicitud no se construye dos veces, el `values.yaml` que escribe el panel se
despliega).

Entorno: Windows 11, Python 3.12.10, sin privilegio para crear enlaces simbólicos.
Docker, minikube, Helm y kubectl están simulados: las pruebas registran qué se les
habría pedido ejecutar, con qué contexto de construcción y con qué `values.yaml`.

## Detalle por prueba

| Vector | Prueba | e4e1c2e | 6c7af02 | Actual |
|---|---|---|---|---|
| 1. Dominios | Panel: no acepta el nombre de otro inquilino | falla | pasa | pasa |
| 1. Dominios | Panel: no acepta el dominio propio de otro inquilino | falla | pasa | pasa |
| 1. Dominios | Panel: el editor YAML tampoco lo acepta | falla | pasa | pasa |
| 1. Dominios | Panel: no acepta el dominio base como propio | falla | pasa | pasa |
| 1. Dominios | Watcher: rechaza el subdominio de otro inquilino | falla | pasa | pasa |
| 1. Dominios | Watcher: rechaza la variante en mayúsculas (`Tienda`) | falla | pasa | pasa |
| 1. Dominios | Watcher: rechaza el dominio propio de otro inquilino | falla | pasa | pasa |
| 1. Dominios | Watcher: rechaza un dominio base manipulado | falla | pasa | pasa |
| 1. Dominios | Watcher: el dueño redespliega y queda registrado | error | pasa | pasa |
| 1. Dominios | Watcher: cambiar de nombre libera el anterior | falla | pasa | pasa |
| 1. Dominios | Watcher: una clave `appName` repetida no engaña la comprobación | falla | **falla** | pasa |
| 1. Dominios | Watcher: una clave `appName` anidada no engaña la comprobación | falla | **falla** | pasa |
| 1. Dominios | Watcher: un tope del plan repetido (`maxReplicas: 99`) no llega a Helm | falla | **falla** | pasa |
| 1. Dominios | Watcher: un cambio del archivo durante la construcción no llega a Helm | error | **falla** | pasa |
| 1. Dominios | Watcher: el registro se siembra desde los Ingress del clúster | error | **falla** | pasa |
| 2. Enlaces | Detección: tar con enlace simbólico a `/etc/shadow` | falla | pasa | pasa |
| 2. Enlaces | Detección: tar con enlace simbólico relativo | falla | pasa | pasa |
| 2. Enlaces | Detección: tar con enlace duro | falla | pasa | pasa |
| 2. Enlaces | Detección: tar con dispositivo de bloques | falla | pasa | pasa |
| 2. Enlaces | Detección: zip con enlace simbólico | falla | pasa | pasa |
| 2. Enlaces | Watcher: tar con enlace simbólico | falla | pasa | pasa |
| 2. Enlaces | Watcher: tar con enlace duro | falla | pasa | pasa |
| 2. Enlaces | Watcher: zip con enlace simbólico | falla | pasa | pasa |
| 2. Enlaces | Watcher (Linux): el enlace no llega al contexto | omitida | omitida | omitida |
| 3. Solicitud | `archivo: ../../../admin/kubeconfig` no llega a docker | falla | pasa | pasa |
| 3. Solicitud | Etiqueta no válida no llega a docker | falla | pasa | pasa |
| 3. Solicitud | El watcher no escribe en `build/` | falla | pasa | pasa |
| 3. Solicitud | (Linux) `solicitud.json` enlazada a un archivo del administrador | omitida | omitida | omitida |
| 3. Solicitud | (Linux) Dockerfile enlazado a un secreto | omitida | omitida | omitida |
| 3. Solicitud | (Linux) `solicitud.json` como tubería no bloquea | omitida | omitida | omitida |

Las cinco filas marcadas en `6c7af02` son las que motivaron la segunda corrección:
el watcher leía el archivo con expresiones regulares y Helm con un analizador YAML,
y los dos podían ver valores distintos en el mismo archivo. Además Helm volvía a leer
el archivo del cliente después de la comprobación.

## Pruebas omitidas en Windows

Necesitan enlaces simbólicos (`os.symlink`) o tuberías con nombre (`os.mkfifo`), que
Windows no permite sin modo desarrollador o administrador. Se ejecutan solas en Linux:

| Prueba | Qué comprueba |
|---|---|
| `test_posix_el_enlace_no_llega_al_contexto` | Que tras extraer un tar con un enlace a `/etc/hostname` no quede ningún enlace dentro del contexto de construcción. En Linux, el código anterior lo creaba. |
| `test_posix_solicitud_enlazada_a_archivo_del_administrador` | Que si `build/solicitud.json` es un enlace a un archivo de `paas-admin`, el watcher no escriba a través de él. El código anterior lo reescribía al terminar la construcción. |
| `test_posix_dockerfile_enlazado_a_un_secreto` | Que si `build/Dockerfile` es un enlace a un secreto del servidor, ese contenido no llegue a `docker build`. El código anterior seguía el enlace y lo copiaba al contexto. |
| `test_posix_solicitud_como_tuberia_no_bloquea` | Que una tubería con el nombre `solicitud.json` no deje al watcher esperando. Se da 5 segundos y falla si el hilo sigue bloqueado. |

Para ejecutarlas en el servidor:

```bash
cd ~/paas-multitenant
python3 -m unittest tests.test_seguridad -v
```

## Lo que no cubren estas pruebas

- **La plantilla de Helm.** `templates/ingress.yaml` calcula el subdominio con la
  misma regla que el panel y el watcher (`lower` y `regexReplaceAll "[^a-z0-9-]"`).
  Helm no está instalado en el equipo donde se escribieron las pruebas; el
  sincronizador ejecuta `helm lint` en el servidor antes de aplicar cualquier cambio
  del chart.
- **Permisos reales de Linux.** Las pruebas simulan quién escribe cada archivo, pero
  no cambian de usuario. Que el panel no pueda escribir `dominios.json` lo garantizan
  los permisos `644 paas-admin` y `ProtectSystem=strict` del servicio `paas-panel`.
- **La consulta real a Kubernetes.** La siembra del registro usa
  `kubectl get ingress --all-namespaces -o json`; en las pruebas la respuesta está
  simulada. Si `kubectl` falla al arrancar, el watcher lo anota en la bitácora y
  sigue sin sembrar.
