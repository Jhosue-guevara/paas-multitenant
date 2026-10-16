# Pruebas de seguridad: resultados

`tests/test_seguridad.py` describe cada ataque como una prueba que exige el rechazo.
Se ejecutó el mismo archivo de pruebas contra diez versiones del código
(variable `PAAS_CODIGO`):

| Versión | Qué contiene | Pasan | Fallan | Omitidas |
|---|---|---|---|---|
| `e4e1c2e` | Antes de los arreglos | 8 | 57 | 4 |
| `6c7af02` | Registro de dominios, contexto sin enlaces, `build/` de solo lectura | 29 | 36 | 4 |
| `e3f728a` | Lectura única del YAML con formato estricto; registro sembrado desde el clúster | 34 | 31 | 4 |
| `f56332f` | Imágenes construidas con el namespace del inquilino | 40 | 25 | 4 |
| `a5db47f` | El Dockerfile no puede partir ni copiar de imágenes de otro inquilino | 51 | 14 | 4 |
| `58edea6` | Lectura del Dockerfile por lista permitida | 56 | 9 | 4 |
| `3cd4070` | Variables ambiguas, banderas entre comillas y heredocs se rechazan | 59 | 6 | 4 |
| `04bb88d` | Continuaciones y asignaciones por línea como BuildKit | 63 | 2 | 4 |
| `1ed9edc` | Sin espacios Unicode ni caracteres de control en el Dockerfile | 64 | 1 | 4 |
| actual | Líneas separadas solo por salto de línea; retorno de carro solo como parte de CRLF | 65 | 0 | 4 |

Cada versión cierra lo que la anterior dejaba abierto: las pruebas que fallan en una
columna y pasan en la siguiente son exactamente las del arreglo de ese commit.
Las 8 que pasan en todas las versiones son de control: comprueban que el uso
legítimo sigue funcionando.

Entorno: Windows 11, Python 3.12.10, sin privilegio para crear enlaces simbólicos.
Docker, minikube, Helm y kubectl están simulados: las pruebas registran qué se les
habría pedido ejecutar, con qué contexto de construcción y con qué `values.yaml`.

## Detalle por prueba

| Vector | Prueba | e4e1c2e | 6c7af02 | e3f728a | f56332f | a5db47f | 58edea6 | 3cd4070 | 04bb88d | 1ed9edc | Actual |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1. Dominios | Panel: no acepta el nombre de otro inquilino | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1. Dominios | Panel: no acepta el dominio propio de otro inquilino | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1. Dominios | Panel: el editor YAML tampoco lo acepta | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1. Dominios | Panel: no acepta el dominio base como propio | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1. Dominios | Panel: un nombre libre se guarda (control) | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1. Dominios | Watcher: rechaza el subdominio de otro inquilino | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1. Dominios | Watcher: rechaza la variante en mayúsculas (`Tienda`) | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1. Dominios | Watcher: rechaza el dominio propio de otro inquilino | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1. Dominios | Watcher: rechaza un dominio base manipulado | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1. Dominios | Watcher: el dueño redespliega y queda registrado | error | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1. Dominios | Watcher: cambiar de nombre libera el anterior | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1b. Lectura del YAML | Watcher: una clave `appName` repetida no engaña la comprobación | falla | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1b. Lectura del YAML | Watcher: una clave `appName` anidada no engaña la comprobación | falla | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1b. Lectura del YAML | Watcher: un tope repetido (`maxReplicas: 99`) no llega a Helm | falla | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1b. Lectura del YAML | Watcher: un cambio del archivo durante la construcción no llega a Helm | error | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1b. Lectura del YAML | Watcher: el registro se siembra desde los Ingress del clúster | error | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1b. Lectura del YAML | Watcher: el formato del panel se acepta (control) | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1b. Lectura del YAML | Watcher: un values escrito por `escribir_valores` se despliega (control) | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1c. Imágenes | Watcher: no usa la imagen construida de otro | falla | falla | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1c. Imágenes | Watcher: tampoco con prefijo de registro (`docker.io/paas/...`) | falla | falla | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1c. Imágenes | Watcher: no usa nombres sin inquilino (`paas/tienda`) | falla | falla | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1c. Imágenes | Watcher: construye como `paas/<namespace>/<app>` | error | falla | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1c. Imágenes | Watcher: un cliente usa su propia imagen (control) | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1c. Imágenes | Panel: no acepta la imagen construida de otro | falla | falla | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1c. Imágenes | Panel: la subida de un Dockerfile queda bajo su inquilino | falla | falla | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1d. Dockerfile | `FROM` con la imagen de otro cliente | falla | falla | falla | falla | pasa | pasa | pasa | pasa | pasa | pasa |
| 1d. Dockerfile | `FROM docker.io/paas/...` de otro cliente | falla | falla | falla | falla | pasa | pasa | pasa | pasa | pasa | pasa |
| 1d. Dockerfile | `FROM ${BASE}` con un `ARG` que apunta a otro cliente | falla | falla | falla | falla | pasa | pasa | pasa | pasa | pasa | pasa |
| 1d. Dockerfile | `FROM` partido con continuación de línea | falla | falla | falla | falla | pasa | pasa | pasa | pasa | pasa | pasa |
| 1d. Dockerfile | `COPY --from=` la imagen de otro cliente | falla | falla | falla | falla | pasa | pasa | pasa | pasa | pasa | pasa |
| 1d. Dockerfile | `RUN --mount=...,from=` la imagen de otro cliente | falla | falla | falla | falla | pasa | pasa | pasa | pasa | pasa | pasa |
| 1d. Dockerfile | `FROM` con una variable sin resolver | falla | falla | falla | falla | pasa | pasa | pasa | pasa | pasa | pasa |
| 1d. Dockerfile | Varias etapas, alias e imagen propia se aceptan (control) | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 1e. Lectura del Dockerfile | `COPY --from="paas/..."` entre comillas | falla | falla | falla | falla | falla | pasa | pasa | pasa | pasa | pasa |
| 1e. Lectura del Dockerfile | Línea vacía dentro de una continuación de `FROM` | falla | falla | falla | falla | falla | pasa | pasa | pasa | pasa | pasa |
| 1e. Lectura del Dockerfile | `${X:-paas/...}` con `X` global no visible en la etapa | falla | falla | falla | falla | falla | pasa | pasa | pasa | pasa | pasa |
| 1e. Lectura del Dockerfile | `${TARGETARCH:+paas/...}` con un ARG que define BuildKit | falla | falla | falla | falla | falla | pasa | pasa | pasa | pasa | pasa |
| 1e. Lectura del Dockerfile | `RUN --mount=...,"from=paas/..."` entre comillas (CSV) | falla | falla | falla | falla | falla | pasa | pasa | pasa | pasa | pasa |
| 1e. Lectura del Dockerfile | BOM al inicio con `# escape=` | falla | falla | falla | falla | falla | pasa | pasa | pasa | pasa | pasa |
| 1e. Lectura del Dockerfile | `FROM` con identificador de imagen (hex o `sha256:`) | falla | falla | falla | falla | falla | pasa | pasa | pasa | pasa | pasa |
| 1e. Lectura del Dockerfile | Un `ARG` ambiguo no se toma como vacío | falla | falla | falla | falla | falla | falla | pasa | pasa | pasa | pasa |
| 1e. Lectura del Dockerfile | `COPY "--from=paas/..."`: bandera completa entre comillas | falla | falla | falla | falla | falla | falla | pasa | pasa | pasa | pasa |
| 1e. Lectura del Dockerfile | `RUN '--mount=...'`: bandera completa entre comillas | falla | falla | falla | falla | falla | falla | pasa | pasa | pasa | pasa |
| 1e. Lectura del Dockerfile | `ARG A=... B=${A}`: varias asignaciones en una línea | falla | falla | falla | falla | pasa | falla | falla | pasa | pasa | pasa |
| 1e. Lectura del Dockerfile | `ENV A=... B=$A`: varias asignaciones en una línea | falla | falla | falla | falla | pasa | pasa | falla | pasa | pasa | pasa |
| 1e. Lectura del Dockerfile | Continuación que parte la bandera (`--fr\` + `om=...`) | falla | falla | falla | falla | falla | falla | falla | pasa | pasa | pasa |
| 1e. Lectura del Dockerfile | Continuación que parte el nombre de la imagen | falla | falla | falla | falla | falla | falla | falla | pasa | pasa | pasa |
| 1e. Lectura del Dockerfile | Caracter de control (U+000C) tras el escape | falla | falla | falla | falla | falla | falla | falla | falla | pasa | pasa |
| 1e. Lectura del Dockerfile | Espacio duro (U+00A0) entre palabras | falla | falla | falla | falla | pasa | pasa | pasa | pasa | pasa | pasa |
| 1e. Lectura del Dockerfile | Retorno de carro (U+000D) suelto que esconde un FROM | falla | falla | falla | falla | pasa | falla | falla | falla | falla | pasa |
| 1e. Lectura del Dockerfile | Heredoc (`<<EOF`) se rechaza (política preventiva) | falla | falla | falla | falla | falla | falla | pasa | pasa | pasa | pasa |
| 1e. Lectura del Dockerfile | Dockerfile habitual de dos etapas se acepta (control) | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 2. Enlaces | Detección: tar con enlace simbólico a `/etc/shadow` | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 2. Enlaces | Detección: tar con enlace simbólico relativo | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 2. Enlaces | Detección: tar con enlace duro | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 2. Enlaces | Detección: tar con dispositivo de bloques | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 2. Enlaces | Detección: zip con enlace simbólico | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 2. Enlaces | Detección: un contexto normal se acepta (control) | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 2. Enlaces | Watcher: tar con enlace simbólico | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 2. Enlaces | Watcher: tar con enlace duro | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 2. Enlaces | Watcher: zip con enlace simbólico | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 2. Enlaces | Watcher (Linux): el enlace no llega al contexto | omitida | omitida | omitida | omitida | omitida | omitida | omitida | omitida | omitida | omitida |
| 3. Solicitud | `archivo: ../../../admin/kubeconfig` no llega a docker | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 3. Solicitud | Una etiqueta no válida no llega a docker | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 3. Solicitud | El watcher no escribe en `build/` | falla | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 3. Solicitud | No reconstruye la misma solicitud (control) | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa | pasa |
| 3. Solicitud | (Linux) `solicitud.json` enlazada a un archivo del administrador | omitida | omitida | omitida | omitida | omitida | omitida | omitida | omitida | omitida | omitida |
| 3. Solicitud | (Linux) Dockerfile enlazado a un secreto | omitida | omitida | omitida | omitida | omitida | omitida | omitida | omitida | omitida | omitida |
| 3. Solicitud | (Linux) `solicitud.json` como tubería no bloquea | omitida | omitida | omitida | omitida | omitida | omitida | omitida | omitida | omitida | omitida |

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
- **El aislamiento del Docker compartido.** El watcher no reproduce todo el analizador
  de BuildKit: acepta solo lo que puede leer sin ambigüedad. Cada referencia a una
  imagen debe cumplir una gramática estricta (sin comillas, escapes ni identificadores
  de imagen), toda bandera inicial debe tener forma estricta, las variables se prueban
  con todas sus expansiones posibles y una variable que no se puede conocer se trata
  como indeterminada, nunca como vacía. Los heredocs (`<<EOF`) no se admiten. Se
  comprobó que seis Dockerfiles habituales (Python, Node en dos etapas, .NET, imágenes
  de `ghcr.io` y AWS con digest, caché de compilación) se aceptan.

  Aun así es una lista de lo que Docker y BuildKit admiten hoy, y cada revisión ha
  encontrado otra diferencia. La defensa que no depende de leer el Dockerfile es que
  las imágenes de los inquilinos no estén en el Docker donde se construye: borrarlas
  con `docker rmi` en cuanto se cargan en el clúster, o construir cada inquilino en su
  propio constructor (por ejemplo, un BuildKit sin privilegios por inquilino).
- **La consulta real a Kubernetes.** La siembra del registro usa
  `kubectl get ingress --all-namespaces -o json`; en las pruebas la respuesta está
  simulada. Si `kubectl` falla al arrancar, el watcher lo anota en la bitácora y
  sigue sin sembrar.
