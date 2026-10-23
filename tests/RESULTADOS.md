# Pruebas de seguridad: resultados

`tests/test_seguridad.py` describe cada ataque como una prueba que exige el rechazo.
El mismo archivo de pruebas se ejecutó contra cada versión del código (variable
`PAAS_CODIGO`): una prueba que falla en una versión y pasa en la siguiente es
exactamente la que cierra ese commit.

Estado actual: **71 pasan, 0 fallan, 4 omitidas** (requieren Linux).

## Defensa principal: el almacén de imágenes aislado

Todas las construcciones usan el mismo Docker del servidor. Si la imagen de un
inquilino se quedara en él, otro inquilino podría partir de ella o copiar de ella
desde su Dockerfile (`FROM`, `COPY --from`, `RUN --mount ... from=`).

Desde el commit actual, el watcher **no deja ninguna imagen de inquilino en ese
Docker**:

- al arrancar, retira las imágenes `paas/` que hubiera y vacía la caché de BuildKit;
- antes de cada construcción comprueba que no quede ninguna imagen `paas/`; si alguna
  no se puede retirar, **no construye** hasta que el administrador lo revise;
- después de cada construcción, salga bien o mal, retira la imagen (`docker rmi`) una
  vez cargada en el clúster y vacía la caché de BuildKit (`docker builder prune`),
  porque las cachés de `RUN --mount=type=cache` se comparten por `id` entre
  construcciones.

Como las construcciones se hacen una tras otra, cada una empieza con el almacén
limpio: la imagen de otro inquilino **no existe** cuando se construye, sin importar
cómo esté escrito el Dockerfile. La prueba
`test_aunque_el_analizador_falle_la_imagen_ajena_no_existe` lo demuestra con el
analizador desactivado.

Costo: no hay caché entre construcciones, así que cada construcción descarga y
compila todo de nuevo. Un inquilino tampoco puede partir de una imagen suya anterior
(`FROM paas/<su namespace>/...`), porque ya no está en el Docker.

## Segunda barrera: el analizador del Dockerfile

`referencias_ajenas()` revisa las referencias a imágenes del Dockerfile y rechaza,
con un mensaje claro, las que apuntan a otro inquilino. Solo acepta lo que puede leer
sin ambigüedad (gramática estricta de referencias, banderas estrictas, variables con
todas sus expansiones posibles, sin heredocs ni caracteres de control).

Seis rondas de revisión encontraron, una tras otra, diferencias entre este lector y
el de BuildKit (comillas, continuaciones, alcance de los `ARG`, formato CSV de
`--mount`, BOM, espacios Unicode, retornos de carro sueltos...). Cada una se corrigió
con su prueba, pero el proceso no converge: imitar a mano el analizador de BuildKit
no puede demostrarse completo. **Por eso se detuvo ese ciclo.** El analizador queda
como segunda barrera y no se seguirá ampliando para reproducir cada detalle de
BuildKit; la seguridad entre inquilinos en la construcción descansa en el almacén
aislado.

## Resultados por versión

| Versión | Qué agrega | Pasan | Fallan | Omitidas |
|---|---|---|---|---|
| `e4e1c2e` | Antes de los arreglos | 8 | 63 | 4 |
| `6c7af02` | Registro de dominios, contexto sin enlaces, `build/` de solo lectura | 29 | 42 | 4 |
| `e3f728a` | Lectura única del YAML con formato estricto; registro sembrado desde el clúster | 34 | 37 | 4 |
| `f56332f` | Imágenes construidas con el namespace del inquilino | 40 | 31 | 4 |
| `a5db47f` | Analizador del Dockerfile: referencias a imágenes de otro inquilino | 51 | 20 | 4 |
| `58edea6` | Analizador: lectura por lista permitida | 56 | 15 | 4 |
| `3cd4070` | Analizador: variables ambiguas, banderas entre comillas, heredocs | 59 | 12 | 4 |
| `04bb88d` | Analizador: continuaciones y asignaciones por línea | 63 | 8 | 4 |
| `1ed9edc` | Analizador: sin espacios Unicode ni caracteres de control | 64 | 7 | 4 |
| `eaaf81a` | Analizador: retorno de carro solo dentro de CRLF | 65 | 6 | 4 |
| actual | **Almacén de imágenes aislado** (defensa principal) | 71 | 0 | 4 |

Las 8 que pasan desde `e4e1c2e` son de control: comprueban que el uso legítimo sigue
funcionando.

Entorno: Windows 11, Python 3.12.10, sin privilegio para crear enlaces simbólicos.
Docker, minikube, Helm y kubectl están simulados: las pruebas registran qué se les
habría pedido ejecutar, con qué contexto, qué `values.yaml` y qué imágenes había en
el almacén local.

## Detalle por prueba

"Corregida en" es la primera versión en que la prueba pasa; desde ahí pasa en todas.

### 1. Dominios

| Prueba | e4e1c2e | Corregida en |
|---|---|---|
| Panel: no acepta el nombre de otro inquilino | falla | `6c7af02` |
| Panel: no acepta el dominio propio de otro inquilino | falla | `6c7af02` |
| Panel: el editor YAML tampoco lo acepta | falla | `6c7af02` |
| Panel: no acepta el dominio base como propio | falla | `6c7af02` |
| Panel: un nombre libre se guarda (control) | pasa | control: pasa en todas |
| Watcher: rechaza el subdominio de otro inquilino | falla | `6c7af02` |
| Watcher: rechaza la variante en mayúsculas (`Tienda`) | falla | `6c7af02` |
| Watcher: rechaza el dominio propio de otro inquilino | falla | `6c7af02` |
| Watcher: rechaza un dominio base manipulado | falla | `6c7af02` |
| Watcher: el dueño redespliega y queda registrado | falla | `6c7af02` |
| Watcher: cambiar de nombre libera el anterior | falla | `6c7af02` |

### 1b. Lectura del values.yaml

| Prueba | e4e1c2e | Corregida en |
|---|---|---|
| Una clave `appName` repetida no engaña la comprobación | falla | `e3f728a` |
| Una clave `appName` anidada no engaña la comprobación | falla | `e3f728a` |
| Un tope repetido (`maxReplicas: 99`) no llega a Helm | falla | `e3f728a` |
| Un cambio del archivo durante la construcción no llega a Helm | falla | `e3f728a` |
| El registro se siembra desde los Ingress del clúster | falla | `e3f728a` |
| El formato del panel se acepta (control) | pasa | control: pasa en todas |
| Un values escrito por `escribir_valores` se despliega (control) | pasa | control: pasa en todas |

### 1c. Imágenes por inquilino

| Prueba | e4e1c2e | Corregida en |
|---|---|---|
| Watcher: no despliega la imagen construida de otro | falla | `f56332f` |
| Watcher: tampoco con `docker.io/paas/...` | falla | `f56332f` |
| Watcher: no usa nombres sin inquilino (`paas/tienda`) | falla | `f56332f` |
| Watcher: construye como `paas/<namespace>/<app>` | falla | `f56332f` |
| Watcher: un cliente usa su propia imagen (control) | pasa | control: pasa en todas |
| Panel: no acepta la imagen construida de otro | falla | `f56332f` |
| Panel: la subida de un Dockerfile queda bajo su inquilino | falla | `f56332f` |

### 1d. Almacén de imágenes (defensa principal)

| Prueba | e4e1c2e | Corregida en |
|---|---|---|
| La imagen se retira del Docker después de cargarla en el clúster | falla | actual |
| También se retira si falla la carga | falla | actual |
| La caché de BuildKit se vacía tras cada construcción | falla | actual |
| **Con el analizador desactivado, la imagen ajena no existe para otro cliente** | falla | actual |
| No se construye si queda una imagen `paas/` que no se pudo retirar | falla | actual |
| Al arrancar se retiran las imágenes que ya había | falla | actual |

### 1e. Analizador del Dockerfile (segunda barrera)

| Prueba | e4e1c2e | Corregida en |
|---|---|---|
| `FROM` con la imagen de otro cliente | falla | `a5db47f` |
| `FROM docker.io/paas/...` de otro cliente | falla | `a5db47f` |
| `FROM ${BASE}` con un `ARG` que apunta a otro cliente | falla | `a5db47f` |
| `FROM` partido con continuación de línea | falla | `a5db47f` |
| `COPY --from=` la imagen de otro cliente | falla | `a5db47f` |
| `RUN --mount=...,from=` la imagen de otro cliente | falla | `a5db47f` |
| `FROM` con una variable sin resolver | falla | `a5db47f` |
| Referencia entre comillas | falla | `58edea6` |
| Línea vacía dentro de una continuación | falla | `58edea6` |
| `ARG` global no visible dentro de la etapa | falla | `58edea6` |
| `${TARGETARCH:+...}` con un ARG que define BuildKit | falla | `58edea6` |
| Campo de `--mount` entre comillas (CSV) | falla | `58edea6` |
| BOM al inicio con `# escape=` | falla | `58edea6` |
| Identificador de imagen (hex o `sha256:`) | falla | `58edea6` |
| Un `ARG` ambiguo no se toma como vacío | falla | `3cd4070` |
| Bandera completa entre comillas (`"--from=..."`) | falla | `3cd4070` |
| `--mount` completo entre comillas | falla | `3cd4070` |
| `ARG A=... B=${A}` en una línea | falla | `04bb88d` |
| `ENV A=... B=$A` en una línea | falla | `04bb88d` |
| Continuación que parte una bandera | falla | `04bb88d` |
| Continuación que parte el nombre de la imagen | falla | `04bb88d` |
| Carácter de control (U+000C) tras el escape | falla | `1ed9edc` |
| Espacio duro (U+00A0) entre palabras | falla | `a5db47f` |
| Retorno de carro (U+000D) suelto | falla | `eaaf81a` |
| Heredoc (`<<EOF`) se rechaza (política preventiva) | falla | `3cd4070` |
| Varias etapas, alias e imagen propia (control) | pasa | control: pasa en todas |
| Dockerfile habitual de dos etapas (control) | pasa | control: pasa en todas |

### 2. Enlaces en el contexto

| Prueba | e4e1c2e | Corregida en |
|---|---|---|
| Detección: tar con enlace simbólico a `/etc/shadow` | falla | `6c7af02` |
| Detección: tar con enlace simbólico relativo | falla | `6c7af02` |
| Detección: tar con enlace duro | falla | `6c7af02` |
| Detección: tar con dispositivo de bloques | falla | `6c7af02` |
| Detección: zip con enlace simbólico | falla | `6c7af02` |
| Detección: un contexto normal se acepta (control) | pasa | control: pasa en todas |
| Watcher: tar con enlace simbólico | falla | `6c7af02` |
| Watcher: tar con enlace duro | falla | `6c7af02` |
| Watcher: zip con enlace simbólico | falla | `6c7af02` |
| Watcher (Linux): el enlace no llega al contexto | omitida | omitida en Windows |

### 3. solicitud.json

| Prueba | e4e1c2e | Corregida en |
|---|---|---|
| `archivo: ../../../admin/kubeconfig` no llega a docker | falla | `6c7af02` |
| Una etiqueta no válida no llega a docker | falla | `6c7af02` |
| El watcher no escribe en `build/` | falla | `6c7af02` |
| No reconstruye la misma solicitud (control) | pasa | control: pasa en todas |
| (Linux) `solicitud.json` enlazada a un archivo del administrador | omitida | omitida en Windows |
| (Linux) Dockerfile enlazado a un secreto | omitida | omitida en Windows |
| (Linux) `solicitud.json` como tubería no bloquea | omitida | omitida en Windows |

## Despliegue desde GitHub (`tests/test_github.py`)

Funcionalidad nueva, no un vector corregido: no hay versión anterior con la que
compararla. Las 32 pruebas pasan; la del enlace simbólico se omite en Windows.

| Qué comprueba | Pruebas |
|---|---|
| Clona la rama (la predeterminada si no se indica), construye y Helm recibe `git-<sha>`; el historial lleva rama, SHA corto y mensaje | `DespliegueDesdeGitHub` |
| Cada minuto, un commit nuevo reconstruye; sin commits no despliega; no pregunta a GitHub cada 10 s; un commit que falla no se reintenta; con el despliegue automático apagado no revisa | `RevisionDeCommits` |
| Solo `https://github.com/dueño/repo`: rechaza otros servidores, `http`, SSH, `file://`, usuario y contraseña en la URL, `..`, saltos de línea; ramas que parecen opciones de git | `RepositorioNoPermitido` |
| El analizador del Dockerfile se aplica al del repositorio; sin Dockerfile, demasiado grande, demasiados archivos o con enlaces se rechaza; la etiqueta `git` no sirve con la imagen de otro cliente | `RepositorioNoPermitido` |
| Con el git real: no clona por `file://` ni rutas locales | `OpcionesDeGit` |
| El panel guarda la conexión, rechaza URL y ramas no válidas, la lista permite volver a conectar | `PanelGitHub` |
| La portada pública sin sesión, el acceso en `/entrar` | `PaginaPublica` |

Además se probó, fuera de las pruebas automáticas, contra los dos repositorios de
ejemplo reales: `git ls-remote` resuelve la rama `master`, el clonado trae el commit
anunciado, el árbol pasa la revisión y el analizador acepta los dos Dockerfiles. La
construcción real con Docker queda para el servidor.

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

- **Docker real.** El almacén de imágenes está simulado. En el servidor conviene
  comprobar una vez, tras una construcción, que `docker image ls` no muestra ninguna
  imagen `paas/` y que `docker buildx du` no muestra caché.
- **La plantilla de Helm.** `templates/ingress.yaml` calcula el subdominio con la
  misma regla que el panel y el watcher (`lower` y `regexReplaceAll "[^a-z0-9-]"`).
  Helm no está instalado en el equipo donde se escribieron las pruebas, y eso dejó
  pasar un error: la primera versión escribía `regexReplaceAll` con tubería, el valor
  entubado llegaba como último argumento y **todos los subdominios quedaban en
  `app.paas.local`**. Se detectó en el servidor y se corrigió pasando los argumentos
  explícitos. `helm lint` no lo habría encontrado, porque la plantilla es válida;
  para cambios del chart conviene comprobar en el servidor el resultado con
  `helm template` o `kubectl get ingress -A`.
- **Permisos reales de Linux.** Las pruebas simulan quién escribe cada archivo, pero
  no cambian de usuario. Que el panel no pueda escribir `dominios.json` lo garantizan
  los permisos `644 paas-admin` y `ProtectSystem=strict` del servicio `paas-panel`.
- **La consulta real a Kubernetes.** La siembra del registro usa
  `kubectl get ingress --all-namespaces -o json`; en las pruebas la respuesta está
  simulada. Si `kubectl` falla al arrancar, el watcher lo anota en la bitácora y
  sigue sin sembrar.
- **Las imágenes ya cargadas en el clúster.** Los nodos de Kubernetes sí conservan
  las imágenes de todos los inquilinos: lo que impide que un pod use la de otro es
  la comprobación del `values.yaml` en el watcher (vector 1c). Una política de
  admisión en el clúster sería la defensa equivalente del lado de Kubernetes.
