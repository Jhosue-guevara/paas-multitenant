#!/usr/bin/env python3
"""
Servicio de despliegue del PaaS.

Corre como paas-admin, el unico usuario con kubeconfig y acceso al chart.
Vigila el values.yaml de cada cliente y, cuando cambia, ejecuta helm upgrade.

El panel web NUNCA ejecuta helm: solo escribe el archivo. Esta separacion
es deliberada, para que una falla en el servidor web no entregue el cluster.

Uso:  python3 watcher.py
"""

import os
import re
import sys
import time
import csv
import json
import stat
import shutil
import hashlib
import tarfile
import zipfile
import tempfile
import unicodedata
import subprocess
import datetime

CHART = os.environ.get("PAAS_CHART", "/opt/paas/charts/paas-app-chart")
RAIZ = os.environ.get("PAAS_CLIENTES", "/opt/paas/clientes")
ESTADO = os.environ.get("PAAS_ESTADO", "/opt/paas/estado.json")
BITACORA = os.environ.get("PAAS_BITACORA", "/opt/paas/despliegues.log")
INTERVALO = int(os.environ.get("PAAS_INTERVALO", "10"))

# Zona del administrador: solo paas-admin escribe aqui. El panel lee el
# registro de dominios para avisar antes, pero la decision la toma el watcher.
DOMINIO_BASE = os.environ.get("PAAS_DOMINIO_BASE", "paas.local")
REGISTRO_DOMINIOS = os.environ.get("PAAS_DOMINIOS", "/opt/paas/dominios.json")
CONSTRUCCIONES = os.environ.get("PAAS_CONSTRUCCIONES", "/opt/paas/construcciones.json")
SEGURO_DOMINIO = re.compile(r"^[a-z0-9]([a-z0-9.\-]{0,61}[a-z0-9])?$")
# Las mismas reglas que el panel (panel.py)
SEGURO_NOMBRE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,62}$")
SEGURO_IMAGEN = re.compile(r"^[a-z0-9]([a-z0-9._/\-]{0,126})$")
SEGURO_VAR = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
# Emisor de certificados: lo elige el cliente en dominio.emisor, pero solo
# entre los ClusterIssuer que la plataforma ofrece (son de todo el cluster).
# Si el campo viene vacio se usa el emisor por defecto.
EMISOR_TLS = os.environ.get("PAAS_EMISOR_TLS", "paas-autofirmado")
EMISORES_TLS = {e.strip() for e in os.environ.get("PAAS_EMISORES_TLS", EMISOR_TLS).split(",")
                if e.strip()} | {EMISOR_TLS}
KUBECTL = os.environ.get("PAAS_KUBECTL", "kubectl")


# Las imagenes que construye la plataforma se cargan en los nodos como
# paas/<namespace>/<app>:<etiqueta>. Son privadas de cada inquilino: nadie
# puede desplegar una imagen paas/ que no lleve su propio namespace. Se
# quita antes el registro por defecto, porque docker.io/paas/... es la misma
# imagen local que paas/...
REGISTROS_POR_DEFECTO = ("docker.io/", "index.docker.io/", "registry-1.docker.io/")


def _sin_registro_por_defecto(repositorio):
    r = str(repositorio).lower()
    for registro in REGISTROS_POR_DEFECTO:
        if r.startswith(registro):
            return r[len(registro):]
    return r


def es_imagen_de_la_plataforma(repositorio):
    r = _sin_registro_por_defecto(repositorio)
    return r == "paas" or r.startswith("paas/")


def imagen_de_otro_inquilino(repositorio, namespace):
    r = _sin_registro_por_defecto(repositorio)
    return es_imagen_de_la_plataforma(r) and not r.startswith("paas/%s/" % namespace)

# Que cliente corresponde a que namespace y que release de Helm
CLIENTES = {
    "super-selectos": {"namespace": "super-selectos", "release": "tienda-selectos"},
    "almacenes-siman": {"namespace": "almacenes-siman", "release": "tienda-siman"},
}

# Construccion de imagenes
TIEMPO_BUILD = int(os.environ.get("PAAS_TIEMPO_BUILD", "600"))   # 10 minutos
MEMORIA_BUILD = os.environ.get("PAAS_MEMORIA_BUILD", "1g")
MINIKUBE = os.environ.get("PAAS_MINIKUBE", "/usr/local/bin/minikube")

# Despliegue desde un repositorio de GitHub. El panel escribe la conexion en
# la carpeta del cliente (repositorio.json) y deja en el values.yaml la
# etiqueta MARCA_GIT: "la imagen del ultimo commit que construya la
# plataforma". El watcher resuelve el commit, clona, construye y despliega.
GIT = os.environ.get("PAAS_GIT", "git")
REPOSITORIOS = os.environ.get("PAAS_REPOSITORIOS", "/opt/paas/repositorios.json")
MARCA_GIT = "git"
REVISION_REPOS = int(os.environ.get("PAAS_REVISION_REPOS", "60"))       # cada minuto
TIEMPO_CLONE = int(os.environ.get("PAAS_TIEMPO_CLONE", "120"))
MAX_REPO = int(os.environ.get("PAAS_MAX_REPO", str(100 * 1024 * 1024)))  # 100 MB
MAX_ARCHIVOS_REPO = 20000
# Las mismas reglas que el panel. Solo github.com, solo https, sin usuario ni
# contrasena en la URL: la plataforma no maneja credenciales de nadie.
URL_GITHUB = re.compile(r"^https://github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9._-]{1,100})$")
RAMA_GIT = re.compile(r"^(?![-/.])(?!.*\.\.)(?!.*//)(?!.*@\{)(?!.*\.lock$)[A-Za-z0-9._/-]{1,100}(?<![/.])$")
SHA_GIT = re.compile(r"^[0-9a-f]{40}$")

# Topes del plan. El watcher vuelve a validarlos: nunca confia en el panel.
PLANES = {
    "super-selectos": {"maxReplicas": 5, "maxRpm": 600, "maxConexiones": 20},
    "almacenes-siman": {"maxReplicas": 3, "maxRpm": 300, "maxConexiones": 10},
}


def ahora():
    return datetime.datetime.now().strftime("%d/%m/%Y %H:%M:%S")


def registrar(mensaje):
    linea = "[%s] %s" % (ahora(), mensaje)
    print(linea, flush=True)
    try:
        with open(BITACORA, "a", encoding="utf-8") as fh:
            fh.write(linea + "\n")
    except Exception:
        pass


HISTORIAL_MAX = 30


def leer_regular(ruta, maximo):
    """
    Lee un archivo que pudo haber preparado el cliente. No sigue enlaces, no
    se bloquea con tuberias, solo acepta archivos regulares y limita el tamano.
    Devuelve los bytes o lanza ValueError con el motivo.
    """
    nombre = os.path.basename(ruta)
    banderas = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    try:
        fd = os.open(ruta, banderas)
    except OSError as err:
        raise ValueError("no se pudo abrir %s (%s)" % (nombre, err.strerror or err))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("%s no es un archivo regular" % nombre)
        if info.st_size > maximo:
            raise ValueError("%s supera el tamano permitido" % nombre)
        partes, total = [], 0
        while True:
            bloque = os.read(fd, 65536)
            if not bloque:
                break
            total += len(bloque)
            if total > maximo:
                raise ValueError("%s supera el tamano permitido" % nombre)
            partes.append(bloque)
        return b"".join(partes)
    finally:
        os.close(fd)


def leer_json(ruta, maximo=512 * 1024):
    try:
        return json.loads(leer_regular(ruta, maximo).decode("utf-8"))
    except Exception:
        return None


def escribir_json_admin(ruta, datos, modo=0o644):
    """Escritura atomica en la zona del administrador."""
    carpeta = os.path.dirname(ruta) or "."
    fd, tmp = tempfile.mkstemp(prefix=".paas-", suffix=".json", dir=carpeta)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, modo)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(datos, fh, indent=2, ensure_ascii=False)
        os.replace(tmp, ruta)
        tmp = None
    finally:
        if tmp:
            try:
                os.remove(tmp)
            except Exception:
                pass


def leer_historial(carpeta):
    """La carpeta del cliente tambien la escribe paas-cliente: no es de fiar."""
    h = leer_json(os.path.join(carpeta, "historial.json"))
    return [x for x in h if isinstance(x, dict)] if isinstance(h, list) else []


# ------------------------------------------------------------ registro de dominios
def etiqueta_dns(app):
    """La misma regla que el panel y el chart: minusculas, solo letras, numeros y guion."""
    return re.sub(r"[^a-z0-9\-]", "", str(app).lower()) or "app"


def dominios_de(d):
    """Devuelve (hosts, errores). Los hosts se calculan igual que en templates/ingress.yaml."""
    errores = []
    base = d["dominio"]["base"]
    if base != DOMINIO_BASE:
        errores.append("el dominio base debe ser %s, no '%s'" % (DOMINIO_BASE, base[:60]))
    hosts = ["%s.%s" % (etiqueta_dns(d["appName"]), DOMINIO_BASE)]
    propio = d["dominio"]["propio"].lower()
    if propio:
        if not SEGURO_DOMINIO.match(propio):
            errores.append("el dominio propio '%s' no es valido" % propio[:60])
        elif propio == DOMINIO_BASE or propio.endswith("." + DOMINIO_BASE):
            errores.append("el dominio propio no puede pertenecer a %s" % DOMINIO_BASE)
        else:
            hosts.append(propio)
    return hosts, errores


def leer_registro_dominios():
    reg = leer_json(REGISTRO_DOMINIOS, 1024 * 1024)
    hosts = reg.get("hosts") if isinstance(reg, dict) else None
    return {h: v for h, v in (hosts or {}).items() if isinstance(v, dict)}


def dominios_ajenos(hosts, inquilino):
    reg = leer_registro_dominios()
    return [h for h in hosts if reg.get(h, {}).get("inquilino") not in (None, inquilino)]


def reservar_dominios(hosts, inquilino, liberar=True):
    """
    Asigna los hosts al inquilino. Con liberar=True suelta los que tenia y ya
    no usa (por ejemplo, al cambiar el nombre de la aplicacion). Nunca quita
    un host a otro inquilino.
    """
    reg = leer_registro_dominios()
    if liberar:
        reg = {h: v for h, v in reg.items() if v.get("inquilino") != inquilino or h in hosts}
    for h in hosts:
        if reg.get(h, {}).get("inquilino") in (None, inquilino):
            reg.setdefault(h, {"inquilino": inquilino, "desde": iso()})
    try:
        escribir_json_admin(REGISTRO_DOMINIOS, {"hosts": reg})
    except Exception as err:
        registrar("No se pudo guardar el registro de dominios: %s" % err)


def anotar(carpeta, entrada):
    """
    Inserta o actualiza (por id) una entrada al inicio del historial del cliente.
    El archivo vive en la carpeta del cliente para que el panel lo lea sin
    acceder a la bitacora general, que mezcla a todos los clientes.
    """
    tmp = None
    try:
        h = [x for x in leer_historial(carpeta) if x.get("id") != entrada["id"]]
        h.insert(0, dict(entrada))
        # Nombre temporal aleatorio creado con O_EXCL: no se puede preparar de
        # antemano un enlace con ese nombre. os.replace sustituye el enlace
        # final si lo hubiera, nunca escribe a traves de el.
        fd, tmp = tempfile.mkstemp(prefix=".historial-", suffix=".json", dir=carpeta)
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o664)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(h[:HISTORIAL_MAX], fh, indent=2, ensure_ascii=False)
        os.replace(tmp, os.path.join(carpeta, "historial.json"))
        tmp = None
    except Exception as err:
        registrar("No se pudo guardar el historial de %s: %s" % (carpeta, err))
    finally:
        if tmp:
            try:
                os.remove(tmp)
            except Exception:
                pass


def imagen_de(ruta):
    """repository:tag tal como esta escrito en el values.yaml."""
    try:
        with open(ruta, "r", encoding="utf-8") as fh:
            texto = fh.read()
    except Exception:
        return ""
    repo = re.search(r'^\s*repository:\s*"?([^"\n#]+)', texto, re.M)
    tag = re.search(r'^\s*tag:\s*"?([^"\n#]+)', texto, re.M)
    if not repo:
        return ""
    return "%s:%s" % (repo.group(1).strip(), tag.group(1).strip() if tag else "latest")


def iso():
    return datetime.datetime.now().isoformat(timespec="seconds")


def huella(ruta):
    """Devuelve el hash del archivo, o None si no existe."""
    try:
        with open(ruta, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()
    except Exception:
        return None


def cargar_estado():
    try:
        with open(ESTADO, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {}


def guardar_estado(d):
    try:
        with open(ESTADO, "w", encoding="utf-8") as fh:
            json.dump(d, fh, indent=2)
    except Exception as err:
        registrar("No se pudo guardar el estado: %s" % err)


# El panel escribe siempre el values.yaml con esta estructura exacta. El
# watcher no lo interpreta como YAML general: acepta solo esta forma y luego
# genera el archivo que recibe Helm. Asi no hay dos lecturas distintas del
# mismo archivo (claves repetidas, anidadas, anclas, flujos...): lo que se
# comprueba es exactamente lo que se despliega.
ESQUEMA_VALUES = [
    ("appName", "texto"),
    ("image", [("repository", "texto"), ("tag", "texto"), ("pullPolicy", "politica")]),
    ("replicaCount", "entero"),
    ("autoscaling", [("enabled", "booleano"), ("minReplicas", "entero"),
                     ("maxReplicas", "entero"), ("targetCPU", "entero")]),
    ("env", "env"),
    ("containerPort", "entero"),
    ("dominio", [("base", "texto"), ("propio", "texto"), ("tls", "booleano"), ("emisor", "texto")]),
    ("rateLimit", [("enabled", "booleano"), ("peticionesPorMinuto", "entero"),
                   ("conexionesSimultaneas", "entero")]),
]


def _escalar(tipo, crudo):
    if tipo == "texto":
        if not (len(crudo) >= 2 and crudo[0] == '"' and crudo[-1] == '"'):
            raise ValueError("se esperaba un texto entre comillas")
        valor = json.loads(crudo)
        if not isinstance(valor, str):
            raise ValueError("se esperaba un texto")
        return valor
    if tipo == "entero":
        if not re.fullmatch(r"[0-9]{1,6}", crudo):
            raise ValueError("se esperaba un numero entero")
        return int(crudo)
    if tipo == "booleano":
        if crudo not in ("true", "false"):
            raise ValueError("se esperaba true o false")
        return crudo == "true"
    if tipo == "politica":
        if crudo not in ("IfNotPresent", "Always", "Never"):
            raise ValueError("politica de descarga no valida")
        return crudo
    raise ValueError("tipo desconocido")


def interpretar_values(texto):
    """Devuelve (valores, errores). Solo acepta el formato que escribe el panel."""
    if "\t" in texto:
        return None, ["el archivo contiene tabulaciones"]
    utiles = [(n, linea.rstrip("\r")) for n, linea in enumerate(texto.split("\n"), 1)
              if linea.strip() and not linea.startswith("#")]
    esquema = dict(ESQUEMA_VALUES)
    d, i = {}, 0
    while i < len(utiles):
        n, linea = utiles[i]
        m = re.fullmatch(r"([A-Za-z][A-Za-z0-9]*):(?: (.+))?", linea)
        if not m:
            return None, ["linea %d: formato no reconocido" % n]
        clave, resto = m.group(1), m.group(2)
        if clave not in esquema:
            return None, ["linea %d: clave no permitida '%s'" % (n, clave[:40])]
        if clave in d:
            return None, ["linea %d: la clave '%s' esta repetida" % (n, clave)]
        tipo = esquema[clave]
        i += 1
        try:
            if isinstance(tipo, list):
                if resto is not None:
                    raise ValueError("se esperaba un bloque")
                hijos, sub = dict(tipo), {}
                while i < len(utiles):
                    m2 = re.fullmatch(r"  ([A-Za-z][A-Za-z0-9]*): (.+)", utiles[i][1])
                    if not m2:
                        break
                    if m2.group(1) not in hijos or m2.group(1) in sub:
                        raise ValueError("linea %d: '%s' no permitida o repetida"
                                         % (utiles[i][0], m2.group(1)[:40]))
                    sub[m2.group(1)] = _escalar(hijos[m2.group(1)], m2.group(2))
                    i += 1
                faltan = [c for c, _ in tipo if c not in sub]
                if faltan:
                    raise ValueError("faltan %s" % ", ".join(faltan))
                d[clave] = sub
            elif tipo == "env":
                lista = []
                if resto == "[]":
                    pass
                elif resto is None:
                    while i < len(utiles):
                        m3 = re.fullmatch(r"  - name: (.+)", utiles[i][1])
                        if not m3:
                            break
                        m4 = re.fullmatch(r"    value: (.+)", utiles[i + 1][1]) if i + 1 < len(utiles) else None
                        if not m4:
                            raise ValueError("linea %d: falta el valor de la variable" % utiles[i][0])
                        lista.append({"name": _escalar("texto", m3.group(1)),
                                      "value": _escalar("texto", m4.group(1))})
                        i += 2
                    if not lista:
                        raise ValueError("lista vacia; use env: []")
                else:
                    raise ValueError("se esperaba una lista")
                d[clave] = lista
            else:
                if resto is None:
                    raise ValueError("falta el valor")
                d[clave] = _escalar(tipo, resto)
        except ValueError as err:
            return None, ["%s: %s" % (clave, err)]
    faltan = [c for c, _ in ESQUEMA_VALUES if c not in d]
    if faltan:
        return None, ["faltan las claves: %s" % ", ".join(faltan)]
    return d, []


def validar_contra_plan(cliente, d):
    """Segunda barrera: los topes del plan y las reglas de contenido, sobre lo ya interpretado."""
    plan = PLANES.get(cliente, {"maxReplicas": 2, "maxRpm": 100, "maxConexiones": 5})
    a, r, fallas = d["autoscaling"], d["rateLimit"], []

    def rango(valor, minimo, maximo, etiqueta):
        if not minimo <= valor <= maximo:
            fallas.append("%s: %d fuera de rango (%d a %d)" % (etiqueta, valor, minimo, maximo))

    rango(d["replicaCount"], 1, plan["maxReplicas"], "replicas fijas")
    rango(a["minReplicas"], 1, plan["maxReplicas"], "replicas minimas")
    rango(a["maxReplicas"], 1, plan["maxReplicas"], "replicas maximas")
    if a["minReplicas"] > a["maxReplicas"]:
        fallas.append("el minimo de replicas supera al maximo")
    rango(a["targetCPU"], 10, 95, "umbral de CPU")
    rango(d["containerPort"], 1, 65535, "puerto")
    rango(r["peticionesPorMinuto"], 1, plan["maxRpm"], "peticiones por minuto")
    rango(r["conexionesSimultaneas"], 1, plan["maxConexiones"], "conexiones simultaneas")
    if not SEGURO_NOMBRE.match(d["appName"]):
        fallas.append("nombre de aplicacion no valido")
    if not SEGURO_IMAGEN.match(d["image"]["repository"]) or not SEGURO_NOMBRE.match(d["image"]["tag"]):
        fallas.append("imagen no valida")
    namespace = CLIENTES.get(cliente, {}).get("namespace", cliente)
    if imagen_de_otro_inquilino(d["image"]["repository"], namespace):
        fallas.append("la imagen %s no fue construida para este cliente; las imagenes de la "
                      "plataforma deben empezar por paas/%s/" % (d["image"]["repository"][:80], namespace))
    emisor = d["dominio"]["emisor"]
    if d["dominio"]["tls"] and emisor and emisor not in EMISORES_TLS:
        fallas.append("el emisor de certificados '%s' no esta disponible; use %s"
                      % (emisor[:60], ", ".join(sorted(EMISORES_TLS))))
    if len(d["env"]) > 12:
        fallas.append("mas de 12 variables de entorno")
    for v in d["env"]:
        if not SEGURO_VAR.match(v["name"]) or len(v["value"]) > 512:
            fallas.append("variable de entorno no valida: %s" % v["name"][:30])
    return fallas


def emisor_de(dom):
    """El emisor del cliente si la plataforma lo ofrece; si no, el de por defecto.
    Sin TLS el chart no lo usa, asi que ahi un valor desconocido no se rechaza."""
    return dom["emisor"] if dom["emisor"] in EMISORES_TLS else EMISOR_TLS


def generar_values(d):
    """El values.yaml que recibe Helm, escrito por el watcher a partir de lo comprobado."""
    j = json.dumps
    a, r, dom = d["autoscaling"], d["rateLimit"], d["dominio"]
    L = ["# Generado por el servicio de despliegue a partir del values.yaml del cliente.",
         "appName: %s" % j(d["appName"]),
         "image:",
         "  repository: %s" % j(d["image"]["repository"]),
         "  tag: %s" % j(d["image"]["tag"]),
         "  pullPolicy: %s" % d["image"]["pullPolicy"],
         "replicaCount: %d" % d["replicaCount"],
         "autoscaling:",
         "  enabled: %s" % ("true" if a["enabled"] else "false"),
         "  minReplicas: %d" % a["minReplicas"],
         "  maxReplicas: %d" % a["maxReplicas"],
         "  targetCPU: %d" % a["targetCPU"]]
    if d["env"]:
        L.append("env:")
        for v in d["env"]:
            L += ["  - name: %s" % j(v["name"]), "    value: %s" % j(v["value"])]
    else:
        L.append("env: []")
    L += ["containerPort: %d" % d["containerPort"],
          "dominio:",
          "  base: %s" % j(DOMINIO_BASE),
          "  propio: %s" % j(dom["propio"].lower()),
          "  tls: %s" % ("true" if dom["tls"] else "false"),
          "  emisor: %s" % j(emisor_de(dom)),
          "rateLimit:",
          "  enabled: true",
          "  peticionesPorMinuto: %d" % r["peticionesPorMinuto"],
          "  conexionesSimultaneas: %d" % r["conexionesSimultaneas"], ""]
    return "\n".join(L)


def extraer_contexto(origen, destino):
    """
    Descomprime el contexto del cliente en un directorio temporal.
    Vuelve a comprobar las rutas: el panel ya lo hizo, pero el watcher
    no se fia de nada que venga del lado del cliente.
    """
    def ruta_segura(nombre):
        partes = nombre.replace("\\", "/").split("/")
        return not (nombre.startswith(("/", "\\")) or ".." in partes or ":" in partes[0])

    if origen.endswith((".tar.gz", ".tgz", ".tar", ".tar.bz2", ".tar.xz")):
        with tarfile.open(origen) as t:
            miembros = t.getmembers()
            for m in miembros:
                if not ruta_segura(m.name):
                    raise ValueError("el contexto contiene rutas fuera del directorio (%s)" % m.name[:60])
                # Solo archivos y carpetas: un enlace (simbolico o duro), un
                # dispositivo o una tuberia expondrian ficheros del servidor.
                if not (m.isfile() or m.isdir()):
                    raise ValueError("el contexto contiene un enlace o archivo especial (%s)" % m.name[:60])
            try:
                t.extractall(destino, members=miembros, filter="data")
            except TypeError:                 # Python sin filtros de extraccion
                t.extractall(destino, members=miembros)
    elif origen.endswith(".zip"):
        with zipfile.ZipFile(origen) as z:
            for info in z.infolist():
                if not ruta_segura(info.filename):
                    raise ValueError("el contexto contiene rutas fuera del directorio (%s)" % info.filename[:60])
                if stat.S_IFMT(info.external_attr >> 16) not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise ValueError("el contexto contiene un enlace o archivo especial (%s)" % info.filename[:60])
            z.extractall(destino)
    else:
        shutil.copy(origen, os.path.join(destino, "Dockerfile"))

    # Si el comprimido traia una sola carpeta, usar su interior como contexto
    entradas = os.listdir(destino)
    if len(entradas) == 1:
        dentro = os.path.join(destino, entradas[0])
        if os.path.isdir(dentro) and os.path.exists(os.path.join(dentro, "Dockerfile")):
            return dentro
    if not os.path.exists(os.path.join(destino, "Dockerfile")):
        raise ValueError("no se encontro el Dockerfile en el contexto")
    return destino


# ------------------------------------------------------------ almacen de imagenes
# DEFENSA PRINCIPAL del aislamiento entre inquilinos en la construccion.
#
# Todas las construcciones usan el mismo Docker. Si la imagen de un inquilino
# se quedara en el, otro podria partir de ella o copiar de ella (FROM,
# COPY --from, RUN --mount from=...). En lugar de depender de leer bien cada
# Dockerfile, la imagen se retira del Docker en cuanto se carga en el cluster
# y se vacia la cache de BuildKit (los RUN --mount=type=cache se comparten
# por id entre construcciones). Las construcciones son una tras otra, asi que
# cada una empieza con el almacen limpio.
#
# Falla cerrado: si queda alguna imagen paas/ que no se puede retirar, no se
# construye nada hasta que el administrador lo resuelva.
def _docker(args, limite=300):
    try:
        return subprocess.run(["docker"] + args, capture_output=True, text=True, timeout=limite)
    except subprocess.TimeoutExpired:
        return None


def imagenes_de_la_plataforma():
    """Imagenes paas/ presentes en el Docker de construccion, o None si no se pudo consultar."""
    r = _docker(["image", "ls", "--format", "{{.Repository}}:{{.Tag}}"], 60)
    if r is None or r.returncode != 0:
        return None
    return sorted({linea.strip() for linea in r.stdout.splitlines()
                   if linea.strip() and es_imagen_de_la_plataforma(linea.strip())})


def vaciar_almacen():
    """Retira las imagenes paas/ y la cache de BuildKit. Devuelve True si quedo limpio."""
    presentes = imagenes_de_la_plataforma()
    if presentes is None:
        registrar("ERROR  no se pudo consultar el almacen de imagenes de construccion")
        return False
    if presentes:
        _docker(["rmi", "--force"] + presentes)
    _docker(["builder", "prune", "--all", "--force"], 600)
    restantes = imagenes_de_la_plataforma()
    if restantes:
        registrar("ERROR  no se pudieron retirar del almacen: %s" % ", ".join(restantes[:6]))
        return False
    return restantes is not None


# ------------------------------------------------------------ imagenes que usa un Dockerfile
# SEGUNDA BARRERA. La defensa principal es vaciar_almacen(): las imagenes de
# otros inquilinos no estan en el Docker cuando se construye. Esta revision
# solo rechaza antes, con un mensaje claro, los Dockerfiles que lo intentan.
# No se sigue ampliando para imitar cada detalle de BuildKit.
#
# El watcher no intenta reproducir todo el analizador de BuildKit. Acepta solo
# lo que puede leer sin ambiguedad y rechaza el resto:
#   - cada referencia a una imagen (FROM, COPY/ADD --from, RUN --mount from=,
#     # syntax=) debe cumplir una gramatica estricta, sin comillas, barras
#     invertidas ni identificadores de imagen;
#   - las variables se expanden con el alcance de la etapa y tambien con el
#     global, y con los dos resultados posibles de ${X:-...} y ${X:+...}:
#     basta que una expansion sea ajena o invalida para rechazar;
#   - directivas desconocidas, comillas en --mount o variables sin resolver
#     tambien se rechazan.
_VARIABLE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:[-+])([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_COMPONENTE = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
REFERENCIA_ESTRICTA = re.compile(
    r"(?:[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]{1,5})?/)?"       # registro opcional
    + _COMPONENTE + r"(?:/" + _COMPONENTE + r")*"              # ruta del repositorio
    + r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?"                # etiqueta
    + r"(?:@sha256:[a-f0-9]{64})?")                             # digest
ALIAS_DE_ETAPA = re.compile(r"[a-z][a-z0-9_.-]*")
SYNTAX_PERMITIDA = re.compile(r"(?:docker\.io/)?docker/dockerfile(?::[0-9][0-9a-z.-]*)?(?:@sha256:[a-f0-9]{64})?")
DIRECTIVA = re.compile(r"#\s*([A-Za-z][A-Za-z0-9]*)\s*=\s*(.*?)\s*", re.S)


# Valor de una variable que la plataforma no puede conocer (un ARG sin valor
# por defecto, un ENV con comillas...). Cualquier referencia que lo use se
# rechaza: nunca se supone que vale "".
INDETERMINADO = object()


def _expansiones(texto, ambito):
    """
    Todas las cadenas que puede producir `texto` al expandir variables.
    `ambito` asocia cada nombre con el conjunto de sus valores posibles, o con
    INDETERMINADO. Devuelve None si el resultado depende de algo desconocido.
    ${X:+a} con X no declarada puede valer a: BuildKit define por su cuenta
    ARG como TARGETARCH.
    """
    partes = []
    pos = 0
    for m in _VARIABLE.finditer(texto):
        partes.append({texto[pos:m.start()]})
        pos = m.end()
        nombre = m.group(1) or m.group(4)
        valores = ambito.get(nombre)
        if valores is INDETERMINADO:
            return None
        if m.group(2) == ":-":
            partes.append({v if v else m.group(3) for v in valores} if valores else {m.group(3)})
        elif m.group(2) == ":+":
            partes.append({m.group(3) if v else "" for v in valores} if valores else {m.group(3), ""})
        elif valores is None:
            return None
        else:
            partes.append(set(valores))
    partes.append({texto[pos:]})
    resultados = {""}
    for opciones in partes:
        resultados = {r + o for r in resultados for o in opciones}
        if len(resultados) > 64:
            return None
    return resultados


def _nombres_usados(texto):
    return {m.group(1) or m.group(4) for m in _VARIABLE.finditer(texto)}


def _lineas_logicas(texto):
    """
    Une las continuaciones como BuildKit: dentro de una continuacion salta las
    lineas vacias y los comentarios. Devuelve (lineas, directivas, errores).
    """
    lineas = texto.replace("\r\n", "\n").split("\n")
    directivas, errores, n = {}, [], 0
    while n < len(lineas):
        m = DIRECTIVA.fullmatch(lineas[n])
        if not m:
            break
        clave = m.group(1).lower()
        if clave not in ("syntax", "escape", "check") or clave in directivas:
            errores.append("directiva no admitida: %s" % lineas[n][:60])
        directivas[clave] = m.group(2)
        n += 1
    # Una directiva fuera del bloque inicial seria un comentario para BuildKit,
    # pero no hay razon legitima para escribirla: se rechaza para no depender
    # de donde termina ese bloque.
    for linea in lineas[n:]:
        if DIRECTIVA.fullmatch(linea.strip()) and linea.strip()[1:].strip().split("=")[0].strip().lower() in (
                "syntax", "escape", "check"):
            errores.append("directiva fuera del inicio del archivo: %s" % linea.strip()[:60])

    escape = directivas.get("escape", "\\")
    if escape not in ("\\", "`"):
        errores.append("caracter de escape no admitido: %r" % escape[:5])
        escape = "\\"
    if "syntax" in directivas and not SYNTAX_PERMITIDA.fullmatch(directivas["syntax"]):
        errores.append("syntax no permitida: %s" % directivas["syntax"][:80])

    # BuildKit quita el caracter de escape y el salto de linea sin anadir nada y
    # conserva la sangria de la linea siguiente. Si eso pega dos palabras
    # ("--fr\" + "om=..."), se rechaza: no hay razon legitima para hacerlo.
    logicas, actual, continuando, sin_espacio = [], "", False, False
    for linea in lineas[n:]:
        desnuda = linea.strip()
        if continuando and (not desnuda or desnuda.startswith("#")):
            continue
        if not continuando and desnuda.startswith("#"):
            continue
        if continuando and sin_espacio and linea[:1] not in (" ", "\t"):
            errores.append("una continuacion de linea parte una palabra: '%s'" % desnuda[:60])
        cuerpo = linea.rstrip(" \t")
        if cuerpo.endswith(escape):
            trozo = cuerpo[:-1]
            sin_espacio = trozo[-1:] not in (" ", "\t")
            actual += trozo
            continuando = True
            continue
        actual += linea
        continuando = False
        if actual.strip():
            logicas.append(actual.strip())
        actual = ""
    if actual.strip():
        logicas.append(actual.strip())
    return logicas, directivas, errores


BANDERA_ESTRICTA = re.compile(r"--[a-z][a-z-]*(?:=[^\"'\\`\s]*)?")


def _banderas(tokens):
    """
    Separa las banderas iniciales de una instruccion, como hace BuildKit.
    Toda bandera debe tener forma estricta: si lleva comillas o escapes (que
    BuildKit quitaria) se rechaza. Devuelve (banderas, resto, errores).
    """
    banderas, errores = [], []
    for k, t in enumerate(tokens):
        if not t.strip("\"'\\`").startswith("--"):
            return banderas, tokens[k:], errores
        if not BANDERA_ESTRICTA.fullmatch(t):
            errores.append("bandera no admitida: %s" % t[:80])
            continue
        nombre, _, valor = t[2:].partition("=")
        banderas.append((nombre, valor))
    return banderas, [], errores


def referencias_ajenas(texto, namespace):
    """Motivos por los que el Dockerfile no puede construirse para `namespace`."""
    # Un \r solo se admite como parte de \r\n (fin de linea de Windows).
    texto = texto.lstrip("\ufeff").replace("\r\n", "\n")
    lineas, directivas, errores = _lineas_logicas(texto)
    # Python y Go no coinciden en que es un espacio: fuera de espacio,
    # tabulador y salto de linea no se admite ningun espacio ni caracter de
    # control, para que las dos lecturas no puedan diferir.
    raros = sorted({c for c in texto
                    if (c.isspace() or unicodedata.category(c) in ("Cc", "Zs", "Zl", "Zp", "Cf"))
                    and c not in " \t\n"})
    if raros:
        errores.append("el Dockerfile contiene espacios o caracteres de control no admitidos (%s)"
                       % ", ".join("U+%04X" % ord(c) for c in raros[:6]))
    if "<<" in texto:
        # El cuerpo de un heredoc no son instrucciones para BuildKit y este
        # lector no lo distingue: no se admiten.
        errores.append("el Dockerfile usa heredocs (<<), que la plataforma no admite")

    def revisar(referencia, ambitos, etapas, donde, es_from):
        if any(c in referencia for c in "\"'\\`"):
            errores.append("%s: '%s' lleva comillas o caracteres de escape" % (donde, referencia[:80]))
            return
        candidatas = set()
        for ambito in ambitos:
            exp = _expansiones(referencia, ambito)
            if exp is None:
                errores.append("%s: '%s' usa una variable que la plataforma no puede resolver"
                               % (donde, referencia[:80]))
                return
            candidatas |= exp
        for ref in sorted(candidatas):
            if ref.lower() in etapas:
                continue
            if not es_from and ref.isdigit():
                continue                          # COPY --from=0: indice de etapa
            if es_from and ref == "scratch":
                continue
            if (not REFERENCIA_ESTRICTA.fullmatch(ref) or ref.startswith("sha256:")
                    or re.fullmatch(r"[a-f0-9]{12}|[a-f0-9]{64}", ref)):
                errores.append("%s: '%s' no es una referencia de imagen admitida" % (donde, ref[:80]))
            elif imagen_de_otro_inquilino(ref, namespace):
                errores.append("%s: '%s' es una imagen de otro cliente" % (donde, ref[:80]))

    def asignar(destino, nombre, valor_texto, ambito):
        """Guarda los valores posibles de una variable, o INDETERMINADO."""
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", nombre) or any(c in valor_texto for c in "\"'\\`"):
            destino[nombre] = INDETERMINADO
            return
        exp = _expansiones(valor_texto, ambito)
        destino[nombre] = INDETERMINADO if exp is None else frozenset(exp)

    if "syntax" in directivas:
        revisar(directivas["syntax"], [{}], set(), "syntax", True)

    globales, etapa, etapas = {}, None, set()
    for linea in lineas:
        partes = linea.split()
        instruccion = partes[0].upper()
        if instruccion == "ONBUILD" and len(partes) > 1:
            partes = partes[1:]
            instruccion = partes[0].upper()
        banderas, resto, errores_banderas = _banderas(partes[1:])
        errores.extend("%s: %s" % (instruccion, e) for e in errores_banderas)
        # Dentro de una etapa BuildKit solo ve los ARG y ENV declarados en ella;
        # por prudencia tambien se prueba con los globales.
        ambitos = [globales] if etapa is None else [etapa, dict(globales, **etapa)]

        if instruccion == "ARG":
            destino = globales if etapa is None else etapa
            previo = dict(destino)                # todas se expanden con el ambito anterior a la linea
            de_la_linea = {d.partition("=")[0] for d in resto}
            for definicion in resto:
                nombre, igual, valor = definicion.partition("=")
                if igual and de_la_linea & _nombres_usados(valor):
                    destino[nombre] = INDETERMINADO
                elif igual:
                    asignar(destino, nombre, valor, previo)
                elif etapa is not None and nombre in globales:
                    etapa[nombre] = globales[nombre]      # ARG global vuelto a declarar
                else:
                    destino[nombre] = INDETERMINADO
        elif instruccion == "ENV" and etapa is not None:
            previo = dict(etapa)
            if resto and "=" in resto[0]:
                de_la_linea = {d.partition("=")[0] for d in resto}
                for definicion in resto:
                    nombre, _, valor = definicion.partition("=")
                    if de_la_linea & _nombres_usados(valor):
                        etapa[nombre] = INDETERMINADO
                    else:
                        asignar(etapa, nombre, valor, previo)
            elif len(resto) >= 2:
                asignar(etapa, resto[0], " ".join(resto[1:]), previo)
        elif instruccion == "FROM":
            if not resto:
                errores.append("FROM sin imagen")
                continue
            revisar(resto[0], [globales], etapas, "FROM", True)
            if len(resto) >= 3 and resto[1].upper() == "AS":
                alias = resto[2].lower()
                if ALIAS_DE_ETAPA.fullmatch(alias):
                    etapas.add(alias)
                else:
                    errores.append("FROM: alias de etapa no admitido '%s'" % alias[:40])
            etapa = {}
        elif instruccion in ("COPY", "ADD"):
            for nombre, valor in banderas:
                if nombre == "from":
                    revisar(valor, ambitos, etapas, instruccion + " --from", False)
        elif instruccion == "RUN":
            for nombre, valor in banderas:
                if nombre != "mount":
                    continue
                for opcion in next(csv.reader([valor])):
                    clave, _, v = opcion.partition("=")
                    if clave.strip().lower() == "from":
                        revisar(v.strip(), ambitos, etapas, "RUN --mount", False)
    return errores


# Nombres que el panel usa al depositar la subida (registrar_construccion).
ARCHIVOS_DE_SUBIDA = {"Dockerfile", "contexto.tar.gz", "contexto.tar", "contexto.zip",
                      "contexto.tar.bz2", "contexto.tar.xz"}
ETIQUETA_IMAGEN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,127}$")
MAX_SUBIDA = 24 * 1024 * 1024


def construir_imagen(cliente, conf, carpeta, entrada=None):
    """
    Construye la imagen del cliente y la carga en el cluster.

    El panel deposito el archivo y la solicitud; aqui es donde por fin
    se ejecuta docker. Este proceso corre como paas-admin, nunca como
    el usuario del servidor web.
    """
    entrada = entrada if entrada is not None else {}

    def fallo(motivo, detalle=None):
        entrada["motivo"] = motivo
        if detalle:
            entrada["detalle"] = [linea[:200] for linea in detalle[-12:]]
        return False

    # build/ la escribe el panel (paas-cliente): todo lo que hay ahi es dato
    # del cliente. El watcher solo lee, y lo hace sin seguir enlaces. El estado
    # "ya construida" vive en la zona del administrador, no en build/.
    solicitud_ruta = os.path.join(carpeta, "solicitud.json")
    if not os.path.lexists(solicitud_ruta):
        return None
    try:
        crudo = leer_regular(solicitud_ruta, 64 * 1024)
        sol = json.loads(crudo.decode("utf-8"))
        if not isinstance(sol, dict):
            raise ValueError("la solicitud no es un objeto JSON")
    except Exception as err:
        registrar("ERROR  %s -> solicitud no valida: %s" % (cliente, err))
        return fallo("La solicitud de construccion no es valida.")

    huella_sol = hashlib.sha256(crudo).hexdigest()
    hechas = leer_json(CONSTRUCCIONES) or {}
    if not isinstance(hechas, dict):
        hechas = {}
    if hechas.get(cliente) == huella_sol:
        return None                      # ya se atendio

    archivo = sol.get("archivo")
    if archivo not in ARCHIVOS_DE_SUBIDA:
        registrar("RECHAZADO  %s -> la solicitud apunta a '%s'" % (cliente, str(archivo)[:80]))
        return fallo("La solicitud apunta a un archivo no permitido.")
    etiqueta = str(sol.get("etiqueta", ""))
    if not ETIQUETA_IMAGEN.match(etiqueta):
        registrar("RECHAZADO  %s -> etiqueta de imagen no valida: %r" % (cliente, etiqueta[:80]))
        return fallo("La etiqueta de la imagen no es valida.")

    app = re.sub(r"[^a-z0-9._\-]", "", str(sol.get("etiqueta_app", cliente)).lower()) or cliente
    imagen = "paas/%s/%s:%s" % (conf["namespace"], app, etiqueta)

    registrar("CONSTRUYENDO  %s -> %s" % (cliente, imagen))
    registrar("   origen: %s (%s, base %s)"
              % (str(sol.get("nombre_original", ""))[:80], str(sol.get("formato", ""))[:20],
                 str(sol.get("imagen_base", ""))[:80]))

    temporal = tempfile.mkdtemp(prefix="paas-build-")
    try:
        # Se copia la subida a la carpeta temporal del watcher y se trabaja
        # sobre la copia: si el archivo de build/ fuera un enlace a un secreto
        # del servidor, leer_regular lo rechaza aqui.
        try:
            datos = leer_regular(os.path.join(carpeta, archivo), MAX_SUBIDA)
        except ValueError as err:
            registrar("RECHAZADO  %s -> %s" % (cliente, err))
            return fallo("El archivo enviado no es valido: %s." % err)
        copia = os.path.join(temporal, "subida-" + archivo)
        with open(copia, "wb") as fh:
            fh.write(datos)
        destino = os.path.join(temporal, "contexto")
        os.mkdir(destino)
        try:
            contexto = extraer_contexto(copia, destino)
        except Exception as err:
            registrar("RECHAZADO  %s -> %s" % (cliente, err))
            return fallo("El contexto fue rechazado: %s." % err)

        if not construir_desde_contexto(cliente, conf, contexto, imagen, fallo):
            return False

        hechas[cliente] = huella_sol
        try:
            escribir_json_admin(CONSTRUCCIONES, hechas, modo=0o600)
        except Exception as err:
            registrar("No se pudo guardar el registro de construcciones: %s" % err)
        return True
    finally:
        shutil.rmtree(temporal, ignore_errors=True)


def construir_desde_contexto(cliente, conf, contexto, imagen, fallo):
    """
    Revisa el Dockerfile, construye la imagen y la carga en el cluster. La usan
    tanto la subida de archivos como los repositorios de GitHub: las dos
    pasan por el mismo analizador y el mismo almacen aislado.
    """
    try:
        texto_dockerfile = leer_regular(os.path.join(contexto, "Dockerfile"),
                                        256 * 1024).decode("utf-8-sig", "replace")
    except ValueError as err:
        registrar("RECHAZADO  %s -> %s" % (cliente, err))
        return fallo("No se pudo leer el Dockerfile: %s." % err)
    ajenas = referencias_ajenas(texto_dockerfile, conf["namespace"])
    if ajenas:
        registrar("RECHAZADO  %s -> %s" % (cliente, "; ".join(ajenas)))
        return fallo("El Dockerfile usa imagenes que no pertenecen a este cliente.", ajenas)

    if not vaciar_almacen():
        return fallo("El almacen de imagenes de construccion no esta limpio; "
                     "la plataforma no construira hasta que el administrador lo revise.")
    try:
        cmd = ["docker", "build",
               "--tag", imagen,
               "--memory", MEMORIA_BUILD,
               "--pull=false",
               "--file", os.path.join(contexto, "Dockerfile"),
               contexto]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=TIEMPO_BUILD)
        except subprocess.TimeoutExpired:
            registrar("ERROR  %s -> la construccion excedio %ds" % (cliente, TIEMPO_BUILD))
            return fallo("La construccion excedio el tiempo maximo (%d s)." % TIEMPO_BUILD)
        if r.returncode != 0:
            detalle = (r.stderr or r.stdout).strip().splitlines()
            for linea in detalle[-4:]:
                registrar("   %s" % linea[:140])
            registrar("ERROR  %s -> docker build fallo" % cliente)
            return fallo("La construccion de la imagen fallo.", detalle)
        registrar("   imagen construida")

        # El cluster usa containerd, no el docker del anfitrion:
        # hay que inyectar la imagen en los nodos.
        cargar = [MINIKUBE, "image", "load", imagen]
        try:
            r2 = subprocess.run(cargar, capture_output=True, text=True, timeout=300)
        except subprocess.TimeoutExpired:
            registrar("ERROR  %s -> la carga en el cluster excedio el tiempo" % cliente)
            return fallo("La carga de la imagen en el cluster excedio el tiempo.")
        if r2.returncode != 0:
            registrar("ERROR  %s -> no se pudo cargar la imagen: %s"
                      % (cliente, (r2.stderr or "").strip()[:120]))
            return fallo("No se pudo cargar la imagen en el cluster.",
                         (r2.stderr or "").strip().splitlines())
        registrar("   imagen cargada en los nodos del cluster")
        return True
    finally:
        # Salga bien o mal la construccion o la carga, la imagen no se queda.
        if not vaciar_almacen():
            registrar("ERROR  %s -> la imagen %s no se pudo retirar del almacen" % (cliente, imagen))


# ------------------------------------------------------------ repositorios de GitHub
# Solo repositorios publicos: git habla con github.com por https, sin cuenta
# ni token. No hay webhooks (el servidor no es accesible desde Internet), asi
# que la plataforma pregunta cada minuto con `git ls-remote` en que commit
# esta la rama, que es una consulta de pocos bytes.
def normalizar_url_github(url):
    """https://github.com/dueno/repo, sin .git ni barra final; None si no es valida."""
    u = str(url or "").strip()
    if u.endswith("/"):
        u = u[:-1]
    if u.endswith(".git"):
        u = u[:-4]
    m = URL_GITHUB.match(u)
    if not m or m.group(2) in (".", "..") or m.group(1).endswith("-"):
        return None
    return u


def _entorno_git(hogar):
    # Sin configuracion del sistema ni del usuario, sin pedir contrasenas:
    # un repositorio privado o inexistente falla en lugar de quedarse esperando.
    # Se parte del entorno del servicio (proxy, certificados) sin ninguna GIT_*.
    entorno = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    entorno.update({"HOME": hogar, "LC_ALL": "C", "GIT_TERMINAL_PROMPT": "0",
                    "GIT_ASKPASS": "", "SSH_ASKPASS": "",
                    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})
    return entorno


OPCIONES_GIT = ["-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
                "-c", "http.followRedirects=false", "-c", "credential.helper=",
                "-c", "core.symlinks=false", "-c", "core.hooksPath=" + os.devnull]


def leer_conexion(carpeta):
    """repositorio.json lo escribe el panel: se valida todo otra vez."""
    datos = leer_json(os.path.join(carpeta, "repositorio.json"), 64 * 1024)
    actual = datos.get("actual") if isinstance(datos, dict) else None
    if not isinstance(actual, dict):
        raise ValueError("no hay un repositorio conectado")
    url = normalizar_url_github(actual.get("url"))
    if not url:
        raise ValueError("la direccion del repositorio no es de github.com")
    rama = str(actual.get("rama") or "")
    if rama and not RAMA_GIT.match(rama):
        raise ValueError("el nombre de la rama no es valido")
    return {"url": url, "rama": rama, "auto": actual.get("auto") is not False}


def consultar_commit(url, rama):
    """Devuelve (sha, rama). Sin rama, la predeterminada del repositorio."""
    hogar = tempfile.mkdtemp(prefix="paas-git-")
    try:
        cmd = [GIT] + OPCIONES_GIT + ["ls-remote"]
        cmd += ["--symref", url, "HEAD"] if not rama else [url, "refs/heads/" + rama]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30, env=_entorno_git(hogar))
        except subprocess.TimeoutExpired:
            raise ValueError("GitHub no respondio a tiempo")
    finally:
        shutil.rmtree(hogar, ignore_errors=True)
    if r.returncode != 0:
        raise ValueError("no se pudo leer el repositorio; compruebe que exista y sea publico")
    sha, resuelta = None, rama
    for linea in r.stdout.splitlines():
        partes = linea.split("\t")
        if len(partes) != 2:
            continue
        if partes[0].startswith("ref: refs/heads/") and partes[1] == "HEAD":
            resuelta = partes[0][len("ref: refs/heads/"):]
        elif SHA_GIT.match(partes[0]):
            sha = partes[0]
    if not sha:
        raise ValueError("la rama %s no existe en el repositorio" % (rama or "predeterminada"))
    if not RAMA_GIT.match(resuelta or ""):
        raise ValueError("la rama predeterminada tiene un nombre no admitido")
    return sha, resuelta


def _peso(carpeta):
    total, archivos = 0, 0
    for raiz, dirs, nombres in os.walk(carpeta):
        for n in nombres:
            try:
                total += os.lstat(os.path.join(raiz, n)).st_size
            except OSError:
                pass
        archivos += len(nombres)
    return total, archivos


def clonar_repositorio(url, rama, destino):
    """
    Clona solo el ultimo commit de la rama. Se vigila el tamano mientras
    descarga: un repositorio enorme se corta al pasar el tope, no al final.
    Devuelve (sha, mensaje del commit).
    """
    hogar = tempfile.mkdtemp(prefix="paas-git-")
    try:
        entorno = _entorno_git(hogar)
        cmd = [GIT] + OPCIONES_GIT + ["clone", "--depth", "1", "--single-branch", "--no-tags",
                                      "--branch", rama, url, destino]
        proceso = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                   env=entorno)
        limite = time.time() + TIEMPO_CLONE
        try:
            while proceso.poll() is None:
                if time.time() > limite:
                    raise ValueError("la descarga excedio el tiempo maximo (%d s)" % TIEMPO_CLONE)
                if os.path.isdir(destino) and _peso(destino)[0] > MAX_REPO:
                    raise ValueError("el repositorio supera %d MB" % (MAX_REPO // (1024 * 1024)))
                time.sleep(0.5)
        finally:
            if proceso.poll() is None:
                proceso.kill()
                proceso.wait()
        if proceso.returncode != 0:
            raise ValueError("no se pudo clonar la rama %s" % rama)
        r = subprocess.run([GIT, "-C", destino, "log", "-1", "--format=%H%n%s"],
                           capture_output=True, text=True, timeout=30, env=entorno)
        lineas = (r.stdout or "").splitlines()
        sha = lineas[0].strip() if lineas else ""
        if not SHA_GIT.match(sha):
            raise ValueError("no se pudo identificar el commit clonado")
        return sha, (lineas[1].strip() if len(lineas) > 1 else "")[:120]
    finally:
        shutil.rmtree(hogar, ignore_errors=True)


def revisar_arbol(carpeta):
    """La misma politica que los comprimidos: solo archivos y carpetas, con topes."""
    # .git no entra en el contexto de construccion. Sus paquetes son de solo lectura.
    def forzar(funcion, ruta, _):
        os.chmod(ruta, stat.S_IWRITE | stat.S_IREAD)
        funcion(ruta)
    if os.path.isdir(os.path.join(carpeta, ".git")):
        shutil.rmtree(os.path.join(carpeta, ".git"), onerror=forzar)
    total, archivos = 0, 0
    for raiz, dirs, nombres in os.walk(carpeta):
        for n in dirs + nombres:
            ruta = os.path.join(raiz, n)
            modo = os.lstat(ruta).st_mode
            if not (stat.S_ISREG(modo) or stat.S_ISDIR(modo)):
                raise ValueError("el repositorio contiene un enlace o archivo especial (%s)"
                                 % os.path.relpath(ruta, carpeta)[:60])
            if stat.S_ISREG(modo):
                total += os.lstat(ruta).st_size
                archivos += 1
    if total > MAX_REPO or archivos > MAX_ARCHIVOS_REPO:
        raise ValueError("el repositorio supera %d MB o %d archivos"
                         % (MAX_REPO // (1024 * 1024), MAX_ARCHIVOS_REPO))
    if not os.path.isfile(os.path.join(carpeta, "Dockerfile")):
        raise ValueError("no hay un Dockerfile en la raiz del repositorio")


def leer_repositorios():
    datos = leer_json(REPOSITORIOS, 1024 * 1024)
    return {k: v for k, v in datos.items() if isinstance(v, dict)} if isinstance(datos, dict) else {}


def anotar_repositorio(cliente, **campos):
    reg = leer_repositorios()
    reg.setdefault(cliente, {}).update(campos)
    try:
        escribir_json_admin(REPOSITORIOS, reg, modo=0o600)
    except Exception as err:
        registrar("No se pudo guardar el registro de repositorios: %s" % err)


_ultima_revision = {}       # cliente -> cuando se pregunto a GitHub por ultima vez


def construir_repositorio(cliente, conf, carpeta, repositorio, entrada, forzar=False):
    """
    Lleva el ultimo commit de la rama conectada a una imagen en el cluster.
    Devuelve la etiqueta de la imagen, o None si fallo (con el motivo en entrada).
    Si el commit ya se construyo con la misma conexion, se reutiliza la imagen.
    """
    def fallo(motivo, detalle=None):
        entrada["motivo"] = motivo
        if detalle:
            entrada["detalle"] = [linea[:200] for linea in detalle[-12:]]
        return False

    try:
        conexion = leer_conexion(carpeta)
        sha, rama = consultar_commit(conexion["url"], conexion["rama"])
        _ultima_revision[cliente] = time.time()
    except ValueError as err:
        registrar("RECHAZADO  %s -> %s" % (cliente, err))
        fallo("No se pudo usar el repositorio: %s." % err)
        return None
    slug = conexion["url"][len("https://github.com/"):]
    entrada.update(repositorio=slug, rama=rama, commit=sha[:7])
    etiqueta = "git-" + sha[:12]
    previo = leer_repositorios().get(cliente, {})
    if (not forzar and previo.get("url") == conexion["url"] and previo.get("rama") == rama
            and previo.get("sha") == sha and previo.get("imagen") == "%s:%s" % (repositorio, etiqueta)):
        entrada["mensaje"] = str(previo.get("mensaje", ""))[:120]
        return etiqueta

    # Se anota antes de construir: si el commit falla, la revision periodica
    # no lo vuelve a intentar cada minuto; espera al siguiente commit.
    anotar_repositorio(cliente, intentado=sha, url_intentada=conexion["url"], rama_intentada=rama)
    registrar("CLONANDO  %s -> %s (%s, %s)" % (cliente, slug, rama, sha[:7]))
    temporal = tempfile.mkdtemp(prefix="paas-repo-")
    try:
        contexto = os.path.join(temporal, "contexto")
        try:
            sha, mensaje = clonar_repositorio(conexion["url"], rama, contexto)
            revisar_arbol(contexto)
        except ValueError as err:
            registrar("RECHAZADO  %s -> %s" % (cliente, err))
            fallo("El repositorio fue rechazado: %s." % err)
            return None
        etiqueta = "git-" + sha[:12]
        entrada.update(commit=sha[:7], mensaje=mensaje)
        imagen = "%s:%s" % (repositorio, etiqueta)
        registrar("CONSTRUYENDO  %s -> %s" % (cliente, imagen))
        if not construir_desde_contexto(cliente, conf, contexto, imagen, fallo):
            return None
    finally:
        shutil.rmtree(temporal, ignore_errors=True)
    anotar_repositorio(cliente, url=conexion["url"], rama=rama, sha=sha, imagen=imagen,
                       mensaje=mensaje, intentado=sha, construido=iso())
    return etiqueta


def commit_nuevo(cliente, namespace, carpeta, texto_values):
    """
    Revision periodica: si el cliente despliega desde GitHub con despliegue
    automatico y la rama avanzo desde el ultimo intento, devuelve el commit.
    """
    if time.time() - _ultima_revision.get(cliente, 0) < REVISION_REPOS:
        return None
    _ultima_revision[cliente] = time.time()
    d, errores = interpretar_values(texto_values)
    if (errores or d["image"]["tag"] != MARCA_GIT
            or not d["image"]["repository"].startswith("paas/%s/" % namespace)):
        return None
    try:
        conexion = leer_conexion(carpeta)
        if not conexion["auto"]:
            return None
        sha, rama = consultar_commit(conexion["url"], conexion["rama"])
    except ValueError as err:
        registrar("AVISO  %s -> no se pudo revisar el repositorio: %s" % (cliente, err))
        return None
    previo = leer_repositorios().get(cliente, {})
    if previo.get("url_intentada") != conexion["url"] or previo.get("rama_intentada") != rama:
        return None                       # conexion nueva: la despliega el cambio de huella
    return (sha, rama) if previo.get("intentado") != sha else None


def desplegar(cliente, conf, ruta, entrada=None, forzar=False):
    ns = conf["namespace"]
    release = conf["release"]

    entrada = entrada if entrada is not None else {}

    def rechazar(motivo, detalle):
        registrar("RECHAZADO  %s -> %s" % (cliente, "; ".join(detalle)))
        entrada["motivo"] = motivo
        entrada["detalle"] = detalle
        return False

    # Una sola lectura del archivo del cliente. Todo lo que sigue (plan,
    # dominios y el values que recibe Helm) sale de estos mismos bytes.
    try:
        texto = leer_regular(ruta, 64 * 1024).decode("utf-8")
    except ValueError as err:
        return rechazar("No se pudo leer la configuracion.", [str(err)])
    d, errores = interpretar_values(texto)
    if errores:
        return rechazar("La configuracion no tiene el formato de la plataforma.", errores)
    entrada["imagen"] = "%s:%s" % (d["image"]["repository"], d["image"]["tag"])
    fallas = validar_contra_plan(cliente, d)
    if fallas:
        return rechazar("La configuracion no cumple el plan.", fallas)

    # Dominios: el panel ya aviso, pero puede ser evadido. Aqui se decide.
    hosts, errores = dominios_de(d)
    ajenos = dominios_ajenos(hosts, ns)
    if errores or ajenos:
        return rechazar("Un dominio de la configuracion no esta disponible.",
                        errores + ["%s ya esta asignado a otro cliente" % h for h in ajenos])

    # Desde GitHub: la etiqueta MARCA_GIT se sustituye por la del commit construido.
    carpeta_build = os.path.join(os.path.dirname(ruta), "build")
    repositorio = d["image"]["repository"]
    if d["image"]["tag"] == MARCA_GIT and repositorio.startswith("paas/%s/" % ns):
        etiqueta = construir_repositorio(cliente, conf, os.path.dirname(ruta), repositorio,
                                         entrada, forzar)
        if etiqueta is None:
            registrar("ABORTADO  %s -> no se desplegara sin imagen" % cliente)
            return False
        d["image"]["tag"] = etiqueta
        entrada["imagen"] = "%s:%s" % (repositorio, etiqueta)
    # Si el cliente envio un Dockerfile, construir la imagen antes de desplegar
    elif os.path.isdir(carpeta_build):
        resultado = construir_imagen(cliente, conf, carpeta_build, entrada)
        if resultado is False:
            registrar("ABORTADO  %s -> no se desplegara sin imagen" % cliente)
            return False
        if resultado is True:
            entrada["origen"] = "Imagen construida desde su Dockerfile"

    # Helm recibe el archivo generado por el watcher, en su propio /tmp
    # (PrivateTmp), nunca la ruta del cliente: lo que se comprobo es lo que
    # se despliega aunque el cliente cambie su archivo mientras tanto.
    fd, values_helm = tempfile.mkstemp(prefix="paas-values-", suffix=".yaml")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(generar_values(d))
        cmd = [
            "helm", "upgrade", "--install", release, CHART,
            "--namespace", ns,
            "--values", values_helm,
            "--atomic", "--timeout", "3m",
        ]
        registrar("DESPLEGANDO  %s  (release %s en %s)" % (cliente, release, ns))
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
        except subprocess.TimeoutExpired:
            registrar("ERROR  %s -> helm excedio el tiempo limite" % cliente)
            entrada["motivo"] = "El despliegue excedio el tiempo limite."
            return False
    finally:
        try:
            os.remove(values_helm)
        except Exception:
            pass

    if r.returncode == 0:
        for linea in r.stdout.splitlines():
            if linea.startswith(("NAME:", "STATUS:", "REVISION:")):
                registrar("   %s" % linea.strip())
            if linea.startswith("REVISION:"):
                entrada["revision"] = linea.split(":", 1)[1].strip()
        registrar("OK  %s desplegado" % cliente)
        reservar_dominios(hosts, ns)
        return True

    detalle = (r.stderr or r.stdout).strip().splitlines()
    registrar("ERROR  %s -> %s" % (cliente, detalle[-1] if detalle else "fallo desconocido"))
    entrada["motivo"] = "Helm no pudo aplicar el despliegue."
    entrada["detalle"] = [linea[:200] for linea in detalle[-12:]]
    return False


def main():
    registrar("=" * 60)
    registrar("Servicio de despliegue del PaaS iniciado")
    registrar("  chart:     %s" % CHART)
    registrar("  clientes:  %s" % ", ".join(CLIENTES))
    registrar("  intervalo: %ds" % INTERVALO)
    registrar("=" * 60)

    estado = cargar_estado()
    sembrar_dominios()
    if vaciar_almacen():
        registrar("Almacen de imagenes de construccion limpio")

    while True:
        for cliente, conf in CLIENTES.items():
            try:
                atender(cliente, conf, estado)
            except Exception as err:
                registrar("ERROR  %s -> fallo inesperado del servicio: %s" % (cliente, err))
        time.sleep(INTERVALO)


def sembrar_dominios():
    """
    Llena el registro con los hosts que ya estan desplegados en el cluster,
    no con lo que dicen los archivos de los clientes (que ellos pueden editar).
    Si dos inquilinos ya comparten un host, no se asigna a ninguno: el primero
    que vuelva a desplegar se lo queda.
    """
    try:
        r = subprocess.run([KUBECTL, "get", "ingress", "--all-namespaces", "-o", "json"],
                           capture_output=True, text=True, timeout=60)
        datos = json.loads(r.stdout) if r.returncode == 0 else None
    except Exception as err:
        registrar("No se pudo consultar los Ingress del cluster: %s" % err)
        return
    if not isinstance(datos, dict):
        registrar("No se pudo consultar los Ingress del cluster: %s" % (r.stderr or "")[:120])
        return
    inquilinos = {conf["namespace"] for conf in CLIENTES.values()}
    por_host = {}
    for item in datos.get("items") or []:
        ns = ((item or {}).get("metadata") or {}).get("namespace")
        if ns not in inquilinos:
            continue
        for regla in ((item.get("spec") or {}).get("rules") or []):
            host = str((regla or {}).get("host") or "").lower()
            if host:
                por_host.setdefault(host, set()).add(ns)
    por_ns = {}
    for host, nss in por_host.items():
        if len(nss) > 1:
            registrar("AVISO  %s esta desplegado por varios inquilinos (%s); queda sin asignar"
                      % (host, ", ".join(sorted(nss))))
            continue
        por_ns.setdefault(nss.pop(), []).append(host)
    for ns, hosts in por_ns.items():
        reservar_dominios(hosts, ns, liberar=False)


def atender(cliente, conf, estado):
    """Revisa un cliente y lo despliega si cambio o pidio redesplegar."""
    ruta = os.path.join(RAIZ, cliente, "values.yaml")
    if not os.path.exists(ruta):
        return
    h = huella(ruta)
    if h is None:
        return
    carpeta = os.path.dirname(ruta)
    # Conectar otro repositorio o cambiar la rama tambien es un cambio.
    h_repo = huella(os.path.join(carpeta, "repositorio.json"))
    if h_repo:
        h = hashlib.sha256((h + h_repo).encode()).hexdigest()

    # El panel deja esta marca cuando el cliente pulsa "Redesplegar".
    marca = os.path.join(carpeta, "redesplegar")
    manual = os.path.exists(marca)
    if manual:
        try:
            os.remove(marca)
        except Exception as err:
            # Sin poder borrarla se redesplegaria en cada vuelta.
            registrar("No se pudo retirar la marca de %s: %s" % (cliente, err))
            manual = False

    cambio = estado.get(cliente, {}).get("huella") != h
    nuevo = None
    if not manual and not cambio:
        try:
            texto = leer_regular(ruta, 64 * 1024).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            texto = ""
        nuevo = commit_nuevo(cliente, conf["namespace"], carpeta, texto)
        if not nuevo:
            return

    primera = cliente not in estado
    if manual:
        registrar("REDESPLIEGUE solicitado por %s" % cliente)
    elif nuevo:
        registrar("COMMIT NUEVO en %s (%s) -> %s" % (cliente, nuevo[1], nuevo[0][:7]))
    else:
        registrar("CAMBIO detectado en %s" % ruta if not primera
                  else "Primera lectura de %s" % ruta)

    entrada = {
        "id": datetime.datetime.now().strftime("%Y%m%d%H%M%S%f"),
        "inicio": iso(),
        "estado": "en_curso",
        "origen": ("Redespliegue manual" if manual
                   else "Nuevo commit en %s" % nuevo[1] if nuevo
                   else "Primera lectura" if primera else "Cambio de configuracion"),
        "imagen": imagen_de(ruta),
    }
    if nuevo:
        entrada["commit"] = nuevo[0][:7]
    anotar(carpeta, entrada)
    t0 = time.time()
    ok = desplegar(cliente, conf, ruta, entrada, forzar=manual)
    entrada.update(estado="ok" if ok else "error", fin=iso(),
                   duracion=int(round(time.time() - t0)))
    anotar(carpeta, entrada)

    estado[cliente] = {
        "huella": h,
        "ultimo_intento": ahora(),
        "resultado": "ok" if ok else "error",
    }
    guardar_estado(estado)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        registrar("Servicio detenido")
        sys.exit(0)
