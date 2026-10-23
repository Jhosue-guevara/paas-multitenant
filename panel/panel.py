#!/usr/bin/env python3
"""
Panel de autoservicio del PaaS  ·  v2 con autenticacion por cliente.

Corre como el usuario paas-cliente. No tiene kubeconfig ni acceso al chart.
Cada cliente inicia sesion y solo puede ver y editar su propio values.yaml.

Uso:
    python3 panel.py                      arranca el servidor
    python3 panel.py --crear-cliente      registra un cliente nuevo
    python3 panel.py --listar             muestra los clientes registrados
"""

import os
import re
import sys
import json
import html
import time
import hashlib
import secrets
import stat
import datetime
import shutil
import threading
from email.parser import BytesParser
from email.policy import default as politica_email
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import parse_qs

BASE = os.environ.get("PAAS_BASE", "/var/lib/paas-web")
REGISTRO = os.path.join(BASE, "clientes.json")
PUERTO = int(os.environ.get("PAAS_PUERTO", "8088"))

DOMINIO_BASE = os.environ.get("PAAS_DOMINIO_BASE", "paas.local")
# Lo escribe solo el watcher (paas-admin). El panel lo lee para avisar antes
# de guardar; el watcher vuelve a comprobarlo porque el panel puede evadirse.
REGISTRO_DOMINIOS = os.environ.get("PAAS_DOMINIOS", "/opt/paas/dominios.json")
# Las mismas variables que el watcher: el emisor por defecto y los que se ofrecen.
EMISOR_TLS = os.environ.get("PAAS_EMISOR_TLS", "paas-autofirmado")
EMISORES_TLS = {e.strip() for e in os.environ.get("PAAS_EMISORES_TLS", EMISOR_TLS).split(",")
                if e.strip()} | {EMISOR_TLS}


# Las imagenes que construye la plataforma se cargan en los nodos como
# paas/<namespace>/<app>:<etiqueta>. Son privadas de cada inquilino: nadie
# puede desplegar una imagen paas/ que no lleve su propio namespace. Se
# quita antes el registro por defecto, porque docker.io/paas/... es la misma
# imagen local que paas/...
REGISTROS_POR_DEFECTO = ("docker.io/", "index.docker.io/", "registry-1.docker.io/")


def imagen_de_otro_inquilino(repositorio, namespace):
    r = str(repositorio).lower()
    for registro in REGISTROS_POR_DEFECTO:
        if r.startswith(registro):
            r = r[len(registro):]
            break
    return (r == "paas" or r.startswith("paas/")) and not r.startswith("paas/%s/" % namespace)

# Despliegue desde GitHub: las mismas reglas que el watcher. La conexion se
# guarda en repositorio.json; en el values.yaml la etiqueta MARCA_GIT indica
# "la imagen del ultimo commit construido", y el watcher la sustituye.
MARCA_GIT = "git"
MAX_CONECTADOS = 8
URL_GITHUB = re.compile(r"^https://github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9._-]{1,100})$")
RAMA_GIT = re.compile(r"^(?![-/.])(?!.*\.\.)(?!.*//)(?!.*@\{)(?!.*\.lock$)[A-Za-z0-9._/-]{1,100}(?<![/.])$")


def normalizar_url_github(url):
    """https://github.com/dueno/repo, sin .git ni barra final; None si no es valida."""
    u = str(url or "").strip()
    if u.lower().startswith("github.com/"):
        u = "https://" + u
    if u.endswith("/"):
        u = u[:-1]
    if u.endswith(".git"):
        u = u[:-4]
    m = URL_GITHUB.match(u)
    if not m or m.group(2) in (".", "..") or m.group(1).endswith("-"):
        return None
    return u


def leer_conexiones(perfil):
    ruta = os.path.join(os.path.dirname(perfil["archivo"]), "repositorio.json")
    try:
        with open(ruta, "r", encoding="utf-8") as fh:
            datos = json.load(fh)
    except Exception:
        return None, []
    if not isinstance(datos, dict):
        return None, []
    actual = datos.get("actual") if isinstance(datos.get("actual"), dict) else None
    lista = [c for c in datos.get("conectados") or [] if isinstance(c, dict)
             and normalizar_url_github(c.get("url"))][:MAX_CONECTADOS]
    return actual, lista


def guardar_conexion(perfil, url, rama, auto):
    """Conecta el repositorio y lo pone primero en la lista de los ya usados."""
    _, lista = leer_conexiones(perfil)
    lista = [c for c in lista if (c.get("url"), c.get("rama", "")) != (url, rama)]
    sello = datetime.datetime.now().isoformat(timespec="seconds")
    lista.insert(0, {"url": url, "rama": rama, "usado": sello})
    datos = {"actual": {"url": url, "rama": rama, "auto": bool(auto), "conectado": sello},
             "conectados": lista[:MAX_CONECTADOS]}
    ruta = os.path.join(os.path.dirname(perfil["archivo"]), "repositorio.json")
    tmp = ruta + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(datos, fh, indent=2, ensure_ascii=False)
    os.replace(tmp, ruta)


def es_modo_git(d):
    return str(d.get("tag")) == MARCA_GIT and str(d.get("repository", "")).startswith("paas/")


DURACION_SESION = 60 * 30          # 30 minutos
MAX_INTENTOS = 5                   # por IP antes del bloqueo
BLOQUEO = 300                      # 5 minutos

SEGURO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,62}$")
SEGURO_DOMINIO = re.compile(r"^[a-z0-9]([a-z0-9.\-]{0,61}[a-z0-9])?$")
SEGURO_IMAGEN = re.compile(r"^[a-z0-9]([a-z0-9._/\-]{0,126})$")
SEGURO_VAR = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")

_sesiones = {}
_intentos = {}
_candado = threading.Lock()

# Modulo de deteccion por magic bytes (vive junto a este archivo)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import deteccion
except ImportError:
    deteccion = None


def parsear_multipart(tipo_contenido, cuerpo):
    """
    Separa un envio multipart/form-data en campos de texto y archivos.
    Usa el analizador de correo de la biblioteca estandar: el formato
    multipart de HTTP y el de MIME son el mismo.
    Devuelve (campos, archivos) donde archivos = [(nombre, bytes)].
    """
    cabecera = ("Content-Type: %s\r\nMIME-Version: 1.0\r\n\r\n" % tipo_contenido).encode()
    mensaje = BytesParser(policy=politica_email).parsebytes(cabecera + cuerpo)
    campos, archivos = {}, []
    if not mensaje.is_multipart():
        return campos, archivos
    for parte in mensaje.iter_parts():
        nombre = parte.get_param("name", header="content-disposition")
        if not nombre:
            continue
        archivo = parte.get_filename()
        if archivo:
            datos = parte.get_payload(decode=True) or b""
            if datos:
                archivos.append((archivo, datos))
        else:
            valor = parte.get_payload(decode=True)
            valor = valor.decode("utf-8", "replace") if valor is not None else ""
            campos.setdefault(nombre, []).append(valor)
    return campos, archivos


def registrar_construccion(perfil, nombre_archivo, datos, informe, etiqueta):
    """
    Guarda el archivo del cliente y deja una solicitud de construccion.
    El panel NO ejecuta docker: solo deposita el archivo y la orden.
    El servicio de despliegue, que corre como otro usuario, la recoge.
    """
    destino = os.path.join(os.path.dirname(perfil["archivo"]), "build")
    os.makedirs(destino, exist_ok=True)
    for viejo in os.listdir(destino):
        if viejo != "solicitud.json":
            try:
                os.remove(os.path.join(destino, viejo))
            except Exception:
                pass

    if informe["tipo"] == "dockerfile":
        ruta = os.path.join(destino, "Dockerfile")
    else:
        extension = {"gzip": ".tar.gz", "tar": ".tar", "zip": ".zip",
                     "bzip2": ".tar.bz2", "xz": ".tar.xz"}.get(informe["formato"], ".bin")
        ruta = os.path.join(destino, "contexto" + extension)
    with open(ruta, "wb") as fh:
        fh.write(datos)

    solicitud = {
        "archivo": os.path.basename(ruta),
        "nombre_original": nombre_archivo,
        "tipo": informe["tipo"],
        "formato": informe["formato"],
        "imagen_base": informe["base"],
        "etiqueta": etiqueta,
        "etiqueta_app": re.sub(r"[^a-z0-9._\-]", "",
                               str(perfil.get("app", perfil["usuario"])).lower()) or perfil["usuario"],
        "solicitado": datetime.datetime.now().isoformat(timespec="seconds"),
        "cliente": perfil["usuario"],
    }
    with open(os.path.join(destino, "solicitud.json"), "w", encoding="utf-8") as fh:
        json.dump(solicitud, fh, indent=2, ensure_ascii=False)
    return solicitud


# ============================================================ credenciales
def hashear(contrasena, sal=None):
    sal = sal or secrets.token_hex(16)
    clave = hashlib.scrypt(contrasena.encode("utf-8"), salt=sal.encode("utf-8"),
                           n=16384, r=8, p=1, dklen=32)
    return sal, clave.hex()


def verificar(contrasena, sal, esperado):
    _, obtenido = hashear(contrasena, sal)
    return secrets.compare_digest(obtenido, esperado)


def cargar_registro():
    try:
        with open(REGISTRO, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {}


def guardar_registro(d):
    tmp = REGISTRO + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(d, fh, indent=2, ensure_ascii=False)
    os.replace(tmp, REGISTRO)
    try:
        os.chmod(REGISTRO, 0o600)
    except Exception:
        pass


# ============================================================ sesiones
def crear_sesion(usuario):
    token = secrets.token_urlsafe(32)
    with _candado:
        _sesiones[token] = {
            "usuario": usuario,
            "expira": time.time() + DURACION_SESION,
            "csrf": secrets.token_urlsafe(24),
        }
    return token


def leer_sesion(token):
    if not token:
        return None
    with _candado:
        s = _sesiones.get(token)
        if not s:
            return None
        if s["expira"] < time.time():
            _sesiones.pop(token, None)
            return None
        s["expira"] = time.time() + DURACION_SESION
        return dict(s)


def cerrar_sesion(token):
    with _candado:
        _sesiones.pop(token, None)


def bloqueado(ip):
    with _candado:
        d = _intentos.get(ip)
        if not d:
            return 0
        if d["hasta"] > time.time():
            return int(d["hasta"] - time.time())
        if d["hasta"] and d["hasta"] <= time.time():
            _intentos.pop(ip, None)
        return 0


def fallo_login(ip):
    with _candado:
        d = _intentos.setdefault(ip, {"n": 0, "hasta": 0})
        d["n"] += 1
        if d["n"] >= MAX_INTENTOS:
            d["hasta"] = time.time() + BLOQUEO
            d["n"] = 0


def exito_login(ip):
    with _candado:
        _intentos.pop(ip, None)


# ============================================================ values.yaml
def listar_archivos(perfil):
    """
    Inventario de los archivos del cliente. Solo mira dentro de su propia
    carpeta: nunca se construye una ruta a partir de lo que el cliente envia.
    """
    carpeta = os.path.dirname(perfil["archivo"])
    inventario = []

    def anotar(ruta, categoria):
        try:
            est = os.stat(ruta)
        except Exception:
            return
        nombre = os.path.basename(ruta)
        clase = "texto"
        if deteccion is not None:
            try:
                with open(ruta, "rb") as fh:
                    clase = deteccion._magic(fh.read(512)) or "texto"
            except Exception:
                pass
        inventario.append({
            "nombre": nombre,
            "categoria": categoria,
            "formato": clase,
            "tamano": est.st_size,
            "fecha": datetime.datetime.fromtimestamp(est.st_mtime).strftime("%d/%m/%Y %H:%M"),
            "borrable": categoria == "construccion",
        })

    anotar(perfil["archivo"], "configuracion")
    construccion = os.path.join(carpeta, "build")
    if os.path.isdir(construccion):
        for n in sorted(os.listdir(construccion)):
            anotar(os.path.join(construccion, n), "construccion")
    return inventario


def ruta_segura(perfil, nombre):
    """
    Traduce un nombre de archivo a una ruta real dentro de la carpeta del
    cliente. Devuelve None si el nombre intenta salir de ahi.
    """
    nombre = os.path.basename((nombre or "").strip())
    if not nombre or nombre.startswith("."):
        return None
    carpeta = os.path.dirname(perfil["archivo"])
    if nombre == os.path.basename(perfil["archivo"]):
        return perfil["archivo"]
    candidata = os.path.realpath(os.path.join(carpeta, "build", nombre))
    permitida = os.path.realpath(os.path.join(carpeta, "build"))
    if not candidata.startswith(permitida + os.sep):
        return None
    return candidata if os.path.isfile(candidata) else None


def legible(n):
    for unidad in ("B", "KB", "MB"):
        if n < 1024 or unidad == "MB":
            return "%d %s" % (n, unidad) if unidad == "B" else "%.1f %s" % (n, unidad)
        n /= 1024.0
    return "%d B" % n


def valores_por_defecto():
    return {
        "appName": "mi-web-service", "repository": "nginx", "tag": "alpine",
        "replicaCount": 2, "autoscaling": True, "minReplicas": 2,
        "maxReplicas": 3, "targetCPU": 70, "dominioPropio": "", "tls": False, "emisor": EMISOR_TLS,
        "containerPort": 80, "rpm": 300, "conexiones": 10, "env": [],
    }


def leer_valores(ruta):
    d = valores_por_defecto()
    try:
        with open(ruta, "r", encoding="utf-8") as fh:
            texto = fh.read()
    except Exception:
        return d

    def buscar(clave, pd):
        m = re.search(r"^\s*%s:\s*\"?([^\"#\n]+)\"?" % re.escape(clave), texto, re.M)
        return m.group(1).strip() if m else pd

    d["appName"] = buscar("appName", d["appName"])
    d["repository"] = buscar("repository", d["repository"])
    d["tag"] = buscar("tag", d["tag"])
    d["dominioPropio"] = buscar("propio", d["dominioPropio"]).strip('"')
    d["emisor"] = buscar("emisor", d["emisor"]).strip('"')
    d["tls"] = re.search(r"^\s*tls:\s*true", texto, re.M) is not None
    for k in ("replicaCount", "minReplicas", "maxReplicas", "targetCPU", "containerPort"):
        try:
            d[k] = int(buscar(k, d[k]))
        except (TypeError, ValueError):
            pass
    try:
        d["rpm"] = int(buscar("peticionesPorMinuto", d["rpm"]))
        d["conexiones"] = int(buscar("conexionesSimultaneas", d["conexiones"]))
    except (TypeError, ValueError):
        pass
    d["autoscaling"] = "enabled: true" in texto
    pares = re.findall(r'-\s*name:\s*"?([A-Za-z_][A-Za-z0-9_]*)"?\s*\n\s*value:\s*"?([^"\n]*)"?', texto)
    d["env"] = [{"name": n, "value": v.strip()} for n, v in pares]
    return d


def escribir_valores(ruta, d, cliente):
    sello = datetime.datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    L = [
        "# ============================================================",
        "#  FORMULARIO DE DESPLIEGUE - PLATAFORMA PaaS",
        "#  Generado desde el panel de autoservicio",
        "#  Cliente: %s" % cliente,
        "#  Ultima modificacion: %s" % sello,
        "# ============================================================",
        "",
        "appName: %s" % json.dumps(d["appName"]), "",
        "image:",
        "  repository: %s" % json.dumps(d["repository"]),
        "  tag: %s" % json.dumps(d["tag"]),
        "  pullPolicy: IfNotPresent", "",
        "replicaCount: %d" % d["replicaCount"], "",
        "autoscaling:",
        "  enabled: %s" % ("true" if d["autoscaling"] else "false"),
        "  minReplicas: %d" % d["minReplicas"],
        "  maxReplicas: %d" % d["maxReplicas"],
        "  targetCPU: %d" % d["targetCPU"], "",
    ]
    if d["env"]:
        L.append("env:")
        for v in d["env"]:
            L.append("  - name: %s" % json.dumps(v["name"]))
            L.append("    value: %s" % json.dumps(v["value"]))
    else:
        L.append("env: []")
    L += ["", "containerPort: %d" % d["containerPort"], "",
          "dominio:",
          "  base: %s" % json.dumps(DOMINIO_BASE),
          "  propio: %s" % json.dumps(d.get("dominioPropio", "")),
          "  tls: %s" % ("true" if d.get("tls") else "false"),
          # Los formularios no muestran el emisor: uno que la plataforma ya no
          # ofrece (como el letsencrypt-prod que se escribia antes) pasa al de
          # por defecto al guardar. El editor YAML lo rechaza antes con un aviso.
          "  emisor: %s" % json.dumps(d.get("emisor") if d.get("emisor") in EMISORES_TLS
                                      else EMISOR_TLS), "",
          "rateLimit:", "  enabled: true",
          "  peticionesPorMinuto: %d" % d["rpm"],
          "  conexionesSimultaneas: %d" % d["conexiones"], ""]
    contenido = "\n".join(L)
    with open(ruta, "w", encoding="utf-8") as fh:
        fh.write(contenido)
    return contenido


def validar_yaml_crudo(texto, plan):
    """
    Comprueba el archivo que el cliente escribio a mano.
    Reutiliza la misma validacion del formulario: se extraen los valores
    del texto y se pasan por las mismas reglas, de modo que editar el YAML
    no permite saltarse los topes del plan.
    """
    errores = []
    if len(texto) > 32768:
        return None, ["El archivo supera los 32 KB."]
    if "\t" in texto:
        errores.append("YAML no admite tabulaciones; use espacios.")

    import tempfile
    tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8")
    try:
        tmp.write(texto)
        tmp.close()
        d = leer_valores(tmp.name)
    finally:
        try:
            os.unlink(tmp.name)
        except Exception:
            pass

    if not str(d.get("appName", "")).strip():
        errores.append("Falta el nombre de la aplicacion (appName).")
    if not SEGURO.match(str(d["appName"])):
        errores.append("El nombre de la aplicacion tiene caracteres no permitidos.")
    if not SEGURO_IMAGEN.match(str(d["repository"])):
        errores.append("El repositorio de la imagen no es valido.")
    if not SEGURO.match(str(d["tag"])):
        errores.append("La etiqueta de la imagen no es valida.")

    propio = str(d.get("dominioPropio", "") or "")
    if propio:
        if not SEGURO_DOMINIO.match(propio):
            errores.append("El dominio propio no tiene un formato valido.")
        elif propio == DOMINIO_BASE or propio.endswith("." + DOMINIO_BASE):
            errores.append("No puede usar un subdominio de la plataforma como dominio propio.")

    if d.get("tls") and d.get("emisor") not in EMISORES_TLS:
        errores.append("El emisor de certificados '%s' no esta disponible; use %s."
                       % (str(d.get("emisor"))[:60], ", ".join(sorted(EMISORES_TLS))))

    for clave, tope, etq in (("maxReplicas", plan["maxReplicas"], "replicas maximas"),
                             ("minReplicas", plan["maxReplicas"], "replicas minimas"),
                             ("replicaCount", plan["maxReplicas"], "replicas fijas"),
                             ("rpm", plan["maxRpm"], "peticiones por minuto"),
                             ("conexiones", plan["maxConexiones"], "conexiones simultaneas")):
        v = d.get(clave)
        if isinstance(v, int) and v > tope:
            errores.append("%s: %d supera el tope de su plan (%d)." % (etq, v, tope))
        if isinstance(v, int) and v < 1:
            errores.append("%s debe ser al menos 1." % etq)
    if d["minReplicas"] > d["maxReplicas"]:
        errores.append("El minimo de replicas no puede superar al maximo.")
    if not (10 <= d["targetCPU"] <= 95):
        errores.append("El umbral de CPU debe estar entre 10 y 95.")
    if not (1 <= d["containerPort"] <= 65535):
        errores.append("El puerto debe estar entre 1 y 65535.")
    # Comprobar que ninguna variable quede descartada en silencio
    declaradas = len(re.findall(r"^\s*-\s*name:", texto, re.M))
    if declaradas > len(d["env"]):
        errores.append("Hay %d variable(s) de entorno con nombre no valido; use solo letras, "
                       "numeros y guion bajo, empezando por letra." % (declaradas - len(d["env"])))
    for v in d["env"]:
        if not SEGURO_VAR.match(v["name"]):
            errores.append("La variable '%s' tiene un nombre no permitido." % v["name"][:30])
        if len(v["value"]) > 512:
            errores.append("El valor de '%s' es demasiado largo (maximo 512 caracteres)." % v["name"][:30])
    if len(d["env"]) > 12:
        errores.append("Se admiten como maximo 12 variables de entorno; hay %d." % len(d["env"]))

    return (None, errores) if errores else (d, [])


def _leer_registro_dominios():
    """Lectura defensiva: sin seguir enlaces, sin bloquearse y con tope de tamano."""
    try:
        fd = os.open(REGISTRO_DOMINIOS, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    except OSError:
        return {}
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024:
            return {}
        datos = json.loads(os.read(fd, info.st_size + 1).decode("utf-8"))
        hosts = datos.get("hosts") if isinstance(datos, dict) else None
        return {h: v for h, v in (hosts or {}).items() if isinstance(v, dict)}
    except Exception:
        return {}
    finally:
        os.close(fd)


def recursos_de_otros(d, namespace):
    """Dominios del registro asignados a otro inquilino e imagenes construidas para otro."""
    errores = dominios_en_uso_por_otros(d, namespace)
    repositorio = str(d.get("repository", ""))
    if imagen_de_otro_inquilino(repositorio, namespace):
        if repositorio.count("/") == 1:
            errores.append("Su imagen %s usa el formato anterior, sin cliente. Vuelva a enviar su "
                           "Dockerfile en la seccion Imagen para reconstruirla como paas/%s/..."
                           % (repositorio, namespace))
        else:
            errores.append("La imagen %s pertenece a otro cliente. Las imagenes que construye la "
                           "plataforma para usted empiezan por paas/%s/." % (repositorio, namespace))
    return errores


def dominios_en_uso_por_otros(d, namespace):
    """Errores para los dominios de `d` que el registro asigna a otro inquilino."""
    registro = _leer_registro_dominios()
    errores = []
    sub = subdominio(d)
    if registro.get(sub, {}).get("inquilino") not in (None, namespace):
        errores.append("El subdominio %s ya pertenece a otro cliente de la plataforma; "
                       "cambie el nombre de la aplicacion." % sub)
    propio = str(d.get("dominioPropio", "") or "")
    if propio and registro.get(propio, {}).get("inquilino") not in (None, namespace):
        errores.append("El dominio %s ya esta asignado a otro cliente de la plataforma." % propio)
    return errores


def validar(form, plan, actuales=None):
    """
    Valida los campos que llegaron en el formulario y conserva el resto.
    Cada seccion del panel envia solo lo suyo, asi que los valores que no
    vienen se toman de la configuracion actual del cliente.
    """
    errores = []
    d = dict(actuales) if actuales else valores_por_defecto()
    presente = lambda c: c in form

    def texto(c, patron, pd, etq):
        v = (form.get(c, [""])[0] or "").strip()
        if not v:
            errores.append("%s no puede quedar vacio." % etq); return pd
        if not patron.match(v):
            errores.append("%s tiene caracteres no permitidos." % etq); return pd
        return v

    def numero(c, mn, mx, pd, etq):
        try:
            n = int((form.get(c, [""])[0] or "").strip())
        except ValueError:
            errores.append("%s debe ser un numero." % etq); return pd
        if n < mn or n > mx:
            errores.append("%s debe estar entre %d y %d." % (etq, mn, mx))
            return max(mn, min(n, mx))
        return n

    if presente("appName"):
        d["appName"] = texto("appName", SEGURO, d["appName"], "El nombre de la aplicacion")
    if presente("repository"):
        d["repository"] = texto("repository", SEGURO_IMAGEN, d["repository"], "El repositorio de la imagen")
    if presente("tag"):
        d["tag"] = texto("tag", SEGURO, d["tag"], "La etiqueta de la imagen")
    if presente("seccion_dominio"):
        propio = (form.get("dominioPropio", [""])[0] or "").strip().lower()
        if propio and not SEGURO_DOMINIO.match(propio):
            errores.append("El dominio propio no tiene un formato valido.")
        elif propio and (propio == DOMINIO_BASE or propio.endswith("." + DOMINIO_BASE)):
            errores.append("No puede usar un subdominio de la plataforma como dominio propio.")
        else:
            d["dominioPropio"] = propio
        d["tls"] = form.get("tls", ["off"])[0] == "on"
    if presente("seccion_escalado"):
        d["autoscaling"] = form.get("autoscaling", ["off"])[0] == "on"
        d["replicaCount"] = numero("replicaCount", 1, plan["maxReplicas"], d["replicaCount"], "El numero de replicas")
        d["minReplicas"] = numero("minReplicas", 1, plan["maxReplicas"], d["minReplicas"], "El minimo de replicas")
        d["maxReplicas"] = numero("maxReplicas", 1, plan["maxReplicas"], d["maxReplicas"], "El maximo de replicas")
        if d["minReplicas"] > d["maxReplicas"]:
            errores.append("El minimo de replicas no puede superar al maximo.")
            d["minReplicas"] = d["maxReplicas"]
        d["targetCPU"] = numero("targetCPU", 10, 95, d["targetCPU"], "El umbral de CPU")
    if presente("containerPort"):
        d["containerPort"] = numero("containerPort", 1, 65535, d["containerPort"], "El puerto")
    if presente("rpm"):
        d["rpm"] = numero("rpm", 1, plan["maxRpm"], d["rpm"], "El limite de peticiones")
    if presente("conexiones"):
        d["conexiones"] = numero("conexiones", 1, plan["maxConexiones"], d["conexiones"],
                                 "El limite de conexiones")

    if not presente("seccion_variables"):
        return d, errores

    env, nombres, valores = [], form.get("envName", []), form.get("envValue", [])
    for i, n in enumerate(nombres):
        n = n.strip()
        if not n:
            continue
        if not SEGURO_VAR.match(n):
            errores.append("La variable '%s' tiene un nombre no permitido." % html.escape(n)[:30])
            continue
        v = valores[i].strip() if i < len(valores) else ""
        if len(v) > 512:
            errores.append("El valor de '%s' es demasiado largo." % n); continue
        env.append({"name": n, "value": v})
    d["env"] = env[:12]
    return d, errores


# ============================================================ estilos
# Sistema visual: DESIGN.md (estilo Apple). Lienzo #f5f5f7, tarjetas
# blancas de 28px sin sombra, controles en pildora y un solo azul de accion.
CSS = r"""
:root{--fondo:#fafafa;--blanco:#fff;--borde:#eaeaea;--borde-fuerte:#d4d4d4;--hover:#f2f2f2;
--texto:#171717;--suave:#666;--tenue:#8f8f8f;--primario:#171717;--primario-hover:#383838;
--azul:#0070f3;--rojo:#e5484d;--rojo-fondo:#fff0f0;--ambar:#f5a623;--verde:#1a7f37;--verde-fondo:#effaf2;
--fuente:"Inter",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
--mono:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,monospace;
--lateral:240px;--r:8px;--r-campo:6px}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%;scrollbar-gutter:stable}
[hidden]{display:none!important}
body{margin:0;background:var(--fondo);color:var(--texto);font-family:var(--fuente);
font-size:14px;line-height:1.5;-webkit-font-smoothing:antialiased;font-feature-settings:"cv11","ss01"}
a{color:var(--azul);text-decoration:none}a:hover{text-decoration:underline}
code{font-family:var(--mono);font-size:12.5px;background:var(--hover);border:1px solid var(--borde);
border-radius:4px;padding:1px 5px}
svg{flex:none}

/* ---------- estructura ---------- */
.app{display:flex;min-height:100vh}
.lateral{width:var(--lateral);flex:none;background:var(--blanco);border-right:1px solid var(--borde);
display:flex;flex-direction:column;position:fixed;inset:0 auto 0 0;z-index:40}
.principal{margin-left:var(--lateral);flex:1;min-width:0;display:flex;flex-direction:column}

/* ---------- barra lateral ---------- */
.marca{display:flex;align-items:center;gap:10px;height:56px;padding:0 16px;border-bottom:1px solid var(--borde)}
.sello{width:24px;height:24px;border-radius:6px;background:var(--primario);color:#fff;display:grid;
place-items:center;font-weight:700;font-size:12px;flex:none}
.marca .logo{font-size:14px;font-weight:600;letter-spacing:-.01em}
.marca .sub{display:none}
.cuenta{margin:12px 12px 4px;padding:8px 10px;border:1px solid var(--borde);border-radius:var(--r);
display:flex;flex-direction:column}
.cuenta .nombre{font-size:13px;font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.cuenta .ns{font-family:var(--mono);font-size:11.5px;color:var(--suave);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.menu{padding:4px 12px 12px;flex:1;overflow-y:auto}
.menu .grupo{font-size:12px;font-weight:500;color:var(--tenue);padding:16px 8px 4px}
.menu a{display:flex;align-items:center;gap:10px;width:100%;color:var(--suave);font-size:14px;
padding:6px 8px;border-radius:6px;transition:background .12s,color .12s}
.menu a svg{width:16px;height:16px}
.menu a:hover{background:var(--hover);color:var(--texto);text-decoration:none}
.menu a[aria-current=page]{background:var(--hover);color:var(--texto);font-weight:500}
.pie-lateral{padding:12px;border-top:1px solid var(--borde)}
.pie-lateral a{display:flex;align-items:center;gap:10px;padding:6px 8px;border-radius:6px;
font-size:13px;color:var(--suave)}
.pie-lateral a svg{width:16px;height:16px}
.pie-lateral a:hover{background:var(--hover);color:var(--texto);text-decoration:none}

/* ---------- cabecera ---------- */
.cabecera{position:sticky;top:0;z-index:30;display:flex;align-items:center;justify-content:space-between;
gap:16px;height:56px;padding:0 32px;background:rgba(255,255,255,.9);
-webkit-backdrop-filter:saturate(180%) blur(8px);backdrop-filter:saturate(180%) blur(8px);
border-bottom:1px solid var(--borde)}
.miga{display:flex;align-items:center;gap:8px;min-width:0;font-size:14px;white-space:nowrap}
.miga span{color:var(--suave);overflow:hidden;text-overflow:ellipsis}
.miga .sep{color:var(--borde-fuerte)}
.miga b{font-weight:500}
.acciones-cab{display:flex;align-items:center;gap:16px;flex:none}
.en-linea{display:inline-flex;align-items:center;gap:6px;font-size:13px;color:var(--suave)}
.en-linea i{width:8px;height:8px;border-radius:50%;background:#45a557}
.cambios{display:none;align-items:center;gap:6px;font-size:13px;color:var(--suave)}
.cambios i{width:6px;height:6px;border-radius:50%;background:var(--ambar)}
.cambios.visible{display:inline-flex}

/* ---------- contenido ---------- */
.lienzo{padding:32px;flex:1}
.seccion{max-width:960px;margin:0 auto}
.seccion>h2{font-size:24px;line-height:1.3;font-weight:600;letter-spacing:-.02em;margin:0 0 4px}
.seccion>.guia{font-size:14px;color:var(--suave);margin:0 0 24px;max-width:70ch}

.panel{background:var(--blanco);border:1px solid var(--borde);border-radius:var(--r);padding:24px;margin-bottom:16px}
.panel h3{font-size:16px;line-height:1.4;font-weight:600;letter-spacing:-.01em;margin:0 0 4px}
.panel .ayuda{font-size:14px;color:var(--suave);margin:0 0 20px}

/* ---------- campos ---------- */
.rejilla{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:16px}
.campo{display:block;min-width:0}
.etiqueta{display:block;font-size:13px;font-weight:500;color:var(--texto);margin:0 0 6px}
.pista,.msg{display:block;font-size:12.5px;line-height:1.4;margin:6px 0 0}
.pista{color:var(--tenue)}
.msg{color:var(--rojo)}
.campo.invalido .pista{display:none}
input[type=text],input[type=password],input[type=number]{width:100%;height:36px;margin:0;
background:var(--blanco);color:var(--texto);border:1px solid var(--borde-fuerte);border-radius:var(--r-campo);
padding:0 12px;font-family:var(--fuente);font-size:14px;-webkit-appearance:none;appearance:none;
transition:border-color .12s,box-shadow .12s}
input::placeholder{color:var(--tenue);opacity:1}
input:hover{border-color:#a3a3a3}
input:focus{outline:none;border-color:var(--texto);box-shadow:0 0 0 3px rgba(0,0,0,.08)}
input[type=number]{font-variant-numeric:tabular-nums;-moz-appearance:textfield}
input[type=number]::-webkit-inner-spin-button,input[type=number]::-webkit-outer-spin-button{-webkit-appearance:none;margin:0}
.campo.invalido input{border-color:var(--rojo)}
.campo.invalido input:focus{box-shadow:0 0 0 3px rgba(229,72,77,.15)}

.interruptor{display:inline-flex;align-items:center;gap:10px;margin-bottom:20px;cursor:pointer}
.interruptor span{font-size:14px;font-weight:500}
input[role=switch]{-webkit-appearance:none;appearance:none;width:36px;height:20px;margin:0;flex:none;
border-radius:9999px;background:var(--borde-fuerte);position:relative;cursor:pointer;transition:background .15s}
input[role=switch]::before{content:"";position:absolute;top:2px;left:2px;width:16px;height:16px;
border-radius:50%;background:#fff;box-shadow:0 1px 2px rgba(0,0,0,.2);transition:transform .15s}
input[role=switch]:checked{background:var(--primario)}
input[role=switch]:checked::before{transform:translateX(16px)}
input[role=switch]:focus-visible{outline:2px solid var(--azul);outline-offset:2px}
.bloque{transition:opacity .15s}
.bloque+.bloque{margin-top:20px;padding-top:20px;border-top:1px solid var(--borde)}
.bloque .titulo-bloque{font-size:13px;font-weight:500;color:var(--suave);margin:0 0 12px}
.bloque.inactivo{opacity:.5}
.bloque.inactivo:focus-within{opacity:1}

/* ---------- estado ---------- */
.estados{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px;margin-bottom:16px}
.estado-caja{background:var(--blanco);border:1px solid var(--borde);border-radius:var(--r);padding:16px 20px;min-width:0}
.estado-caja .rotulo{font-size:13px;color:var(--suave);margin-bottom:8px}
.estado-caja .dato{font-size:24px;line-height:1.2;font-weight:600;letter-spacing:-.02em;font-variant-numeric:tabular-nums}
.estado-caja .dato.chico{font-size:14px;line-height:1.4;font-weight:500;letter-spacing:0;font-family:var(--mono);word-break:break-all}
.estado-caja .nota{font-size:12.5px;color:var(--tenue);margin-top:6px}

/* ---------- barras de cuota ---------- */
.cuota{margin-bottom:16px}.cuota:last-child{margin-bottom:0}
.cuota .fila{display:flex;justify-content:space-between;gap:12px;font-size:14px;margin-bottom:6px}
.cuota .fila span:last-child{color:var(--suave);font-variant-numeric:tabular-nums;font-size:13px}
.barra{height:6px;background:var(--hover);border-radius:9999px;overflow:hidden}
.barra i{display:block;height:100%;background:var(--azul);border-radius:9999px}
.barra i.alta{background:var(--ambar)}

/* ---------- botones ---------- */
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;height:32px;padding:0 12px;
border-radius:var(--r-campo);border:1px solid transparent;font-family:var(--fuente);font-size:14px;
font-weight:500;cursor:pointer;white-space:nowrap;transition:background .12s,border-color .12s,opacity .12s}
.btn-azul{background:var(--primario);color:#fff}
.btn-azul:hover{background:var(--primario-hover)}
.btn-linea{background:var(--blanco);color:var(--texto);border-color:var(--borde-fuerte)}
.btn-linea:hover{background:var(--hover)}
.btn[disabled]{opacity:.5;cursor:default}
.btn .giro{display:none;width:12px;height:12px;border:2px solid rgba(255,255,255,.35);
border-top-color:#fff;border-radius:50%;animation:girar .7s linear infinite}
.btn.cargando .giro{display:inline-block}
@keyframes girar{to{transform:rotate(360deg)}}
.btn:focus-visible,.menu a:focus-visible,.quitar:focus-visible,.mostrar:focus-visible,
.pie-lateral a:focus-visible{outline:2px solid var(--azul);outline-offset:2px}
a.btn{text-decoration:none}

/* ---------- barra de guardado ---------- */
.acciones{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-top:-1px;
padding:12px 16px;background:var(--fondo);border:1px solid var(--borde);border-radius:var(--r)}
.acciones>span{font-size:13px;color:var(--suave)}

/* ---------- variables ---------- */
.cabeza-vars,.fila-var{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.5fr) 36px;gap:8px}
.cabeza-vars{margin-bottom:6px}
.cabeza-vars span{font-size:13px;font-weight:500}
.fila-var{align-items:start;margin-bottom:8px}
.fila-var input[name=envName]{font-family:var(--mono);font-size:13px}
.quitar{width:36px;height:36px;border-radius:var(--r-campo);border:1px solid transparent;background:transparent;
color:var(--tenue);cursor:pointer;display:grid;place-items:center;transition:background .12s,color .12s}
.quitar:hover{background:var(--rojo-fondo);color:var(--rojo)}
.pie-vars{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-top:16px}
.contador{font-size:13px;color:var(--tenue);font-variant-numeric:tabular-nums}

/* ---------- origen de la imagen ---------- */
.opciones{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-bottom:20px}
.opcion{display:flex;gap:10px;align-items:flex-start;border:1px solid var(--borde-fuerte);border-radius:var(--r);
padding:14px 16px;cursor:pointer;transition:border-color .12s,box-shadow .12s}
.opcion:hover{border-color:#a3a3a3}
.opcion:has(input:checked){border-color:var(--texto);box-shadow:0 0 0 1px var(--texto)}
.opcion input{accent-color:var(--primario);width:16px;height:16px;margin:2px 0 0;flex:none}
.opcion b{display:block;font-size:14px;font-weight:500}
.opcion em{display:block;font-style:normal;font-size:13px;color:var(--suave);margin-top:2px}
.zona{position:relative;display:flex;flex-direction:column;align-items:center;gap:4px;text-align:center;
border:1px dashed var(--borde-fuerte);border-radius:var(--r);background:var(--fondo);padding:28px 24px;
cursor:pointer;transition:border-color .12s,background .12s}
.zona svg{color:var(--tenue);margin-bottom:6px;width:24px;height:24px}
.zona:hover,.zona.encima{border-color:var(--texto);background:var(--blanco)}
.zona:focus-within{border-color:var(--texto);box-shadow:0 0 0 3px rgba(0,0,0,.08)}
.zona input[type=file]{position:absolute;inset:0;width:100%;height:100%;opacity:0;cursor:pointer}
.zona .titulo{font-size:14px;font-weight:500}
.zona .titulo u{color:var(--azul);text-decoration:none}
.zona .detalle{font-size:13px;color:var(--suave)}
.zona .elegido{margin-top:8px;font-family:var(--mono);font-size:12.5px;background:var(--blanco);
border:1px solid var(--borde);border-radius:var(--r-campo);padding:4px 10px}
.campo.invalido .zona{border-color:var(--rojo);background:var(--rojo-fondo)}
.nota-archivo{font-size:13px;color:var(--suave);margin:12px 0 0}

/* ---------- repositorio de GitHub ---------- */
.repo-actual{border:1px solid var(--borde);border-radius:var(--r);margin-bottom:20px;overflow:hidden}
.repo-fila{display:flex;gap:12px;align-items:flex-start;padding:14px 16px}
.repo-fila>svg{color:var(--suave);margin-top:2px}
.repo-nombre{display:flex;flex-direction:column;min-width:0;flex:1}
.repo-nombre a,.repo-nombre b{font-weight:500;color:var(--texto);overflow-wrap:anywhere}
.repo-meta{display:flex;flex-wrap:wrap;align-items:center;gap:6px 10px;font-size:13px;color:var(--suave);margin-top:2px}
.chip{display:inline-flex;align-items:center;gap:4px;height:22px;padding:0 8px;border-radius:9999px;
background:var(--hover);border:1px solid var(--borde);font-family:var(--mono);font-size:12px;color:var(--texto)}
.repo-commit{display:flex;flex-wrap:wrap;align-items:center;gap:8px 10px;padding:10px 16px;
background:var(--fondo);border-top:1px solid var(--borde);font-size:13px;color:var(--suave)}
.repo-commit span:not(.insignia){color:var(--texto);min-width:0;overflow-wrap:anywhere}
.repo-commit time{margin-left:auto;color:var(--tenue)}
.repos{list-style:none;margin:0 0 20px;padding:0;border:1px solid var(--borde);border-radius:var(--r)}
.repos li{display:flex;align-items:center;gap:12px;padding:10px 16px;border-bottom:1px solid var(--borde)}
.repos li:last-child{border-bottom:0}
.repos li>svg{color:var(--suave)}
.repos .repo-meta{margin-top:0}
.repo-campos{margin-bottom:16px}
.repo-auto{margin-bottom:0}
#bloque-repositorio .titulo-bloque{font-size:13px;font-weight:500;color:var(--suave);margin:0 0 10px}

/* ---------- avisos ---------- */
.errores,.exito,.informe{border:1px solid;border-radius:var(--r);padding:12px 16px;font-size:14px;margin-bottom:16px}
.errores{background:var(--rojo-fondo);border-color:#fcd0d1}
.errores p{margin:0 0 4px;font-weight:500;color:var(--rojo)}
.errores ul{margin:0;padding-left:18px}
.errores>span{color:var(--texto)}
.exito{background:var(--verde-fondo);border-color:#c6ecd0;color:var(--verde)}
.informe{margin:16px 0 0}
.informe p{margin:0 0 4px}.informe p:last-child{margin-bottom:0}
.informe ul{margin:6px 0 0;padding-left:18px}
.informe .destacado{font-weight:500}
.informe.aceptado{background:#f0f7ff;border-color:#cce3ff}
.informe.rechazado{background:var(--rojo-fondo);border-color:#fcd0d1;color:var(--rojo)}

/* ---------- tabla de dominios ---------- */
.tabla-envoltura{overflow-x:auto;border:1px solid var(--borde);border-radius:var(--r)}
.tabla{border-collapse:collapse;width:100%;font-size:14px;min-width:560px}
.tabla th{text-align:left;font-size:13px;font-weight:500;color:var(--suave);padding:10px 16px;
background:var(--fondo);border-bottom:1px solid var(--borde)}
.tabla td{padding:12px 16px;border-bottom:1px solid var(--borde);vertical-align:middle}
.tabla tr:last-child td{border-bottom:0}
.tabla .vacio{color:var(--tenue);text-align:center}
.estado-dom{display:inline-flex;align-items:center;gap:6px;font-size:13px}
.estado-dom i{width:8px;height:8px;border-radius:50%}
.estado-dom.viva{color:var(--texto)}.estado-dom.viva i{background:#45a557}
.estado-dom.gris{color:var(--suave)}.estado-dom.gris i{background:var(--ambar)}
.registro-dns{display:grid;grid-template-columns:auto 1fr;gap:4px 16px;margin:16px 0 0;
padding:12px 16px;background:var(--fondo);border:1px solid var(--borde);border-radius:var(--r);font-size:13px}
.registro-dns dt{color:var(--suave)}.registro-dns dd{margin:0;font-family:var(--mono)}

/* ---------- actividad ---------- */
.actividad{list-style:none;margin:0;padding:0}
.actividad li{display:flex;gap:16px;padding:10px 0;border-bottom:1px solid var(--borde);font-size:14px}
.actividad li:first-child{padding-top:0}
.actividad li:last-child{border-bottom:0;padding-bottom:0}
.actividad .hora{color:var(--tenue);font-variant-numeric:tabular-nums;flex:none;width:120px;font-size:13px}

.editor{display:block;width:100%;min-height:460px;background:var(--blanco);color:var(--texto);
border:1px solid var(--borde-fuerte);border-radius:var(--r-campo);padding:16px;font-family:var(--mono);
font-size:13px;line-height:1.7;resize:vertical;tab-size:2;transition:border-color .12s,box-shadow .12s}
.editor:hover{border-color:#a3a3a3}
.editor:focus{outline:none;border-color:var(--texto);box-shadow:0 0 0 3px rgba(0,0,0,.08)}
.acciones .grupo-botones{display:flex;gap:8px}
pre{background:var(--blanco);color:var(--texto);border:1px solid var(--borde);border-radius:var(--r);
padding:20px;overflow-x:auto;margin:0;font-family:var(--mono);font-size:13px;line-height:1.7}

/* ---------- acceso ---------- */
.acceso{min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;
padding:40px 16px;background:var(--fondo)}
.acceso-caja{width:100%;max-width:380px;background:var(--blanco);border:1px solid var(--borde);
border-radius:12px;padding:32px}
.acceso-caja .sello{width:32px;height:32px;border-radius:8px;font-size:15px;margin-bottom:24px}
.acceso-caja h1{font-size:20px;line-height:1.3;font-weight:600;letter-spacing:-.02em;margin:0 0 4px}
.acceso-caja .sub{font-size:14px;color:var(--suave);margin:0 0 24px}
.acceso-campos{display:flex;flex-direction:column;gap:16px}
.clave{position:relative}
.clave input{padding-right:76px}
.mostrar{position:absolute;right:4px;top:4px;height:28px;padding:0 10px;border-radius:4px;border:0;
background:transparent;color:var(--suave);font-family:var(--fuente);font-size:13px;cursor:pointer}
.mostrar:hover{background:var(--hover);color:var(--texto)}
.pista.mayus{color:var(--ambar)}
.acceso .btn-azul{width:100%;height:36px;margin-top:24px}
.aviso{background:var(--rojo-fondo);border:1px solid #fcd0d1;border-radius:var(--r);padding:10px 12px;
margin-bottom:20px;font-size:13px;color:var(--rojo)}
.acceso-pie{text-align:center;font-size:12.5px;color:var(--tenue);margin:20px 0 0;line-height:1.5}

/* ---------- marco tipo Render ---------- */
.marco{min-height:100vh;display:flex;flex-direction:column}
.barra-top{display:flex;align-items:center;justify-content:space-between;gap:16px;height:52px;
padding:0 24px;background:var(--blanco);border-bottom:1px solid var(--borde)}
.barra-top .izq{display:flex;align-items:center;gap:10px;min-width:0;font-size:14px;white-space:nowrap}
.barra-top .izq a{color:var(--texto)}
.barra-top .izq a.sello{color:#fff;text-decoration:none}
.barra-top .izq .sep{color:var(--borde-fuerte)}
.barra-top .izq .tenue{color:var(--suave);overflow:hidden;text-overflow:ellipsis}
.barra-top .der{display:flex;align-items:center;gap:14px;flex:none}
.barra-top .der .ns{font-family:var(--mono);font-size:12px;color:var(--suave)}
.btn-chico{height:28px;padding:0 10px;font-size:13px}
.servicio{background:var(--blanco);border-bottom:1px solid var(--borde)}
.servicio-in{width:100%;max-width:1120px;margin:0 auto;padding:24px 24px 0;display:flex;align-items:flex-start;
justify-content:space-between;gap:20px;flex-wrap:wrap}
.servicio-titulo{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.servicio-titulo h1{font-size:22px;line-height:1.3;font-weight:600;letter-spacing:-.02em;margin:0}
.servicio-meta{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:6px;font-size:13px;color:var(--suave)}
.servicio-meta code{font-size:12px}
.servicio-acciones{display:flex;gap:8px;align-items:center}
.servicio-acciones form{margin:0}
.pestanas{width:100%;max-width:1120px;margin:16px auto 0;padding:0 24px;display:flex;gap:4px;
overflow-x:auto;overflow-y:hidden;scrollbar-width:none}
.pestanas::-webkit-scrollbar{display:none}
.pestanas a{position:relative;display:block;padding:10px 12px;font-size:14px;color:var(--suave);white-space:nowrap;border-radius:6px 6px 0 0}
.pestanas a:hover{color:var(--texto);text-decoration:none;background:var(--hover)}
.pestanas a[aria-current=page]{color:var(--texto);font-weight:500}
.pestanas a[aria-current=page]::after{content:"";position:absolute;left:8px;right:8px;bottom:0;height:2px;
background:var(--texto);border-radius:2px}
.contenido{width:100%;max-width:1120px;margin:0 auto;padding:28px 24px 64px}
.ajustes{display:grid;grid-template-columns:200px minmax(0,1fr);gap:32px;align-items:start}
.subnav{position:sticky;top:16px;display:flex;flex-direction:column;gap:2px}
.subnav a{display:flex;align-items:center;gap:10px;padding:7px 10px;border-radius:6px;font-size:14px;color:var(--suave)}
.subnav a svg{width:16px;height:16px}
.subnav a:hover{background:var(--hover);color:var(--texto);text-decoration:none}
.subnav a[aria-current=page]{background:var(--hover);color:var(--texto);font-weight:500}
.seccion.ancha{max-width:none;width:100%}
.ajustes .seccion{width:100%;max-width:820px;margin:0}
.encabezado-bloque{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:0 0 12px}
.encabezado-bloque h3{font-size:16px;font-weight:600;margin:0}

/* estado del servicio */
.punto{width:10px;height:10px;border-radius:50%;flex:none;background:var(--tenue)}
.punto.activo{background:#45a557;box-shadow:0 0 0 3px rgba(69,165,87,.18)}
.punto.curso{background:var(--ambar);animation:latido 1.2s ease-in-out infinite}
.punto.fallo{background:var(--rojo)}
@keyframes latido{50%{box-shadow:0 0 0 5px rgba(245,166,35,.2)}}
.insignia{display:inline-flex;align-items:center;height:22px;padding:0 8px;border-radius:9999px;font-size:12px;
font-weight:500;border:1px solid var(--borde);color:var(--suave);background:var(--fondo);white-space:nowrap}
.insignia.activo{color:#1a7f37;background:#effaf2;border-color:#c6ecd0}
.insignia.curso{color:#9a6700;background:#fff8e6;border-color:#f5dfa6}
.insignia.fallo{color:#c62a2f;background:var(--rojo-fondo);border-color:#fcd0d1}

/* lista de despliegues */
.lista{background:var(--blanco);border:1px solid var(--borde);border-radius:var(--r)}
.desp{display:grid;grid-template-columns:120px minmax(0,1fr) auto;gap:16px;align-items:start;
padding:14px 16px;border-bottom:1px solid var(--borde)}
.desp:last-child{border-bottom:0}
.desp-titulo{font-weight:500}
.desp-meta{display:flex;flex-wrap:wrap;gap:6px 8px;align-items:center;margin-top:4px;font-size:13px;color:var(--suave)}
.desp-meta code{font-size:12px}
.desp-motivo{margin-top:6px;font-size:13px;color:#c62a2f}
.desp time{font-size:13px;color:var(--tenue);white-space:nowrap;font-variant-numeric:tabular-nums}
.desp details{margin-top:8px}
.desp summary{cursor:pointer;font-size:13px;color:var(--suave)}
.desp details pre{margin-top:8px;padding:12px;font-size:12px;background:var(--fondo)}
.vacio-grande{padding:40px 24px;text-align:center;color:var(--suave)}
.vacio-grande b{display:block;color:var(--texto);font-weight:500;margin-bottom:4px}
.cifras{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:16px;margin-bottom:16px}

@media (max-width:900px){
  .barra-top{padding:0 16px}.barra-top .der .ns{display:none}
  .servicio-in,.pestanas,.contenido{padding-left:16px;padding-right:16px}
  .ajustes{grid-template-columns:1fr;gap:16px}
  .subnav{position:static;flex-direction:row;overflow-x:auto}
  .subnav a{white-space:nowrap}
  .desp{grid-template-columns:1fr}
}
@media (max-width:900px){
  :root{--lateral:0px}
  .app{flex-direction:column}
  .lateral{position:static;width:100%;border-right:0;border-bottom:1px solid var(--borde)}
  .principal{margin-left:0}
  .cuenta,.menu .grupo,.pie-lateral{display:none}
  .menu{display:flex;gap:2px;overflow-x:auto;padding:8px 12px}
  .menu a{width:auto;white-space:nowrap}
  .cabecera{padding:0 16px}
  .en-linea,.acciones-cab .btn{display:none}
  .lienzo{padding:24px 16px}
  .panel{padding:20px}
  .cabeza-vars{display:none}
  .fila-var{grid-template-columns:minmax(0,1fr) 36px;padding-bottom:8px;border-bottom:1px solid var(--borde)}
  .fila-var .campo:nth-child(2){grid-row:2}
  .actividad .hora{width:96px}
}
@media (prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
"""

# Utilidades compartidas por la pagina de acceso y la consola.
JS_COMUN = r"""
function pintar(el,txt){
  var c=el.closest('.campo')||el.parentNode,m=c.querySelector('.msg');
  if(el.dataset.desc===undefined)el.dataset.desc=el.getAttribute('aria-describedby')||'';
  if(txt){
    if(!m){m=document.createElement('span');m.className='msg';
      m.id='msg-'+Math.random().toString(36).slice(2,9);c.appendChild(m);}
    m.textContent=txt;c.classList.add('invalido');el.setAttribute('aria-invalid','true');
    el.setAttribute('aria-describedby',(el.dataset.desc+' '+m.id).trim());
  }else{
    if(m)m.remove();c.classList.remove('invalido');el.removeAttribute('aria-invalid');
    if(el.dataset.desc)el.setAttribute('aria-describedby',el.dataset.desc);
    else el.removeAttribute('aria-describedby');
  }
}
"""

# Las reglas replican las de validar() en el servidor: el navegador avisa
# antes de enviar, pero la validacion que manda sigue siendo la del servidor.
JS = r"""
(function(){
'use strict';
var MAX_ARCHIVO=24*1024*1024,MAX_VARS=12;
var REGLAS={
  nombre:{re:/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/,
    msg:'Use letras, números, punto, guion o guion bajo, empezando por letra o número (máx. 63).'},
  etiqueta:{re:/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/,
    msg:'Use letras, números, punto, guion o guion bajo. Ej.: latest o 1.4.2'},
  dominio:{re:/^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$/,
    msg:'Solo minúsculas, números, punto y guion; sin punto ni guion al inicio o al final.'},
  imagen:{re:/^[a-z0-9][a-z0-9._\/-]{0,126}$/,
    msg:'Solo minúsculas, números, punto, guion, guion bajo y barra. Ej.: usuario/mi-app'},
  variable:{re:/^[A-Za-z_][A-Za-z0-9_]{0,62}$/,
    msg:'Empiece con letra o guion bajo y use solo letras, números o guion bajo.'},
  github:{re:/^(https:\/\/)?github\.com\/[A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9._-]{1,100}\/?$/,
    msg:'Use la dirección de un repositorio público de github.com: https://github.com/usuario/repositorio'},
  rama:{re:/^(?![-\/.])(?!.*\.\.)(?!.*\/\/)(?!.*@\{)(?!.*\.lock$)[A-Za-z0-9._\/-]{1,100}$/,
    msg:'Use letras, números, punto, guion, guion bajo o barra. Ej.: main o release/1.0'}
};
var form=document.querySelector('form[id^="f-"]');if(!form)return;
// Tras un envio con errores la barra muestra /guardar/...; se corrige para que recargar no reenvie.
try{var propia='/'+form.id.slice(2);if(location.pathname!==propia)history.replaceState(null,'',propia);}catch(e){}
var sucio=false;
function $(s,c){return (c||document).querySelector(s);}
function $$(s,c){return Array.prototype.slice.call((c||document).querySelectorAll(s));}
var botones=$$('button[type=submit]').filter(function(b){return b.form===form;});
function modoActual(){var r=$('input[name=modo]:checked',form);return r?r.value:'';}
function modoArchivo(){return modoActual()==='archivo';}

function error(el){
  var v=(el.value||'').trim(),r=el.dataset.regla;
  if(el.type==='file'){
    if(!modoArchivo())return '';
    if(!el.files||!el.files.length)return 'Seleccione un Dockerfile o un comprimido.';
    if(el.files[0].size===0)return 'El archivo está vacío.';
    if(el.files[0].size>MAX_ARCHIVO)return 'El archivo pesa más de 24 MB.';
    return '';
  }
  if(el.closest('#bloque-enlace')&&modoActual()!=='enlace')return '';
  if(el.closest('#bloque-repositorio')){
    if(modoActual()!=='repositorio')return '';
    if(r==='rama')return v===''||(REGLAS.rama.re.test(v)&&!/[\/.]$/.test(v))?'':REGLAS.rama.msg;
    if(r==='github'){
      if(v==='')return el.dataset.conectado?'':'Pegue la URL de su repositorio de GitHub.';
      if(/^git@|^ssh:/i.test(v))return 'Use la dirección https, no la de SSH.';
      return REGLAS.github.re.test(v.replace(/\.git\/?$/,''))?'':REGLAS.github.msg;
    }
  }
  if(el.type==='number'){
    if(el.validity&&el.validity.badInput)return 'Use solo números enteros.';
    if(v==='')return 'Indique un valor.';
    if(!/^\d+$/.test(v))return 'Use solo números enteros.';
    var n=parseInt(v,10),mn=parseInt(el.min,10),mx=parseInt(el.max,10);
    if((!isNaN(mn)&&n<mn)||(!isNaN(mx)&&n>mx))return 'Debe estar entre '+mn+' y '+mx+'.';
    if(el.name==='maxReplicas'){
      var m=$('input[name=minReplicas]',form),mv=m?m.value.trim():'';
      if(/^\d+$/.test(mv)&&n<parseInt(mv,10))return 'No puede ser menor que el mínimo ('+parseInt(mv,10)+').';
    }
    return '';
  }
  if(r==='valor')return v.length>512?'Máximo 512 caracteres (tiene '+v.length+').':'';
  if(r==='variable'){
    var fila=el.closest('.fila-var'),val=fila?$('input[name=envValue]',fila).value.trim():'';
    if(v==='')return val?'Indique el nombre de la variable.':'';
    if(!REGLAS.variable.re.test(v))return REGLAS.variable.msg;
    var iguales=$$('input[name=envName]',form).filter(function(i){return i.value.trim()===v;}).length;
    return iguales>1?'Ya existe una variable con este nombre.':'';
  }
  if(r==='dominioPropio'){
    if(v==='')return '';
    if(/^https?:\/\//i.test(v))return 'Escríbalo sin http:// ni https://.';
    if(!REGLAS.dominio.re.test(v))return REGLAS.dominio.msg;
    var base=el.dataset.base||'';
    if(base&&(v===base||v.slice(-base.length-1)==='.'+base))
      return 'Ese es un subdominio de la plataforma; aquí va su dominio propio.';
    return '';
  }
  if(v==='')return 'Este campo es obligatorio.';
  var regla=REGLAS[r];
  return regla&&!regla.re.test(v)?regla.msg:'';
}
function revisar(el){var t=error(el);pintar(el,t);return !t;}
function campos(){return $$('input[data-regla],input[type=number]',form);}
function relacionados(el){
  var l=[el];
  if(el.name==='minReplicas')l.push($('input[name=maxReplicas]',form));
  var fila=el.closest('.fila-var');if(fila)l=l.concat($$('input',fila));
  if(el.name==='envName')l=l.concat($$('input[name=envName]',form));
  return l.filter(function(x,i){return x&&l.indexOf(x)===i&&x.dataset.tocado;});
}
function refrescar(el){
  relacionados(el).forEach(revisar);
  var av=$('#aviso-cliente');if(av&&!$('.campo.invalido',form))av.hidden=true;
}
function marcarSucio(){if(sucio)return;sucio=true;var c=$('#cambios');if(c)c.classList.add('visible');}

/* ---------- validacion en vivo ---------- */
form.addEventListener('focusout',function(e){
  var el=e.target;
  if(!el.matches||!el.matches('input[data-regla],input[type=number]')||el.type==='file')return;
  if(el.type==='text'){
    var v=el.value.trim();
    if(/^(dominio|dominioPropio|imagen)$/.test(el.dataset.regla))v=v.toLowerCase();
    if(v!==el.value)el.value=v;
  }
  el.dataset.tocado='1';refrescar(el);
});
form.addEventListener('input',function(e){
  var el=e.target;marcarSucio();
  if(el.matches&&el.matches('input[data-regla],input[type=number]')&&el.type!=='file')refrescar(el);
});
form.addEventListener('change',function(e){
  var el=e.target;marcarSucio();
  if(el.type==='file'){el.dataset.tocado='1';mostrarArchivo(el);refrescar(el);}
  if(el.name==='modo'){
    modo();
    $$('#bloque-enlace input,#bloque-repositorio input[type=text],input[type=file]',form)
      .forEach(function(i){if(i.dataset.tocado)revisar(i);});
  }
});
form.addEventListener('submit',function(e){
  // "Conectar" en la lista de repositorios ya usados no necesita los campos.
  var usar=e.submitter&&e.submitter.name==='usar';
  var malos=usar?[]:campos().filter(function(el){el.dataset.tocado='1';return !revisar(el);});
  var av=$('#aviso-cliente');
  if(malos.length){
    e.preventDefault();
    $('b',av).textContent=malos.length===1?'Hay 1 campo por corregir.':'Hay '+malos.length+' campos por corregir.';
    av.hidden=false;malos[0].focus();
    return;
  }
  av.hidden=true;sucio=false;
  botones.forEach(function(b){b.disabled=true;b.classList.add('cargando');$('.txt',b).textContent='Guardando…';});
});
window.addEventListener('pageshow',function(){
  botones.forEach(function(b){b.disabled=false;b.classList.remove('cargando');$('.txt',b).textContent=b.dataset.texto;});
});

/* ---------- origen de la imagen ---------- */
function modo(){
  var m=modoActual();
  [['#bloque-enlace','enlace'],['#bloque-archivo','archivo'],['#bloque-repositorio','repositorio']]
    .forEach(function(p){var b=$(p[0]);if(b)b.hidden=m!==p[1];});
}
function tam(b){return b<1024?b+' B':b<1048576?(b/1024).toFixed(1)+' KB':(b/1048576).toFixed(1)+' MB';}
function mostrarArchivo(el){
  var t=$('.elegido',el.closest('.zona'));if(!t)return;
  if(el.files&&el.files.length){t.textContent=el.files[0].name+' · '+tam(el.files[0].size);t.hidden=false;}
  else t.hidden=true;
}
var zona=$('#zona');
if(zona){
  ['dragenter','dragover'].forEach(function(t){zona.addEventListener(t,function(){zona.classList.add('encima');});});
  ['dragleave','drop'].forEach(function(t){zona.addEventListener(t,function(){zona.classList.remove('encima');});});
}
modo();

/* ---------- escalado ---------- */
// Se atenua el bloque que no aplica, pero sin deshabilitarlo: un campo
// deshabilitado no se envia y el servidor lo exige en esta seccion.
var chk=$('#autoscaling');
function sync(){
  $('#bloque-escalado').classList.toggle('inactivo',!chk.checked);
  $('#bloque-fijo').classList.toggle('inactivo',chk.checked);
}
if(chk){chk.addEventListener('change',sync);sync();}

/* ---------- variables de entorno ---------- */
var cont=$('#variables'),plantilla=$('#plantilla-var');
function contar(){
  var n=$$('.fila-var',cont).length,c=$('#contador-vars'),a=$('#agregar');
  if(c)c.textContent=n+' de '+MAX_VARS;if(a)a.disabled=n>=MAX_VARS;
}
if(cont){
  cont.addEventListener('click',function(e){
    var b=e.target.closest('.quitar');if(!b)return;
    b.closest('.fila-var').remove();marcarSucio();contar();
    $$('input[name=envName]',form).forEach(function(i){if(i.dataset.tocado)revisar(i);});
  });
  $('#agregar').addEventListener('click',function(){
    if($$('.fila-var',cont).length>=MAX_VARS)return;
    var f=plantilla.content.firstElementChild.cloneNode(true);
    cont.appendChild(f);$('input',f).focus();marcarSucio();contar();
  });
  contar();
}
})();
"""

JS_ACCESO = r"""
(function(){
'use strict';
var f=document.getElementById('acceso'),u=document.getElementById('usuario'),
    c=document.getElementById('clave'),b=document.getElementById('entrar'),
    m=document.getElementById('mostrar'),mayus=document.getElementById('mayus');
var RE=/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/,tocado={};
function errU(){var v=u.value.trim();if(!v)return 'Indique su usuario.';
  return RE.test(v)?'':'El usuario solo admite letras, números, punto, guion y guion bajo.';}
function errC(){return c.value?'':'Indique su contraseña.';}
function revisar(el){var t=el===u?errU():errC();pintar(el,t);return !t;}
[u,c].forEach(function(el){
  el.addEventListener('blur',function(){tocado[el.id]=1;revisar(el);});
  el.addEventListener('input',function(){if(tocado[el.id])revisar(el);});
});
m.addEventListener('click',function(){
  var ver=c.type==='password';c.type=ver?'text':'password';
  m.textContent=ver?'Ocultar':'Mostrar';m.setAttribute('aria-pressed',String(ver));c.focus();
});
function capas(e){if(e.getModifierState)mayus.hidden=!e.getModifierState('CapsLock');}
c.addEventListener('keyup',capas);c.addEventListener('keydown',capas);
f.addEventListener('submit',function(e){
  tocado.usuario=tocado.clave=1;
  var okU=revisar(u),okC=revisar(c);
  if(!(okU&&okC)){e.preventDefault();(okU?c:u).focus();return;}
  b.disabled=true;b.classList.add('cargando');b.querySelector('.txt').textContent='Verificando…';
});
window.addEventListener('pageshow',function(){
  b.disabled=false;b.classList.remove('cargando');b.querySelector('.txt').textContent='Entrar';
});
})();
"""

ICONOS = {
    "resumen": '<rect x="3.5" y="3.5" width="7" height="7" rx="2"/><rect x="13.5" y="3.5" width="7" height="7" rx="2"/>'
               '<rect x="3.5" y="13.5" width="7" height="7" rx="2"/><rect x="13.5" y="13.5" width="7" height="7" rx="2"/>',
    "despliegue": '<path d="M12 20V8"/><path d="m6.5 13.5 5.5-5.5 5.5 5.5"/><path d="M5 4h14"/>',
    "imagen": '<path d="M20.5 7.5 12 3 3.5 7.5v9L12 21l8.5-4.5z"/><path d="M3.5 7.5 12 12l8.5-4.5M12 12v9"/>',
    "variables": '<path d="M8 4H7a2 2 0 0 0-2 2v3.5A2.5 2.5 0 0 1 2.5 12 2.5 2.5 0 0 1 5 14.5V18a2 2 0 0 0 2 2h1"/>'
                 '<path d="M16 4h1a2 2 0 0 1 2 2v3.5a2.5 2.5 0 0 0 2.5 2.5 2.5 2.5 0 0 0-2.5 2.5V18a2 2 0 0 1-2 2h-1"/>',
    "limites": '<path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.2 7.5 9.5 4.3-1.3 7.5-4.9 7.5-9.5V6z"/><path d="m9 12 2 2 4-4"/>',
    "configuracion": '<path d="M14 3H6.5A1.5 1.5 0 0 0 5 4.5v15A1.5 1.5 0 0 0 6.5 21h11a1.5 1.5 0 0 0 1.5-1.5V8z"/>'
                     '<path d="M14 3v5h5M9 13h6M9 17h6"/>',
    "salir": '<path d="M14 4h4.5A1.5 1.5 0 0 1 20 5.5v13a1.5 1.5 0 0 1-1.5 1.5H14"/><path d="m9 8-4 4 4 4M5 12h10"/>',
    "cerrar": '<path d="M6 6l12 12M18 6 6 18"/>',
    "mas": '<path d="M12 5v14M5 12h14"/>',
    "dominios": '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.3 2.4 3.5 5.2 3.5 8.5s-1.2 6.1-3.5 8.5c-2.3-2.4-3.5-5.2-3.5-8.5s1.2-6.1 3.5-8.5z"/>',
    "redesplegar": '<path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 5v6h-6"/>',
    "externo": '<path d="M14 4h6v6M20 4l-9 9"/><path d="M18 14v4.5a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 4 18.5v-11A1.5 1.5 0 0 1 5.5 6H10"/>',
    "general": '<circle cx="12" cy="12" r="3"/><path d="M12 2.5v3M12 18.5v3M4.2 6.2l2.1 2.1M17.7 15.7l2.1 2.1M2.5 12h3M18.5 12h3M4.2 17.8l2.1-2.1M17.7 8.3l2.1-2.1"/>',
    "subir": '<path d="M12 16V4"/><path d="m7 9 5-5 5 5"/><path d="M4 16v2.5A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5V16"/>',
    "repo": '<path d="M5 18.5V5a2 2 0 0 1 2-2h12v14H6.5A1.5 1.5 0 0 0 5 18.5 1.5 1.5 0 0 0 6.5 20H19"/><path d="M9 7h6"/>',
    "rama": '<circle cx="6" cy="5" r="2"/><circle cx="6" cy="19" r="2"/><circle cx="18" cy="7" r="2"/>'
            '<path d="M6 7v10"/><path d="M18 9a6 6 0 0 1-6 6H9a3 3 0 0 0-3 2"/>',
    "escalar": '<path d="M3 17l6-6 4 4 8-8"/><path d="M15 7h6v6"/>',
    "candado": '<rect x="4.5" y="10.5" width="15" height="10" rx="2"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/>',
    "grafico": '<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>',
    "capas": '<path d="m12 3 9 5-9 5-9-5z"/><path d="m3 13 9 5 9-5"/>',
}


def icono(nombre, tam=18):
    return ('<svg viewBox="0 0 24 24" width="%d" height="%d" fill="none" stroke="currentColor" '
            'stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">%s</svg>'
            % (tam, tam, ICONOS[nombre]))


def fila_variable(nombre="", valor="", ph_nombre="ENTORNO", ph_valor="produccion"):
    e = html.escape
    return ('<div class="fila-var">'
            '<div class="campo"><input type="text" name="envName" value="%s" placeholder="%s" '
            'aria-label="Nombre de la variable" data-regla="variable" autocomplete="off" '
            'autocapitalize="off" spellcheck="false"></div>'
            '<div class="campo"><input type="text" name="envValue" value="%s" placeholder="%s" '
            'aria-label="Valor de la variable" data-regla="valor" autocomplete="off" '
            'autocapitalize="off" spellcheck="false"></div>'
            '<button type="button" class="quitar" aria-label="Quitar variable" title="Quitar">%s</button>'
            '</div>' % (e(nombre), e(ph_nombre), e(valor), e(ph_valor), icono("cerrar", 16)))


def pagina_acceso(aviso=""):
    bloque = ('<div class="aviso" role="alert">%s</div>' % html.escape(aviso)) if aviso else ""
    return """<!DOCTYPE html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="light">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap">
<title>Acceso — PaaS Console</title><style>%(css)s</style></head><body>
<main class="acceso">
  <div class="acceso-caja">
    <div class="sello">P</div>
    <h1>Iniciar sesión</h1>
    <p class="sub">Acceda a la consola de su aplicación.</p>
    %(aviso)s
    <form method="post" action="/acceder" id="acceso" novalidate>
      <div class="acceso-campos">
        <div class="campo">
          <label class="etiqueta" for="usuario">Usuario</label>
          <input type="text" id="usuario" name="usuario" autocomplete="username"
                 autocapitalize="off" spellcheck="false" autofocus>
        </div>
        <div class="campo">
          <label class="etiqueta" for="clave">Contraseña</label>
          <div class="clave">
            <input type="password" id="clave" name="contrasena" autocomplete="current-password">
            <button type="button" class="mostrar" id="mostrar" aria-pressed="false"
                    aria-controls="clave">Mostrar</button>
          </div>
          <span class="pista mayus" id="mayus" hidden>Bloq Mayús está activado.</span>
        </div>
      </div>
      <button class="btn btn-azul" type="submit" id="entrar"><span class="giro"></span><span class="txt">Entrar</span></button>
    </form>
  </div>
  <p class="acceso-pie">Cada cliente accede únicamente a su propio espacio.<br>
     Las contraseñas se almacenan cifradas con scrypt.<br><a href="/">Volver al inicio</a></p>
</main>
<script>%(js)s</script></body></html>""" % {"css": CSS, "aviso": bloque, "js": JS_COMUN + JS_ACCESO}


# ------------------------------------------------------------ pagina publica
CSS_INICIO = r"""
.inicio{background:var(--blanco);min-height:100vh}
.inicio .envoltura{width:100%;max-width:1120px;margin:0 auto;padding:0 24px}
.nav-inicio{position:sticky;top:0;z-index:20;background:rgba(255,255,255,.88);
-webkit-backdrop-filter:saturate(180%) blur(8px);backdrop-filter:saturate(180%) blur(8px);border-bottom:1px solid var(--borde)}
.nav-inicio .envoltura{display:flex;align-items:center;justify-content:space-between;gap:16px;height:60px}
.nav-inicio .marca-inicio{display:flex;align-items:center;gap:10px;font-weight:600;color:var(--texto);letter-spacing:-.01em}
.nav-inicio .marca-inicio:hover{text-decoration:none}
.nav-inicio nav{display:flex;align-items:center;gap:24px}
.nav-inicio nav a:not(.btn){font-size:14px;color:var(--suave)}
.nav-inicio nav a:not(.btn):hover{color:var(--texto);text-decoration:none}
.heroe{padding:88px 0 72px;border-bottom:1px solid var(--borde);
background:radial-gradient(1200px 400px at 50% -120px,#eef4ff 0,rgba(255,255,255,0) 70%)}
.heroe .envoltura{display:grid;grid-template-columns:minmax(0,1.05fr) minmax(0,1fr);gap:48px;align-items:center}
.anuncio{display:inline-flex;align-items:center;gap:8px;height:28px;padding:0 12px;border:1px solid var(--borde);
border-radius:9999px;font-size:13px;color:var(--suave);background:var(--blanco);margin-bottom:20px}
.anuncio b{color:var(--azul);font-weight:500}
.heroe h1{font-size:52px;line-height:1.05;letter-spacing:-.035em;font-weight:700;margin:0 0 20px}
.heroe p.lema{font-size:18px;line-height:1.55;color:var(--suave);margin:0 0 32px;max-width:52ch}
.ctas{display:flex;gap:12px;flex-wrap:wrap}
.ctas .btn{height:44px;padding:0 20px;font-size:15px;border-radius:8px}
.terminal{background:#0a0a0a;color:#ededed;border-radius:12px;border:1px solid #262626;
box-shadow:0 24px 60px -24px rgba(0,0,0,.35);overflow:hidden;font-family:var(--mono);font-size:12.5px;line-height:1.75}
.terminal .barra-term{display:flex;align-items:center;gap:6px;padding:10px 14px;border-bottom:1px solid #262626;color:#8f8f8f}
.terminal .barra-term i{width:10px;height:10px;border-radius:50%;background:#333}
.terminal .barra-term span{margin-left:8px;font-size:12px}
.terminal pre{background:none;border:0;color:inherit;padding:16px 18px;margin:0;font-size:12.5px;line-height:1.75;white-space:pre-wrap}
.terminal .v{color:#45d483}.terminal .t{color:#8f8f8f}.terminal .a{color:#52a8ff}.terminal .c{color:#f5a623}
.franja{padding:80px 0;border-bottom:1px solid var(--borde)}
.franja.gris{background:var(--fondo)}
.franja h2{font-size:32px;line-height:1.2;letter-spacing:-.025em;font-weight:700;margin:0 0 12px}
.franja .intro{font-size:16px;color:var(--suave);margin:0 0 40px;max-width:60ch}
.funciones{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));border:1px solid var(--borde);border-radius:12px;overflow:hidden;background:var(--borde);gap:1px}
.funcion{background:var(--blanco);padding:28px}
.funcion svg{color:var(--texto);margin-bottom:14px}
.funcion h3{font-size:15px;font-weight:600;margin:0 0 6px}
.funcion p{font-size:14px;color:var(--suave);margin:0}
.pasos{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:20px;counter-reset:paso}
.paso{background:var(--blanco);border:1px solid var(--borde);border-radius:12px;padding:24px}
.paso::before{counter-increment:paso;content:counter(paso);display:grid;place-items:center;width:28px;height:28px;
border-radius:50%;background:var(--primario);color:#fff;font-size:13px;font-weight:600;margin-bottom:16px}
.paso h3{font-size:15px;font-weight:600;margin:0 0 6px}
.paso p{font-size:14px;color:var(--suave);margin:0}
.planes{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:20px;max-width:820px}
.plan{border:1px solid var(--borde);border-radius:12px;padding:28px;background:var(--blanco)}
.plan.destacado{border-color:var(--texto);box-shadow:0 0 0 1px var(--texto)}
.plan h3{font-size:18px;font-weight:600;margin:0 0 4px}
.plan .para{font-size:14px;color:var(--suave);margin:0 0 20px}
.plan ul{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:10px;font-size:14px}
.plan li{display:flex;gap:10px;align-items:flex-start}
.plan li::before{content:"";flex:none;width:16px;height:16px;margin-top:2px;border-radius:50%;
background:#effaf2 url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Cpath d='m4.5 8.2 2.2 2.2 4.8-4.8' fill='none' stroke='%231a7f37' stroke-width='1.6' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E") center/16px no-repeat}
.nota-planes{font-size:13px;color:var(--tenue);margin:20px 0 0}
.cierre{padding:88px 0;text-align:center}
.cierre h2{font-size:36px;letter-spacing:-.03em;font-weight:700;margin:0 0 12px}
.cierre p{font-size:16px;color:var(--suave);margin:0 0 28px}
.cierre .ctas{justify-content:center}
.pie-inicio{border-top:1px solid var(--borde);padding:24px 0;font-size:13px;color:var(--tenue)}
.pie-inicio .envoltura{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap}
@media (max-width:900px){
  .heroe{padding:56px 0 48px}
  .heroe .envoltura{grid-template-columns:1fr;gap:32px}
  .heroe h1{font-size:38px}
  .funciones,.pasos{grid-template-columns:1fr}
  .planes{grid-template-columns:1fr}
  .nav-inicio nav a:not(.btn){display:none}
  .inicio .envoltura{padding:0 16px}
  .franja{padding:56px 0}
}
"""

FUNCIONES_INICIO = [
    ("rama", "Despliegue desde GitHub",
     "Conecte un repositorio público y elija la rama. Cada commit nuevo se construye y se publica solo."),
    ("imagen", "Dockerfile o imagen",
     "¿Ya tiene la imagen en Docker Hub? Úsela. ¿Solo tiene el Dockerfile? Súbalo y la plataforma la construye."),
    ("dominios", "Dominios con HTTPS",
     "Cada aplicación recibe su subdominio al instante y puede sumar su dominio propio con certificado TLS."),
    ("escalar", "Escalado automático",
     "Las réplicas suben y bajan según el uso de CPU, dentro de los topes de su plan."),
    ("limites", "Protección de tráfico",
     "Límite de peticiones por minuto y de conexiones simultáneas por aplicación, sin configurar nada."),
    ("grafico", "Métricas y despliegues",
     "Historial de cada despliegue con su commit y métricas del clúster en tiempo real en Grafana."),
]


def pagina_inicio():
    """La pagina publica: que es la plataforma y como empezar."""
    e = html.escape
    funciones = "".join('<div class="funcion">%s<h3>%s</h3><p>%s</p></div>'
                        % (icono(i, 22), e(t), e(x)) for i, t, x in FUNCIONES_INICIO)
    return """<!DOCTYPE html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="light">
<meta name="description" content="Despliegue su aplicación desde GitHub en Kubernetes, con dominio, HTTPS y escalado automático.">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap">
<title>PaaS — Despliegue su aplicación con un git push</title><style>%(css)s</style></head><body>
<div class="inicio">
<header class="nav-inicio"><div class="envoltura">
  <a class="marca-inicio" href="/"><span class="sello">P</span>PaaS</a>
  <nav aria-label="Principal">
    <a href="#funciones">Funciones</a><a href="#como">Cómo funciona</a><a href="#planes">Planes</a>
    <a class="btn btn-azul btn-chico" href="/entrar">Iniciar sesión</a>
  </nav>
</div></header>

<main>
<section class="heroe"><div class="envoltura">
  <div>
    <span class="anuncio"><b>Nuevo</b> Despliegue automático desde GitHub</span>
    <h1>Su código en producción con un git push.</h1>
    <p class="lema">Conecte su repositorio y la plataforma construye la imagen, la despliega en
       Kubernetes y le entrega un dominio con HTTPS. Sin servidores que administrar.</p>
    <div class="ctas">
      <a class="btn btn-azul" href="/entrar">Entrar a la consola</a>
      <a class="btn btn-linea" href="#como">Ver cómo funciona</a>
    </div>
  </div>
  <div class="terminal" role="img" aria-label="Ejemplo de un despliegue desde GitHub">
    <div class="barra-term"><i></i><i></i><i></i><span>Despliegues · mi-tienda</span></div>
<pre><span class="c">●</span> Nuevo commit en <span class="a">main</span>  <span class="t">a1b2c3d</span>  Agrega ofertas
<span class="t">  Clonando</span> github.com/usuario/mi-tienda
<span class="t">  Revisando el Dockerfile</span>          <span class="v">ok</span>
<span class="t">  Construyendo la imagen</span>           <span class="v">ok</span>
<span class="t">  Cargando en el clúster</span>           <span class="v">ok</span>
<span class="t">  helm upgrade · revisión 12</span>       <span class="v">ok</span>
<span class="v">✓</span> Activo en <span class="a">https://mi-tienda.%(base)s</span></pre>
  </div>
</div></section>

<section class="franja" id="funciones"><div class="envoltura">
  <h2>Todo lo que su aplicación necesita para salir a Internet</h2>
  <p class="intro">Usted escribe el código. La plataforma se encarga de construir, desplegar, escalar y proteger.</p>
  <div class="funciones">%(funciones)s</div>
</div></section>

<section class="franja gris" id="como"><div class="envoltura">
  <h2>De repositorio a URL en tres pasos</h2>
  <p class="intro">El mismo flujo que usan los equipos profesionales, en su propio espacio aislado.</p>
  <div class="pasos">
    <div class="paso"><h3>Conecte su repositorio</h3>
      <p>Pegue la URL de su repositorio público de GitHub y elija la rama. Su Dockerfile va en la raíz.</p></div>
    <div class="paso"><h3>La plataforma construye</h3>
      <p>Clona el último commit, revisa el Dockerfile, construye la imagen y la despliega con Helm.</p></div>
    <div class="paso"><h3>Su aplicación responde</h3>
      <p>En su subdominio de %(base)s. Con cada commit nuevo en la rama, se vuelve a desplegar sola.</p></div>
  </div>
</div></section>

<section class="franja" id="planes"><div class="envoltura">
  <h2>Planes</h2>
  <p class="intro">Cada cliente trabaja en su propio espacio de Kubernetes, con topes que protegen a los demás.</p>
  <div class="planes">
    <div class="plan"><h3>Básico</h3><p class="para">Para aplicaciones con tráfico moderado.</p>
      <ul><li>Hasta 3 réplicas con escalado automático</li><li>300 peticiones por minuto</li>
          <li>10 conexiones simultáneas</li><li>Subdominio, dominio propio y HTTPS</li>
          <li>Despliegue desde GitHub, Dockerfile o imagen</li></ul></div>
    <div class="plan destacado"><h3>Profesional</h3><p class="para">Para aplicaciones con más demanda.</p>
      <ul><li>Hasta 5 réplicas con escalado automático</li><li>600 peticiones por minuto</li>
          <li>20 conexiones simultáneas</li><li>Subdominio, dominio propio y HTTPS</li>
          <li>Despliegue desde GitHub, Dockerfile o imagen</li></ul></div>
  </div>
  <p class="nota-planes">Las cuentas las crea el administrador de la plataforma.</p>
</div></section>

<section class="cierre"><div class="envoltura">
  <h2>Despliegue su próxima versión hoy</h2>
  <p>Entre a la consola y conecte su repositorio.</p>
  <div class="ctas"><a class="btn btn-azul" href="/entrar">Iniciar sesión</a></div>
</div></section>
</main>

<footer class="pie-inicio"><div class="envoltura">
  <span>PaaS multiinquilino sobre Kubernetes</span><span>Laboratorio universitario</span>
</div></footer>
</div>
</body></html>""" % {"css": CSS + CSS_INICIO, "funciones": funciones, "base": e(DOMINIO_BASE)}


PESTANAS = [("", "Resumen"), ("despliegues", "Despliegues"),
            ("metricas", "Métricas"), ("despliegue", "Ajustes")]
AJUSTES = [
    ("despliegue", "General", "general"),
    ("imagen", "Imagen", "imagen"),
    ("dominios", "Dominios", "dominios"),
    ("variables", "Variables de entorno", "variables"),
    ("limites", "Red y límites", "limites"),
    ("configuracion", "Archivo YAML", "configuracion"),
]
IDS_AJUSTES = [a[0] for a in AJUSTES]
TITULOS = {"": "Resumen", "despliegues": "Despliegues", "metricas": "Métricas",
           "despliegue": "General", "imagen": "Imagen", "dominios": "Dominios",
           "variables": "Variables de entorno", "limites": "Red y límites",
           "configuracion": "Archivo YAML"}
GUIAS = {
    "despliegue": "Nombre de la aplicación, puerto y comportamiento del escalado.",
    "imagen": "Conecte un repositorio de GitHub, indique una imagen publicada en un registro "
              "o envíe su Dockerfile: la plataforma construye la imagen por usted.",
    "dominios": "Direcciones en las que responde su aplicación y su certificado de seguridad.",
    "variables": "Credenciales de base de datos, claves de API y cualquier parámetro que su "
                 "aplicación lea del entorno.",
    "limites": "Protegen su aplicación de picos de tráfico. Los topes dependen de su plan.",
    "configuracion": "Así queda registrada su aplicación en la plataforma. "
                     "Es el único archivo que usted controla.",
}


def subdominio(d):
    """El subdominio que la plataforma asigna a partir del nombre de la aplicacion."""
    app = re.sub(r"[^a-z0-9\-]", "", str(d.get("appName", "app")).lower()) or "app"
    return "%s.%s" % (app, DOMINIO_BASE)


# ------------------------------------------------------------ historial de despliegues
# Lo escribe el watcher en la carpeta del cliente (historial.json).
def leer_historial(perfil):
    ruta = os.path.join(os.path.dirname(perfil["archivo"]), "historial.json")
    try:
        with open(ruta, "r", encoding="utf-8") as fh:
            h = json.load(fh)
        return [x for x in h if isinstance(x, dict)][:30] if isinstance(h, list) else []
    except Exception:
        return []


def redespliegue_pendiente(perfil):
    return os.path.exists(os.path.join(os.path.dirname(perfil["archivo"]), "redesplegar"))


def _fecha(iso):
    try:
        return datetime.datetime.fromisoformat(iso).strftime("%d/%m/%Y %H:%M")
    except Exception:
        return "—"


def _hace(iso):
    try:
        s = int((datetime.datetime.now() - datetime.datetime.fromisoformat(iso)).total_seconds())
    except Exception:
        return ""
    if s < 60:
        return "hace %d s" % max(s, 0)
    if s < 3600:
        return "hace %d min" % (s // 60)
    if s < 86400:
        return "hace %d h" % (s // 3600)
    return "hace %d días" % (s // 86400)


def estado_de(entrada, es_activo):
    if entrada.get("estado") == "en_curso":
        return "curso", "En curso"
    if entrada.get("estado") == "error":
        return "fallo", "Falló"
    return ("activo", "Activo") if es_activo else ("", "Reemplazado")


def estado_servicio(historial, pendiente=False):
    if pendiente:
        return "curso", "Redespliegue en cola"
    if not historial:
        return "", "Sin despliegues"
    ultimo = historial[0]
    if ultimo.get("estado") == "en_curso":
        return "curso", "Desplegando"
    if ultimo.get("estado") == "error":
        hubo_ok = any(x.get("estado") == "ok" for x in historial)
        return "fallo", ("Último despliegue falló" if hubo_ok else "Falló")
    return "activo", "Activo"


def _pestanas(activa):
    actual = "despliegue" if activa in IDS_AJUSTES else activa
    return "".join('<a href="/%s"%s>%s</a>' % (r, ' aria-current="page"' if r == actual else "", t)
                   for r, t in PESTANAS)


def _subnav(activa):
    return "".join('<a href="/%s"%s>%s<span>%s</span></a>'
                   % (r, ' aria-current="page"' if r == activa else "", icono(i), t)
                   for r, t, i in AJUSTES)


def _boton_guardar(seccion):
    texto = "Guardar y desplegar"
    return ('<button class="btn btn-azul" type="submit" form="f-%s" data-texto="%s">'
            '<span class="giro"></span><span class="txt">%s</span></button>' % (seccion, texto, texto))


def _cascara(perfil, d, seccion, cuerpo, aviso="", guardar=True, refrescar=False):
    e = html.escape
    historial = leer_historial(perfil)
    clase, texto = estado_servicio(historial, redespliegue_pendiente(perfil))
    sub = subdominio(d)
    url = "%s://%s" % ("https" if d.get("tls") else "http", sub)
    aviso_cliente = ('<div class="errores" id="aviso-cliente" role="alert" hidden><p><b></b></p>'
                     '<span>Corrija los campos marcados antes de guardar.</span></div>') if guardar else ""

    if seccion in IDS_AJUSTES:
        principal = ('<div class="ajustes"><nav class="subnav" aria-label="Ajustes">%s</nav>'
                     '<section class="seccion"><h2>%s</h2><p class="guia">%s</p>%s%s%s</section></div>'
                     % (_subnav(seccion), e(TITULOS[seccion]), e(GUIAS.get(seccion, "")),
                        aviso, aviso_cliente, cuerpo))
    else:
        principal = '<section class="seccion ancha">%s%s</section>' % (aviso, cuerpo)

    return """<!DOCTYPE html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="light">%(refresco)s
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap">
<title>%(titulo)s · %(app)s — PaaS Console</title><style>%(css)s</style></head><body>
<div class="marco">
  <header class="barra-top">
    <nav class="izq" aria-label="Ruta">
      <a class="sello" href="/" aria-label="Inicio">P</a><span class="sep">/</span>
      <span class="tenue">%(cliente)s</span><span class="sep">/</span><a href="/">%(app)s</a>
    </nav>
    <div class="der">
      <span class="cambios" id="cambios"><i></i>Cambios sin guardar</span>
      <span class="ns">%(ns)s</span>
      <a class="btn btn-linea btn-chico" href="/salir">Cerrar sesión</a>
    </div>
  </header>

  <section class="servicio">
    <div class="servicio-in">
      <div>
        <div class="servicio-titulo">
          <span class="punto %(clase)s" aria-hidden="true"></span><h1>%(app)s</h1>
          <span class="insignia %(clase)s">%(estado)s</span>
        </div>
        <div class="servicio-meta">
          <span>Servicio web</span><span>·</span><code>%(imagen)s</code><span>·</span>
          <a href="%(url)s" target="_blank" rel="noopener">%(sub)s</a>
        </div>
      </div>
      <div class="servicio-acciones">
        <form method="post" action="/redesplegar">
          <input type="hidden" name="csrf" value="%(csrf)s">
          <button class="btn btn-linea" type="submit">%(i_redesplegar)s<span>Redesplegar</span></button>
        </form>
        <a class="btn btn-azul" href="%(url)s" target="_blank" rel="noopener"><span>Abrir</span>%(i_externo)s</a>
      </div>
    </div>
    <nav class="pestanas" aria-label="Secciones">%(pestanas)s</nav>
  </section>

  <main class="contenido">%(principal)s</main>
</div>
<script>%(js)s</script></body></html>""" % {
        "css": CSS, "js": JS_COMUN + JS, "titulo": e(TITULOS.get(seccion, "Panel")),
        "refresco": '\n<meta http-equiv="refresh" content="5">' if refrescar else "",
        "cliente": e(perfil["nombre"]), "ns": e(perfil["namespace"]),
        "app": e(str(d["appName"])), "sub": e(sub), "url": e(url),
        "imagen": e(_origen_corto(perfil, d)),
        "clase": clase, "estado": e(texto), "csrf": e(perfil.get("csrf", "")),
        "pestanas": _pestanas(seccion), "principal": principal,
        "i_redesplegar": icono("redesplegar", 16), "i_externo": icono("externo", 14),
    }


def _origen_corto(perfil, d):
    """En la cabecera: dueno/repo@rama si despliega desde GitHub, si no la imagen."""
    if es_modo_git(d):
        actual, _ = leer_conexiones(perfil)
        if actual and normalizar_url_github(actual.get("url")):
            rama = actual.get("rama") or next((x.get("rama") for x in leer_historial(perfil)
                                               if x.get("rama")), "") or "predeterminada"
            return "%s@%s" % (_slug(actual["url"]), rama)
    return "%s:%s" % (d["repository"], d["tag"])


def _acciones(seccion):
    return ('<div class="acciones"><span>Los cambios se aplican al guardar.</span>%s</div>'
            % _boton_guardar(seccion))


def _avisos(errores, guardado):
    partes = []
    if guardado:
        partes.append('<div class="exito" role="status">Cambios guardados a las %s. '
                      'El despliegue se aplica en unos segundos.</div>'
                      % datetime.datetime.now().strftime("%H:%M:%S"))
    if errores:
        partes.append('<div class="errores" role="alert"><p>Revise estos campos</p><ul>%s</ul></div>'
                      % "".join("<li>%s</li>" % html.escape(x) for x in errores))
    return "".join(partes)


def _barra(usado, tope, rotulo):
    pct = max(0, min(int(round(usado * 100.0 / tope)) if tope else 0, 100))
    clase = "alta" if pct >= 80 else ""
    return ('<div class="cuota"><div class="fila"><span>%s</span>'
            '<span>%s de %s &nbsp;·&nbsp; %d %%</span></div>'
            '<div class="barra" role="progressbar" aria-label="%s" aria-valuenow="%d" '
            'aria-valuemin="0" aria-valuemax="100"><i class="%s" style="width:%d%%"></i></div></div>'
            % (rotulo, usado, tope, pct, rotulo, pct, clase, pct))


def _cuotas(perfil, d):
    plan = perfil["plan"]
    return (_barra(d["maxReplicas"] if d["autoscaling"] else d["replicaCount"],
                   plan["maxReplicas"], "Réplicas")
            + _barra(d["rpm"], plan["maxRpm"], "Peticiones por minuto")
            + _barra(d["conexiones"], plan["maxConexiones"], "Conexiones simultáneas"))


def _fila_despliegue(x, es_activo):
    e = html.escape
    clase, texto = estado_de(x, es_activo)
    meta = ['<code>%s</code>' % e(x.get("imagen") or "—")]
    if x.get("commit"):
        # Como en Render: el commit, su mensaje y la rama de origen.
        meta = ['<span class="chip">%s %s</span>' % (icono("rama", 12), e(str(x.get("rama") or "")))
                if x.get("rama") else "",
                '<code>%s</code>%s' % (e(str(x["commit"])),
                                       (" " + e(str(x.get("mensaje"))[:120])) if x.get("mensaje") else "")]
        meta = [m for m in meta if m]
    if x.get("revision"):
        meta.append("revisión %s" % e(str(x["revision"])))
    if x.get("estado") != "en_curso" and x.get("duracion") is not None:
        meta.append("duró %s s" % e(str(x["duracion"])))
    meta.append(e(_hace(x.get("inicio", ""))))
    motivo = ('<div class="desp-motivo">%s</div>' % e(x["motivo"])) if x.get("motivo") else ""
    detalle = ""
    if x.get("detalle"):
        detalle = ('<details><summary>Ver detalle</summary><pre>%s</pre></details>'
                   % e("\n".join(str(l) for l in x["detalle"])))
    return ('<div class="desp"><div><span class="insignia %s">%s</span></div>'
            '<div><div class="desp-titulo">%s</div><div class="desp-meta">%s</div>%s%s</div>'
            '<time>%s</time></div>'
            % (clase, texto, e(x.get("origen") or "Despliegue"),
               '<span>·</span>'.join(meta), motivo, detalle, e(_fecha(x.get("inicio", "")))))


def _lista_despliegues(historial, limite=None):
    activo = next((i for i, x in enumerate(historial) if x.get("estado") == "ok"), None)
    filas = [_fila_despliegue(x, i == activo) for i, x in enumerate(historial[:limite])]
    return '<div class="lista">%s</div>' % "".join(filas)


VACIO_DESPLIEGUES = ('<div class="lista"><div class="vacio-grande"><b>Aún no hay despliegues registrados</b>'
                     'Cuando guarde un cambio, el servicio de despliegue lo anotará aquí.</div></div>')


def vista_resumen(perfil, d, archivo):
    e = html.escape
    historial = leer_historial(perfil)
    if d["autoscaling"]:
        rep, nota = "%d – %d" % (d["minReplicas"], d["maxReplicas"]), \
                    "escalado automático al %d %% de CPU" % d["targetCPU"]
    else:
        rep, nota = str(d["replicaCount"]), "réplicas fijas"
    ultimo = historial[0] if historial else None
    if ultimo:
        clase, texto = estado_de(ultimo, ultimo.get("estado") == "ok")
        dato_ultimo = '<span class="insignia %s">%s</span>' % (clase, texto)
        nota_ultimo = "%s · %s" % (e(ultimo.get("origen") or ""), e(_hace(ultimo.get("inicio", ""))))
    else:
        dato_ultimo, nota_ultimo = '<span class="insignia">Sin datos</span>', "todavía no hay despliegues"

    return """<div class="estados">
    <div class="estado-caja"><div class="rotulo">Último despliegue</div>
      <div>%(dato_ultimo)s</div><div class="nota">%(nota_ultimo)s</div></div>
    <div class="estado-caja"><div class="rotulo">Réplicas</div>
      <div class="dato">%(rep)s</div><div class="nota">%(nota)s</div></div>
    <div class="estado-caja"><div class="rotulo">Imagen</div>
      <div class="dato chico">%(origen)s</div>
      <div class="nota">puerto %(puerto)d &nbsp;·&nbsp; <a href="/imagen">Cambiar</a></div></div>
    <div class="estado-caja"><div class="rotulo">Dominio</div>
      <div class="dato chico">%(dominio)s</div><div class="nota">%(tls)s &nbsp;·&nbsp; <a href="/dominios">Gestionar</a></div></div>
  </div>
  <div class="encabezado-bloque"><h3>Despliegues recientes</h3><a href="/despliegues">Ver todos</a></div>
  %(recientes)s
  <div class="panel" style="margin-top:16px">
    <h3>Consumo de su plan</h3>
    <p class="ayuda">Lo que tiene configurado frente a los topes de su suscripción.</p>
    %(cuotas)s
  </div>""" % {
        "dato_ultimo": dato_ultimo, "nota_ultimo": nota_ultimo,
        "rep": rep, "nota": nota, "origen": e(_origen_corto(perfil, d)),
        "puerto": d["containerPort"], "dominio": e(subdominio(d)),
        "tls": "con certificado TLS" if d.get("tls") else "sin TLS",
        "recientes": _lista_despliegues(historial, 3) if historial else VACIO_DESPLIEGUES,
        "cuotas": _cuotas(perfil, d),
    }


def vista_despliegues(perfil, d):
    historial = leer_historial(perfil)
    cuerpo = _lista_despliegues(historial) if historial else VACIO_DESPLIEGUES
    return ('<div class="encabezado-bloque"><h3>Historial de despliegues</h3>'
            '<span class="contador">últimos %d</span></div>%s' % (len(historial), cuerpo))


def vista_metricas(perfil, d):
    e = html.escape
    historial = [x for x in leer_historial(perfil) if x.get("estado") in ("ok", "error")]
    oks = [x for x in historial if x["estado"] == "ok"]
    tasa = "%d %%" % round(len(oks) * 100.0 / len(historial)) if historial else "—"
    duraciones = [x["duracion"] for x in oks if isinstance(x.get("duracion"), int)]
    media = "%d s" % round(sum(duraciones) / len(duraciones)) if duraciones else "—"
    grafana = os.environ.get("PAAS_GRAFANA_URL", "")
    enlace = ('<a class="btn btn-linea" href="%s" target="_blank" rel="noopener">Abrir en Grafana %s</a>'
              % (e(grafana), icono("externo", 14))) if grafana else ""
    return """<div class="cifras">
    <div class="estado-caja"><div class="rotulo">Despliegues registrados</div>
      <div class="dato">%(total)d</div><div class="nota">últimos 30 como máximo</div></div>
    <div class="estado-caja"><div class="rotulo">Tasa de éxito</div>
      <div class="dato">%(tasa)s</div><div class="nota">%(oks)d correctos, %(fallos)d con error</div></div>
    <div class="estado-caja"><div class="rotulo">Duración media</div>
      <div class="dato">%(media)s</div><div class="nota">de los despliegues correctos</div></div>
  </div>
  <div class="panel">
    <h3>Consumo de su plan</h3>
    <p class="ayuda">Lo que tiene configurado frente a los topes de su suscripción.</p>
    %(cuotas)s
  </div>
  <div class="panel">
    <h3>Uso en tiempo real</h3>
    <p class="ayuda">CPU, memoria, red y disco de su namespace <code>%(ns)s</code> se miden con
       Prometheus y se muestran en el tablero de Grafana de la plataforma.</p>
    %(enlace)s
  </div>""" % {"total": len(historial), "tasa": tasa, "oks": len(oks),
                "fallos": len(historial) - len(oks), "media": media,
                "cuotas": _cuotas(perfil, d), "ns": e(perfil["namespace"]), "enlace": enlace}


def vista_despliegue(perfil, d, csrf):
    e = html.escape
    return """<form method="post" action="/guardar/despliegue" id="f-despliegue" novalidate>
<input type="hidden" name="csrf" value="%(csrf)s">
<input type="hidden" name="seccion_escalado" value="1">
<div class="panel">
  <h3>Identidad</h3>
  <p class="ayuda">Cómo se llama su aplicación. Su subdominio se genera a partir de este nombre.</p>
  <div class="rejilla">
    <label class="campo"><span class="etiqueta">Nombre de la aplicación</span>
      <input type="text" name="appName" value="%(app)s" data-regla="nombre"
             autocomplete="off" autocapitalize="off" spellcheck="false">
      <span class="pista">Letras, números, punto y guion. Ej.: mi-tienda</span></label>
    <label class="campo"><span class="etiqueta">Puerto de la aplicación</span>
      <input type="number" name="containerPort" value="%(puerto)d" min="1" max="65535"
             inputmode="numeric" step="1">
      <span class="pista">Puerto en el que escucha su contenedor.</span></label>
  </div>
</div>
<div class="panel">
  <h3>Escalado</h3>
  <p class="ayuda">La plataforma ajusta las réplicas según la carga, dentro de los topes de su plan.</p>
  <label class="interruptor">
    <input type="checkbox" role="switch" id="autoscaling" name="autoscaling" %(auto)s>
    <span>Escalado automático</span></label>
  <div class="bloque" id="bloque-escalado">
    <p class="titulo-bloque">Con escalado automático</p>
    <div class="rejilla">
      <label class="campo"><span class="etiqueta">Mínimo de réplicas</span>
        <input type="number" name="minReplicas" value="%(minrep)d" min="1" max="%(maxrep)d"
               inputmode="numeric" step="1"></label>
      <label class="campo"><span class="etiqueta">Máximo de réplicas</span>
        <input type="number" name="maxReplicas" value="%(maxcfg)d" min="1" max="%(maxrep)d"
               inputmode="numeric" step="1">
        <span class="pista">Su plan permite hasta %(maxrep)d.</span></label>
      <label class="campo"><span class="etiqueta">Umbral de CPU (%%)</span>
        <input type="number" name="targetCPU" value="%(cpu)d" min="10" max="95"
               inputmode="numeric" step="1">
        <span class="pista">Entre 10 y 95.</span></label>
    </div>
  </div>
  <div class="bloque" id="bloque-fijo">
    <p class="titulo-bloque">Sin escalado automático</p>
    <div class="rejilla">
      <label class="campo"><span class="etiqueta">Réplicas fijas</span>
        <input type="number" name="replicaCount" value="%(rep)d" min="1" max="%(maxrep)d"
               inputmode="numeric" step="1">
        <span class="pista">Entre 1 y %(maxrep)d.</span></label>
    </div>
  </div>
</div>
%(acciones)s
</form>""" % {
        "csrf": e(csrf), "app": e(str(d["appName"])),
        "puerto": d["containerPort"], "auto": "checked" if d["autoscaling"] else "",
        "rep": d["replicaCount"], "minrep": d["minReplicas"], "maxcfg": d["maxReplicas"],
        "cpu": d["targetCPU"], "maxrep": perfil["plan"]["maxReplicas"],
        "acciones": _acciones("despliegue"),
    }


def vista_imagen(perfil, d, csrf, modo="enlace", informe=None, conexion=None):
    e = html.escape
    bloque = ""
    if informe:
        if informe["tipo"] == "rechazado":
            lineas = "".join("<li>%s</li>" % e(p) for p in informe["problemas"])
            av = ('<p class="destacado">%s</p>' % e(informe["aviso"])) if informe.get("aviso") else ""
            bloque = ('<div class="informe rechazado" role="alert"><p><b>Archivo rechazado</b> &nbsp;·&nbsp; '
                      'nombre declarado <code>%s</code>, contenido real <code>%s</code></p>%s<ul>%s</ul></div>'
                      % (e(informe["nombre"]), e(str(informe["formato"])), av, lineas))
        else:
            clase = "Dockerfile" if informe["tipo"] == "dockerfile" else "contexto de construcción"
            bloque = ('<div class="informe aceptado" role="status"><p><b>Archivo aceptado</b> &nbsp;·&nbsp; '
                      'identificado como %s (formato real <code>%s</code>)</p>'
                      '<p>Imagen base detectada: <code>%s</code>. La plataforma construirá '
                      'su imagen en los próximos segundos.</p></div>'
                      % (clase, e(str(informe["formato"])), e(str(informe["base"]))))
    archivo, git = modo == "archivo", modo == "repositorio"
    return """<form method="post" action="/guardar/imagen" id="f-imagen" enctype="multipart/form-data" novalidate>
<input type="hidden" name="csrf" value="%(csrf)s">
<div class="panel">
  <h3>Origen de la imagen</h3>
  <p class="ayuda">Elija cómo obtiene la plataforma el contenedor de su aplicación.</p>
  <div class="opciones">
    <label class="opcion"><input type="radio" name="modo" value="repositorio" %(m_g)s>
      <span><b>Conectar un repositorio de GitHub</b><em>Se despliega con cada commit</em></span></label>
    <label class="opcion"><input type="radio" name="modo" value="enlace" %(m_e)s>
      <span><b>Tengo la imagen publicada</b><em>Docker Hub u otro registro</em></span></label>
    <label class="opcion"><input type="radio" name="modo" value="archivo" %(m_a)s>
      <span><b>Quiero enviar mi Dockerfile</b><em>La plataforma construye la imagen</em></span></label>
  </div>
  <div id="bloque-repositorio"%(o_g)s>%(repositorio)s</div>
  <div id="bloque-enlace" class="rejilla"%(o_e)s>
    <label class="campo"><span class="etiqueta">Repositorio</span>
      <input type="text" name="repository" value="%(repo)s" data-regla="imagen"
             autocomplete="off" autocapitalize="off" spellcheck="false">
      <span class="pista">Ej.: nginx o usuario/mi-app</span></label>
    <label class="campo"><span class="etiqueta">Etiqueta</span>
      <input type="text" name="tag" value="%(tag)s" data-regla="etiqueta"
             autocomplete="off" autocapitalize="off" spellcheck="false">
      <span class="pista">Ej.: latest, alpine o 1.4.2</span></label>
  </div>
  <div id="bloque-archivo"%(o_a)s>
    <div class="campo">
      <label class="zona" id="zona">
        <input type="file" name="contexto" data-regla="archivo" aria-describedby="zona-detalle">
        %(i_subir)s
        <span class="titulo">Arrastre su archivo aquí o <u>elija uno</u></span>
        <span class="detalle" id="zona-detalle">Dockerfile, .tar.gz o .zip · hasta 24 MB</span>
        <span class="elegido" hidden></span>
      </label>
    </div>
    <p class="nota-archivo">Admitimos un Dockerfile suelto o un comprimido con su código y el
       Dockerfile en la raíz. La plataforma verifica el contenido real del archivo, no su nombre.</p>
    %(informe)s
  </div>
</div>
%(acciones)s
</form>""" % {
        "csrf": e(csrf), "repo": e(str(d["repository"])), "tag": e(str(d["tag"])),
        "m_e": "checked" if modo == "enlace" else "", "m_a": "checked" if archivo else "",
        "m_g": "checked" if git else "",
        "o_e": "" if modo == "enlace" else " hidden", "o_a": "" if archivo else " hidden",
        "o_g": "" if git else " hidden", "repositorio": _bloque_repositorio(perfil, d, conexion),
        "informe": bloque, "i_subir": icono("subir", 28), "acciones": _acciones("imagen"),
    }


def _slug(url):
    return str(url)[len("https://github.com/"):]


def _bloque_repositorio(perfil, d, propuesta=None):
    """
    Al estilo de Render: el repositorio conectado con su rama y su ultimo
    commit, los que ya se conectaron antes (un clic para volver a usarlos) y
    el campo para pegar la URL de un repositorio publico.
    """
    e = html.escape
    actual, lista = leer_conexiones(perfil)
    conectado = actual if (actual and es_modo_git(d) and normalizar_url_github(actual.get("url"))) else None
    propuesta = propuesta or {}
    partes = []
    if conectado:
        ultimo = next((x for x in leer_historial(perfil) if x.get("commit")), None)
        if ultimo:
            clase, texto = estado_de(ultimo, ultimo.get("estado") == "ok")
            commit = ('<div class="repo-commit"><span class="insignia %s">%s</span>'
                      '<code>%s</code><span>%s</span><time>%s</time></div>'
                      % (clase, e(texto), e(ultimo["commit"]), e(ultimo.get("mensaje") or ""),
                         e(_hace(ultimo.get("inicio", "")))))
        else:
            commit = '<div class="repo-commit"><span class="insignia curso">Pendiente</span>' \
                     '<span>La plataforma clonará la rama en unos segundos.</span></div>'
        rama = conectado.get("rama") or (ultimo or {}).get("rama") or "predeterminada"
        partes.append(
            '<div class="repo-actual"><div class="repo-fila">%s<div class="repo-nombre">'
            '<a href="%s" target="_blank" rel="noopener">%s</a>'
            '<div class="repo-meta"><span class="chip">%s %s</span><span>%s</span></div></div></div>%s</div>'
            % (icono("repo", 20), e(conectado["url"]), e(_slug(conectado["url"])), icono("rama", 13),
               e(rama), "Despliegue automático con cada commit" if conectado.get("auto", True) is not False
               else "Despliegue automático desactivado", commit))
    if lista:
        filas = []
        for i, c in enumerate(lista):
            es_actual = conectado and (c["url"], c.get("rama", "")) == (conectado["url"], conectado.get("rama", ""))
            accion = ('<span class="insignia activo">Conectado</span>' if es_actual else
                      '<button class="btn btn-linea btn-chico" type="submit" name="usar" value="%d" '
                      'formnovalidate>Conectar</button>' % i)
            filas.append('<li>%s<span class="repo-nombre"><b>%s</b><span class="repo-meta">%s %s · %s</span>'
                         '</span>%s</li>'
                         % (icono("repo", 16), e(_slug(c["url"])), icono("rama", 12),
                            e(c.get("rama") or "predeterminada"), e(_hace(c.get("usado", ""))), accion))
        partes.append('<div class="titulo-bloque">Repositorios conectados</div><ul class="repos">%s</ul>'
                      % "".join(filas))
    auto = propuesta.get("auto", (actual or {}).get("auto", True)) is not False
    partes.append("""<div class="titulo-bloque">%(titulo)s</div>
<div class="rejilla repo-campos">
  <label class="campo"><span class="etiqueta">URL del repositorio público</span>
    <input type="text" name="repo_url" value="%(url)s" data-regla="github"%(conectado)s placeholder="https://github.com/usuario/repositorio"
           autocomplete="off" autocapitalize="off" spellcheck="false" inputmode="url">
    <span class="pista">Solo repositorios públicos de github.com.</span></label>
  <label class="campo"><span class="etiqueta">Rama</span>
    <input type="text" name="repo_rama" value="%(rama)s" data-regla="rama" placeholder="predeterminada"
           autocomplete="off" autocapitalize="off" spellcheck="false">
    <span class="pista">Vacío: la rama predeterminada (main o master).</span></label>
</div>
<label class="interruptor repo-auto"><input type="checkbox" role="switch" name="repo_auto" %(auto)s>
  <span>Desplegar automáticamente con cada commit</span></label>
<p class="nota-archivo">La plataforma revisa la rama cada minuto. El Dockerfile debe estar en la raíz del
   repositorio; se aplican las mismas revisiones que a un Dockerfile enviado, con un tope de 100 MB
   y 2 minutos de descarga. Indique el puerto que expone su Dockerfile en <a href="/despliegue">General</a>.</p>"""
                  % {"titulo": "Conectar otro repositorio" if (conectado or lista) else "Conectar un repositorio",
                     "url": e(propuesta.get("url", "")), "rama": e(propuesta.get("rama", "")),
                     "auto": "checked" if auto else "",
                     "conectado": ' data-conectado="1"' if conectado else ""})
    return "".join(partes)


def vista_dominios(perfil, d, csrf):
    e = html.escape
    sub = subdominio(d)
    propio = str(d.get("dominioPropio", "") or "")
    tls = bool(d.get("tls"))
    cifrado = "TLS · Let's Encrypt" if tls else "Sin TLS"

    filas = ['<tr><td><code>%s</code></td><td>Asignado por la plataforma</td>'
             '<td><span class="estado-dom viva"><i></i>Activo</span></td><td>%s</td></tr>'
             % (e(sub), cifrado)]
    if propio:
        filas.append('<tr><td><code>%s</code></td><td>Propio</td>'
                     '<td><span class="estado-dom gris"><i></i>Pendiente de DNS</span></td><td>%s</td></tr>'
                     % (e(propio), cifrado))
    else:
        filas.append('<tr><td colspan="4" class="vacio">Sin dominio propio configurado</td></tr>')

    return """<form method="post" action="/guardar/dominios" id="f-dominios" novalidate>
<input type="hidden" name="csrf" value="%(csrf)s">
<input type="hidden" name="seccion_dominio" value="1">
<div class="panel">
  <h3>Direcciones activas</h3>
  <p class="ayuda">La plataforma le asigna un subdominio automáticamente a partir del nombre de su
     aplicación. Si tiene un dominio propio, puede añadirlo y lo serviremos junto al asignado.</p>
  <div class="tabla-envoltura">
    <table class="tabla">
      <thead><tr><th>Dominio</th><th>Origen</th><th>Estado</th><th>Cifrado</th></tr></thead>
      <tbody>%(filas)s</tbody>
    </table>
  </div>
</div>
<div class="panel">
  <h3>Dominio propio</h3>
  <p class="ayuda">Escriba su dominio sin <code>http://</code>. Después cree en su proveedor de DNS
     este registro:</p>
  <div class="rejilla">
    <label class="campo"><span class="etiqueta">Dominio propio (opcional)</span>
      <input type="text" name="dominioPropio" value="%(propio)s" placeholder="tienda.ejemplo.com.sv"
             data-regla="dominioPropio" data-base="%(base)s" inputmode="url"
             autocomplete="off" autocapitalize="off" spellcheck="false">
      <span class="pista">Déjelo vacío si solo usará el subdominio de la plataforma.</span></label>
  </div>
  <dl class="registro-dns">
    <dt>Tipo</dt><dd>CNAME</dd>
    <dt>Nombre</dt><dd>%(nombre_dns)s</dd>
    <dt>Apunta a</dt><dd>%(sub)s</dd>
  </dl>
</div>
<div class="panel">
  <h3>Certificado de seguridad</h3>
  <p class="ayuda">Con el certificado activo su aplicación responde en <code>https://%(sub)s</code>
     y el tráfico sin cifrar se redirige automáticamente.</p>
  <label class="interruptor" style="margin-bottom:0">
    <input type="checkbox" role="switch" id="tls" name="tls" %(tls)s>
    <span>Emitir certificado TLS automático (Let's Encrypt)</span></label>
</div>
%(acciones)s
</form>""" % {"csrf": e(csrf), "filas": "".join(filas), "sub": e(sub), "propio": e(propio),
              "base": e(DOMINIO_BASE), "tls": "checked" if tls else "",
              "nombre_dns": e(propio) if propio else "su dominio",
              "acciones": _acciones("dominios")}


def vista_variables(perfil, d, csrf):
    filas = "".join(fila_variable(v["name"], v["value"]) for v in d["env"]) or fila_variable()
    return """<form method="post" action="/guardar/variables" id="f-variables" novalidate>
<input type="hidden" name="csrf" value="%(csrf)s">
<input type="hidden" name="seccion_variables" value="1">
<div class="panel">
  <div class="cabeza-vars" aria-hidden="true"><span>Nombre</span><span>Valor</span><span></span></div>
  <div id="variables">%(filas)s</div>
  <div class="pie-vars">
    <button type="button" id="agregar" class="btn btn-linea">%(i_mas)s<span>Agregar variable</span></button>
    <span class="contador" id="contador-vars"></span>
  </div>
</div>
<template id="plantilla-var">%(plantilla)s</template>
%(acciones)s
</form>""" % {
        "csrf": html.escape(csrf), "filas": filas, "i_mas": icono("mas", 16),
        "plantilla": fila_variable(ph_nombre="API_URL", ph_valor="https://api.ejemplo.sv"),
        "acciones": _acciones("variables"),
    }


def vista_limites(perfil, d, csrf):
    e = html.escape
    p = perfil["plan"]
    return """<form method="post" action="/guardar/limites" id="f-limites" novalidate>
<input type="hidden" name="csrf" value="%(csrf)s">
<div class="panel">
  <h3>Límites de tráfico</h3>
  <p class="ayuda">Las peticiones que superen estos valores reciben una respuesta 429.</p>
  <div class="rejilla">
    <label class="campo"><span class="etiqueta">Peticiones por minuto</span>
      <input type="number" name="rpm" value="%(rpm)d" min="1" max="%(maxrpm)d"
             inputmode="numeric" step="1">
      <span class="pista">Máximo de su plan: %(maxrpm)d.</span></label>
    <label class="campo"><span class="etiqueta">Conexiones simultáneas</span>
      <input type="number" name="conexiones" value="%(con)d" min="1" max="%(maxcon)d"
             inputmode="numeric" step="1">
      <span class="pista">Máximo de su plan: %(maxcon)d.</span></label>
  </div>
</div>
%(acciones)s
</form>""" % {"csrf": e(csrf), "rpm": d["rpm"], "con": d["conexiones"],
              "maxrpm": p["maxRpm"], "maxcon": p["maxConexiones"], "acciones": _acciones("limites")}


def vista_configuracion(perfil, d, contenido, csrf, editando=False):
    e = html.escape
    p = perfil["plan"]
    if not editando:
        return ("""<div class="panel">
  <h3>Archivo de configuración</h3>
  <p class="ayuda">Así queda registrada su aplicación en la plataforma. Puede editarlo a mano:
     la plataforma lo valida con las mismas reglas y topes que los formularios.</p>
  <a class="btn btn-linea" href="/configuracion?editar=1">Editar como texto</a>
</div><pre>%s</pre>""" % e(contenido))

    return """<form method="post" action="/guardar/configuracion" id="f-configuracion" novalidate>
<input type="hidden" name="csrf" value="%(csrf)s">
<div class="panel">
  <h3>Editar configuración</h3>
  <p class="ayuda">La plataforma verifica el contenido antes de aplicarlo: si algún valor supera
     los topes de su plan, el cambio se rechaza. Su plan permite hasta %(maxrep)d réplicas,
     %(maxrpm)d peticiones por minuto y %(maxcon)d conexiones simultáneas.</p>
  <textarea name="contenido" class="editor" spellcheck="false" autocapitalize="off"
            aria-label="Contenido de values.yaml">%(contenido)s</textarea>
</div>
<div class="acciones"><span>Use espacios, no tabulaciones.</span>
  <div class="grupo-botones"><a class="btn btn-linea" href="/configuracion">Cancelar</a>%(guardar)s</div>
</div>
</form>""" % {"csrf": e(csrf), "contenido": e(contenido), "guardar": _boton_guardar("configuracion"),
              "maxrep": p["maxReplicas"], "maxrpm": p["maxRpm"], "maxcon": p["maxConexiones"]}


# ============================================================ servidor
class Manejador(BaseHTTPRequestHandler):
    server_version = "PanelPaaS/2.0"

    def log_message(self, formato, *args):
        print("[%s] %s %s" % (self.log_date_time_string(),
                              self.client_address[0], formato % args), flush=True)

    def _enviar(self, cuerpo, codigo=200, cookie=None, redirigir=None):
        datos = cuerpo.encode("utf-8") if cuerpo else b""
        self.send_response(codigo)
        if redirigir:
            self.send_header("Location", redirigir)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(datos)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        if datos:
            self.wfile.write(datos)

    def _sesion(self):
        galleta = SimpleCookie(self.headers.get("Cookie", ""))
        token = galleta["paas_sesion"].value if "paas_sesion" in galleta else None
        s = leer_sesion(token)
        return token, s

    def _perfil(self, usuario):
        reg = cargar_registro()
        c = reg.get(usuario)
        if not c:
            return None
        return {
            "usuario": usuario, "nombre": c["nombre"], "namespace": c["namespace"],
            "archivo": c["archivo"], "plan": c["plan"],
        }

    # ---------------- GET ----------------
    def do_GET(self):
        ruta = self.path.split("?")[0].rstrip("/") or "/"
        consulta = parse_qs(self.path.split("?")[1]) if "?" in self.path else {}

        if ruta == "/salud":
            self._enviar("ok"); return
        if ruta == "/salir":
            token, _ = self._sesion()
            cerrar_sesion(token)
            self._enviar("", 303, cookie="paas_sesion=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict",
                         redirigir="/"); return

        token, s = self._sesion()
        if not s:
            # Sin sesion, la portada es la pagina publica; el resto pide entrar.
            self._enviar(pagina_inicio() if ruta == "/" else pagina_acceso()); return
        if ruta == "/entrar":
            self._enviar("", 303, redirigir="/"); return
        perfil = self._perfil(s["usuario"])
        if not perfil:
            cerrar_sesion(token)
            self._enviar(pagina_acceso("Su cuenta ya no esta disponible.")); return
        perfil["csrf"] = s["csrf"]

        seccion = ruta.lstrip("/")
        if seccion not in TITULOS:
            self._enviar(self._no_encontrado(perfil), 404); return

        d = leer_valores(perfil["archivo"])
        guardado = consulta.get("ok", ["0"])[0] == "1"
        aviso = _avisos([], guardado)

        if seccion == "":
            cuerpo = vista_resumen(perfil, d, perfil["archivo"])
            self._enviar(_cascara(perfil, d, "", cuerpo, aviso, guardar=False)); return
        if seccion == "despliegues":
            if consulta.get("redespliegue", ["0"])[0] == "1":
                aviso = ('<div class="exito" role="status">Redespliegue solicitado. '
                         'Aparecerá en la lista en unos segundos.</div>')
            historial = leer_historial(perfil)
            en_curso = redespliegue_pendiente(perfil) or (
                historial and historial[0].get("estado") == "en_curso")
            self._enviar(_cascara(perfil, d, seccion, vista_despliegues(perfil, d), aviso,
                                  guardar=False, refrescar=bool(en_curso))); return
        if seccion == "metricas":
            self._enviar(_cascara(perfil, d, seccion, vista_metricas(perfil, d), aviso,
                                  guardar=False)); return
        if seccion == "despliegue":
            cuerpo = vista_despliegue(perfil, d, s["csrf"])
        elif seccion == "imagen":
            modo = ("repositorio" if es_modo_git(d) else
                    "archivo" if str(d["repository"]).startswith("paas/") else "enlace")
            cuerpo = vista_imagen(perfil, d, s["csrf"], modo=modo)
        elif seccion == "dominios":
            cuerpo = vista_dominios(perfil, d, s["csrf"])
        elif seccion == "variables":
            cuerpo = vista_variables(perfil, d, s["csrf"])
        elif seccion == "limites":
            cuerpo = vista_limites(perfil, d, s["csrf"])
        else:
            try:
                with open(perfil["archivo"], "r", encoding="utf-8") as fh:
                    actual = fh.read()
            except Exception as err:
                actual = "No se pudo leer la configuracion: %s" % err
            editando = consulta.get("editar", ["0"])[0] == "1"
            cuerpo = vista_configuracion(perfil, d, actual, s["csrf"], editando)
            self._enviar(_cascara(perfil, d, seccion, cuerpo, aviso, guardar=False)); return
        self._enviar(_cascara(perfil, d, seccion, cuerpo, aviso))

    def _no_encontrado(self, perfil):
        d = leer_valores(perfil["archivo"])
        cuerpo = ('<div class="panel"><h3>Pagina no encontrada</h3>'
                  '<p class="ayuda">La direccion que abrio no existe en la consola.</p>'
                  '<a class="btn btn-linea" href="/">Volver al resumen</a></div>')
        return _cascara(perfil, d, "", cuerpo, guardar=False)

    # ---------------- POST ----------------
    def do_POST(self):
        ruta = self.path.split("?")[0].rstrip("/")
        tipo = self.headers.get("Content-Type", "")
        tope = 24 * 1024 * 1024 if "multipart/form-data" in tipo else 65536
        largo = int(self.headers.get("Content-Length", 0) or 0)
        if largo > tope:
            self._enviar("<h1>413 archivo demasiado grande</h1>", 413); return

        cuerpo_crudo = self.rfile.read(largo)
        archivos = []
        if "multipart/form-data" in tipo:
            try:
                form, archivos = parsear_multipart(tipo, cuerpo_crudo)
            except Exception as err:
                self._enviar("<h1>400 envio invalido: %s</h1>" % html.escape(str(err)[:80]), 400)
                return
        else:
            form = parse_qs(cuerpo_crudo.decode("utf-8", "replace"), keep_blank_values=True)

        if ruta == "/acceder":
            self._acceder(form); return
        if ruta == "/redesplegar":
            self._redesplegar(form); return
        if not ruta.startswith("/guardar"):
            self._enviar("<h1>404</h1>", 404); return

        seccion = ruta[len("/guardar"):].lstrip("/") or "despliegue"
        if seccion not in IDS_AJUSTES:
            self._enviar("<h1>404</h1>", 404); return

        token, s = self._sesion()
        if not s:
            self._enviar(pagina_acceso("Su sesion expiro. Vuelva a entrar.")); return
        if not secrets.compare_digest(form.get("csrf", [""])[0], s["csrf"]):
            self._enviar(pagina_acceso("La peticion no es valida. Vuelva a entrar.")); return
        perfil = self._perfil(s["usuario"])
        if not perfil:
            cerrar_sesion(token)
            self._enviar(pagina_acceso("Su cuenta ya no esta disponible.")); return
        perfil["csrf"] = s["csrf"]

        actuales = leer_valores(perfil["archivo"])
        modo = (form.get("modo", ["enlace"])[0] or "enlace").strip()
        informe = None
        etiqueta_local = None
        conexion = None

        def responder(d, errores=(), informe=None, modo="enlace"):
            aviso = _avisos(list(errores), False)
            if seccion == "despliegue":
                cuerpo = vista_despliegue(perfil, d, s["csrf"])
            elif seccion == "imagen":
                cuerpo = vista_imagen(perfil, d, s["csrf"], modo=modo, informe=informe,
                                      conexion=conexion)
            elif seccion == "dominios":
                cuerpo = vista_dominios(perfil, d, s["csrf"])
            elif seccion == "variables":
                cuerpo = vista_variables(perfil, d, s["csrf"])
            else:
                cuerpo = vista_limites(perfil, d, s["csrf"])
            self._enviar(_cascara(perfil, d, seccion, cuerpo, aviso))

        if seccion == "configuracion":
            texto = form.get("contenido", [""])[0]
            d, errores = validar_yaml_crudo(texto, perfil["plan"])
            if not errores:
                errores = recursos_de_otros(d, perfil["namespace"])
            if errores:
                aviso = _avisos(errores, False)
                cuerpo = vista_configuracion(perfil, actuales, texto, s["csrf"], editando=True)
                self._enviar(_cascara(perfil, actuales, seccion, cuerpo, aviso, guardar=False))
                return
            try:
                escribir_valores(perfil["archivo"], d, perfil["nombre"])
            except Exception as err:
                aviso = _avisos(["No se pudo guardar: %s" % err], False)
                cuerpo = vista_configuracion(perfil, actuales, texto, s["csrf"], editando=True)
                self._enviar(_cascara(perfil, actuales, seccion, cuerpo, aviso, guardar=False))
                return
            print("[%s] %s edito su configuracion como texto"
                  % (self.log_date_time_string(), s["usuario"]), flush=True)
            self._enviar("", 303, redirigir="/configuracion?ok=1")
            return

        if seccion == "imagen" and modo == "repositorio":
            _, lista = leer_conexiones(perfil)
            usar = (form.get("usar", [""])[0] or "").strip()
            if usar:
                try:
                    elegido = lista[int(usar)]
                except (ValueError, IndexError):
                    responder(actuales, ["Ese repositorio ya no esta en la lista."], modo=modo); return
                conexion = {"url": elegido["url"], "rama": str(elegido.get("rama") or ""),
                            "auto": form.get("repo_auto", ["off"])[0] == "on"}
            else:
                conexion = {"url": (form.get("repo_url", [""])[0] or "").strip(),
                            "rama": (form.get("repo_rama", [""])[0] or "").strip(),
                            "auto": form.get("repo_auto", ["off"])[0] == "on"}
                actual, _ = leer_conexiones(perfil)
                if not conexion["url"] and actual and es_modo_git(actuales):
                    # Sin URL nueva se conserva el repositorio conectado (p. ej. solo
                    # se cambio el despliegue automatico).
                    conexion["url"] = str(actual.get("url", ""))
                    conexion["rama"] = conexion["rama"] or str(actual.get("rama") or "")
            errores = []
            url = normalizar_url_github(conexion["url"])
            if not conexion["url"]:
                errores.append("Pegue la URL de su repositorio de GitHub.")
            elif not url:
                errores.append("La URL debe ser de un repositorio de github.com, por ejemplo "
                               "https://github.com/usuario/repositorio.")
            if conexion["rama"] and not RAMA_GIT.match(conexion["rama"]):
                errores.append("El nombre de la rama no es valido.")
            if errores:
                responder(actuales, errores, modo=modo); return
            conexion["url"] = url
            app = re.sub(r"[^a-z0-9._\-]", "", str(actuales["appName"]).lower()) or "app"
            form["repository"] = ["paas/%s/%s" % (perfil["namespace"], app)]
            form["tag"] = [MARCA_GIT]

        if seccion == "imagen" and modo == "archivo":
            if not archivos:
                responder(actuales, ["Seleccione un archivo para enviar."], modo="archivo"); return
            if deteccion is None:
                responder(actuales, ["El modulo de deteccion no esta disponible."], modo="archivo"); return
            nombre_archivo, datos = archivos[0]
            informe = deteccion.inspeccionar(nombre_archivo, datos)
            print("[%s] %s subio '%s' -> formato %s, %s"
                  % (self.log_date_time_string(), s["usuario"], nombre_archivo[:40],
                     informe["formato"], informe["tipo"]), flush=True)
            if informe["tipo"] == "rechazado":
                responder(actuales, (), informe=informe, modo="archivo"); return
            etiqueta_local = "b%s" % datetime.datetime.now().strftime("%Y%m%d%H%M%S")
            app = re.sub(r"[^a-z0-9._\-]", "", str(actuales["appName"]).lower()) or "app"
            form["repository"] = ["paas/%s/%s" % (perfil["namespace"], app)]
            form["tag"] = [etiqueta_local]

        d, errores = validar(form, perfil["plan"], actuales)
        if not errores:
            errores = recursos_de_otros(d, perfil["namespace"])
        if errores:
            responder(d, errores, informe=informe, modo=modo); return
        try:
            if etiqueta_local and informe:
                registrar_construccion(perfil, archivos[0][0], archivos[0][1], informe, etiqueta_local)
            if conexion:
                guardar_conexion(perfil, conexion["url"], conexion["rama"], conexion["auto"])
            escribir_valores(perfil["archivo"], d, perfil["nombre"])
        except Exception as err:
            responder(d, ["No se pudo guardar: %s" % err], informe=informe, modo=modo); return
        print("[%s] %s guardo la seccion '%s'"
              % (self.log_date_time_string(), s["usuario"], seccion), flush=True)
        self._enviar("", 303, redirigir="/%s?ok=1" % seccion)

    def _redesplegar(self, form):
        """Deja una marca que el watcher recoge para volver a desplegar sin cambios."""
        token, s = self._sesion()
        if not s:
            self._enviar(pagina_acceso("Su sesion expiro. Vuelva a entrar.")); return
        if not secrets.compare_digest(form.get("csrf", [""])[0], s["csrf"]):
            self._enviar(pagina_acceso("La peticion no es valida. Vuelva a entrar.")); return
        perfil = self._perfil(s["usuario"])
        if not perfil:
            cerrar_sesion(token)
            self._enviar(pagina_acceso("Su cuenta ya no esta disponible.")); return
        marca = os.path.join(os.path.dirname(perfil["archivo"]), "redesplegar")
        try:
            with open(marca, "w", encoding="utf-8") as fh:
                fh.write(datetime.datetime.now().isoformat(timespec="seconds"))
        except Exception as err:
            print("[%s] %s no pudo solicitar redespliegue: %s"
                  % (self.log_date_time_string(), s["usuario"], err), flush=True)
            self._enviar("", 303, redirigir="/despliegues"); return
        print("[%s] %s solicito un redespliegue" % (self.log_date_time_string(), s["usuario"]), flush=True)
        self._enviar("", 303, redirigir="/despliegues?redespliegue=1")

    def _acceder(self, form):
        ip = self.client_address[0]
        espera = bloqueado(ip)
        if espera:
            self._enviar(pagina_acceso(
                "Demasiados intentos fallidos. Intente de nuevo en %d segundos." % espera))
            return

        usuario = (form.get("usuario", [""])[0] or "").strip()
        clave = form.get("contrasena", [""])[0] or ""
        reg = cargar_registro()
        c = reg.get(usuario)

        if not c or not verificar(clave, c["sal"], c["hash"]):
            fallo_login(ip)
            print("[%s] acceso fallido para '%s' desde %s"
                  % (self.log_date_time_string(), usuario[:30], ip), flush=True)
            time.sleep(0.6)
            self._enviar(pagina_acceso("Usuario o contrasena incorrectos."))
            return

        exito_login(ip)
        token = crear_sesion(usuario)
        print("[%s] acceso correcto de '%s' desde %s"
              % (self.log_date_time_string(), usuario, ip), flush=True)
        self._enviar("", 303, redirigir="/",
                     cookie="paas_sesion=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Strict"
                            % (token, DURACION_SESION))


# ============================================================ administracion
def crear_cliente():
    import getpass
    reg = cargar_registro()
    print("Registro de un cliente nuevo\n")
    usuario = input("  usuario            : ").strip()
    if not SEGURO.match(usuario):
        print("  El usuario solo admite letras, numeros, punto, guion y guion bajo."); return
    if usuario in reg:
        print("  Ese usuario ya existe."); return
    nombre = input("  nombre comercial   : ").strip() or usuario
    namespace = input("  namespace          : ").strip()
    archivo = input("  ruta del values    : ").strip()
    try:
        maxrep = int(input("  replicas maximas   : ").strip() or "3")
        maxrpm = int(input("  peticiones/minuto  : ").strip() or "300")
        maxcon = int(input("  conexiones maximas : ").strip() or "10")
    except ValueError:
        print("  Los topes del plan deben ser numeros."); return
    clave = getpass.getpass("  contrasena         : ")
    if len(clave) < 8:
        print("  La contrasena debe tener al menos 8 caracteres."); return
    if clave != getpass.getpass("  repita contrasena  : "):
        print("  Las contrasenas no coinciden."); return

    sal, h = hashear(clave)
    reg[usuario] = {
        "nombre": nombre, "namespace": namespace, "archivo": archivo,
        "sal": sal, "hash": h,
        "plan": {"maxReplicas": maxrep, "maxRpm": maxrpm, "maxConexiones": maxcon},
        "creado": datetime.datetime.now().isoformat(timespec="seconds"),
    }
    guardar_registro(reg)
    print("\n  Cliente '%s' registrado en %s" % (usuario, REGISTRO))


def listar_clientes():
    reg = cargar_registro()
    if not reg:
        print("No hay clientes registrados."); return
    print("%-16s %-22s %-18s %s" % ("USUARIO", "NOMBRE", "NAMESPACE", "PLAN"))
    for u, c in reg.items():
        p = c["plan"]
        print("%-16s %-22s %-18s %d replicas · %d rpm · %d conex."
              % (u, c["nombre"][:22], c["namespace"], p["maxReplicas"], p["maxRpm"], p["maxConexiones"]))


if __name__ == "__main__":
    if "--crear-cliente" in sys.argv:
        crear_cliente(); sys.exit(0)
    if "--listar" in sys.argv:
        listar_clientes(); sys.exit(0)

    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if args:
        PUERTO = int(args[0])

    if not cargar_registro():
        print("AVISO: no hay clientes registrados.")
        print("       Ejecute:  python3 panel.py --crear-cliente\n")

    print("Panel de despliegue del PaaS  ·  v2")
    print("  Registro:  %s" % REGISTRO)
    print("  Clientes:  %d" % len(cargar_registro()))
    print("  Escuchando en http://0.0.0.0:%d" % PUERTO, flush=True)
    ThreadingHTTPServer(("0.0.0.0", PUERTO), Manejador).serve_forever()
