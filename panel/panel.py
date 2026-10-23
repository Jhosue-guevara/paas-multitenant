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
from urllib.parse import parse_qs, quote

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


def guardar_conexion(perfil, url, rama, auto, privado=False):
    """Conecta el repositorio y lo pone primero en la lista de los ya usados."""
    _, lista = leer_conexiones(perfil)
    lista = [c for c in lista if (c.get("url"), c.get("rama", "")) != (url, rama)]
    sello = datetime.datetime.now().isoformat(timespec="seconds")
    lista.insert(0, {"url": url, "rama": rama, "usado": sello, "privado": bool(privado)})
    # privado: el watcher clona por SSH con la llave de despliegue verificada.
    datos = {"actual": {"url": url, "rama": rama, "auto": bool(auto), "conectado": sello,
                        "privado": bool(privado)},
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
# Comprobacion de salud: la misma regla que el watcher (salud.ruta)
RUTA_SALUD = re.compile(r"^/[A-Za-z0-9._~/-]{0,200}$")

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


# ============================================================ equipos
# Una cuenta de clientes.json es de un solo proyecto. El proyecto es la cuenta
# propietaria original, la unica con namespace, archivo y plan. Las cuentas
# invitadas llevan "proyecto": <clave de esa cuenta> y su rol vive en
# BASE/equipos/<proyecto>.json, que solo escribe el panel. Una cuenta sin
# "proyecto" (todas las anteriores a los equipos) es propietaria de la suya.
CARPETA_EQUIPOS = os.path.join(BASE, "equipos")
ROLES = {"propietario": "Propietario", "desarrollador": "Desarrollador", "observador": "Observador"}
# Unico punto donde se decide que puede hacer cada rol. El router consulta esta
# tabla en cada peticion; el menu solo oculta lo que el servidor ya niega.
CAPACIDADES = {
    "propietario": {"ver", "modificar", "consola", "facturacion", "miembros", "credenciales"},
    "desarrollador": {"ver", "modificar", "consola", "credenciales"},
    "observador": {"ver"},
}
CADUCIDAD_INVITACION = int(os.environ.get("PAAS_INVITACION_DIAS", "7")) * 86400
MAX_INVITACIONES = 20
TOKEN_INVITACION = re.compile(r"^[A-Za-z0-9_-]{43}$")
HASH_INVITACION = re.compile(r"^[0-9a-f]{64}$")
CORREO = re.compile(r"^[^@\s<>\"']{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}$")
_candado_equipos = threading.Lock()


def _ruta_equipo(proyecto):
    if not SEGURO.match(str(proyecto)):
        raise ValueError("proyecto no valido")
    return os.path.join(CARPETA_EQUIPOS, proyecto + ".json")


def leer_equipo(proyecto):
    vacio = {"miembros": {}, "invitaciones": {}}
    try:
        with open(_ruta_equipo(proyecto), "r", encoding="utf-8") as fh:
            datos = json.load(fh)
    except (OSError, ValueError):
        return vacio
    if not isinstance(datos, dict):
        return vacio
    miembros = datos.get("miembros") if isinstance(datos.get("miembros"), dict) else {}
    invitaciones = datos.get("invitaciones") if isinstance(datos.get("invitaciones"), dict) else {}
    return {"miembros": {u: m for u, m in miembros.items() if isinstance(m, dict) and SEGURO.match(u)},
            "invitaciones": {h: i for h, i in invitaciones.items() if isinstance(i, dict) and HASH_INVITACION.match(h)}}


def guardar_equipo(proyecto, datos):
    os.makedirs(CARPETA_EQUIPOS, exist_ok=True)
    ruta = _ruta_equipo(proyecto)
    tmp = ruta + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(datos, fh, indent=2, ensure_ascii=False)
    os.replace(tmp, ruta)
    try:
        os.chmod(ruta, 0o600)
    except OSError:
        pass


def membresia(usuario, reg=None):
    """(proyecto, rol) de la cuenta, o None si no tiene acceso a ningun proyecto."""
    reg = cargar_registro() if reg is None else reg
    c = reg.get(usuario)
    if not isinstance(c, dict) or es_admin(c):
        return None
    proyecto = c.get("proyecto") or usuario
    duenio = reg.get(proyecto)
    if (not isinstance(duenio, dict) or es_admin(duenio) or duenio.get("proyecto") not in (None, proyecto)
            or not isinstance(duenio.get("namespace"), str)):
        return None
    info = leer_equipo(proyecto)["miembros"].get(usuario)
    if usuario == proyecto:
        rol = (info or {}).get("rol", "propietario")
    elif info is None:
        return None                    # quitado del equipo: no entra a nada
    else:
        rol = info.get("rol")
    return (proyecto, rol) if rol in ROLES else None


def puede(perfil, capacidad):
    return capacidad in CAPACIDADES.get((perfil or {}).get("rol"), set())


def miembros_de(proyecto, reg=None):
    """Todos los miembros con su rol: la cuenta propietaria original y las invitadas."""
    reg = cargar_registro() if reg is None else reg
    equipo = leer_equipo(proyecto)
    lista = []
    for usuario, c in sorted(reg.items()):
        if not isinstance(c, dict) or es_admin(c) or (c.get("proyecto") or usuario) != proyecto:
            continue
        m = membresia(usuario, reg)
        if not m:
            continue
        info = equipo["miembros"].get(usuario, {})
        lista.append({"usuario": usuario, "nombre": c.get("nombre", usuario), "rol": m[1],
                      "desde": info.get("desde") or c.get("creado", ""),
                      "invitado_por": info.get("invitado_por", "")})
    return lista


def _hash_token(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _vigentes(invitaciones):
    ahora = time.time()
    return {h: i for h, i in invitaciones.items() if float(i.get("caduca", 0)) > ahora}


def crear_invitacion(perfil, rol, correo=""):
    """Devuelve (token, errores). El token solo se muestra una vez: se guarda su hash."""
    errores = []
    if rol not in ROLES:
        errores.append("Elija un rol para la invitación.")
    correo = (correo or "").strip()
    if correo and not CORREO.match(correo):
        errores.append("El correo no tiene un formato válido.")
    if errores:
        return None, errores
    token = secrets.token_urlsafe(32)
    with _candado_equipos:
        equipo = leer_equipo(perfil["proyecto"])
        equipo["invitaciones"] = _vigentes(equipo["invitaciones"])
        if len(equipo["invitaciones"]) >= MAX_INVITACIONES:
            return None, ["Hay %d invitaciones pendientes; revoque alguna antes de crear otra." % MAX_INVITACIONES]
        ahora = time.time()
        equipo["invitaciones"][_hash_token(token)] = {
            "rol": rol, "correo": correo, "creada": ahora, "caduca": ahora + CADUCIDAD_INVITACION,
            "creada_por": perfil["usuario"]}
        guardar_equipo(perfil["proyecto"], equipo)
    return token, []


def buscar_invitacion(token):
    """(proyecto, hash, invitacion) vigente para el token, o None. El token nunca se guarda."""
    if not TOKEN_INVITACION.match(token or ""):
        return None
    h = _hash_token(token)
    try:
        nombres = os.listdir(CARPETA_EQUIPOS)
    except OSError:
        return None
    for nombre in nombres:
        proyecto = nombre[:-5] if nombre.endswith(".json") else None
        if not proyecto or not SEGURO.match(proyecto):
            continue
        inv = leer_equipo(proyecto)["invitaciones"].get(h)
        if inv and float(inv.get("caduca", 0)) > time.time():
            return proyecto, h, inv
    return None


def aceptar_invitacion(token, usuario, nombre, clave, clave2):
    """Crea la cuenta del invitado en el proyecto de la invitacion. Devuelve (usuario, errores)."""
    errores = []
    usuario = (usuario or "").strip()
    nombre = (nombre or "").strip()[:60] or usuario
    if not SEGURO.match(usuario):
        errores.append("El usuario solo admite letras, números, punto, guion y guion bajo.")
    if len(clave or "") < 8:
        errores.append("La contraseña debe tener al menos 8 caracteres.")
    elif clave != clave2:
        errores.append("Las contraseñas no coinciden.")
    if errores:
        return None, errores
    with _candado_equipos:
        hallada = buscar_invitacion(token)
        if not hallada:
            return None, ["La invitación no existe, ya se usó o caducó. Pida una nueva."]
        proyecto, h, inv = hallada
        reg = cargar_registro()
        if usuario in reg:
            return None, ["Ese usuario ya existe. Elija otro."]
        equipo = leer_equipo(proyecto)
        sal, hh = hashear(clave)
        reg[usuario] = {"nombre": nombre, "proyecto": proyecto, "sal": sal, "hash": hh,
                        "creado": datetime.datetime.now().isoformat(timespec="seconds")}
        equipo["miembros"][usuario] = {"rol": inv["rol"], "desde": reg[usuario]["creado"],
                                       "invitado_por": inv.get("creada_por", "")}
        equipo["invitaciones"].pop(h, None)          # un solo uso
        guardar_equipo(proyecto, equipo)
        guardar_registro(reg)
    return usuario, []


def _propietarios(proyecto, reg):
    return [m["usuario"] for m in miembros_de(proyecto, reg) if m["rol"] == "propietario"]


def cambiar_rol(perfil, usuario, rol):
    if rol not in ROLES:
        return ["Elija un rol válido."]
    with _candado_equipos:
        reg = cargar_registro()
        actual = membresia(usuario, reg)
        if not actual or actual[0] != perfil["proyecto"]:
            return ["Ese usuario no es miembro de este proyecto."]
        if actual[1] == "propietario" and rol != "propietario" and len(_propietarios(perfil["proyecto"], reg)) <= 1:
            return ["El proyecto necesita al menos un propietario."]
        equipo = leer_equipo(perfil["proyecto"])
        info = equipo["miembros"].setdefault(usuario, {"desde": reg[usuario].get("creado", "")})
        info["rol"] = rol
        guardar_equipo(perfil["proyecto"], equipo)
    return []


def quitar_miembro(perfil, usuario, confirmar):
    if confirmar != usuario:
        return ["Escriba el nombre de usuario para confirmar."]
    with _candado_equipos:
        reg = cargar_registro()
        actual = membresia(usuario, reg)
        if not actual or actual[0] != perfil["proyecto"]:
            return ["Ese usuario no es miembro de este proyecto."]
        if usuario == perfil["proyecto"]:
            return ["La cuenta original del proyecto no se puede quitar; puede cambiar su rol."]
        if actual[1] == "propietario" and len(_propietarios(perfil["proyecto"], reg)) <= 1:
            return ["El proyecto necesita al menos un propietario."]
        equipo = leer_equipo(perfil["proyecto"])
        equipo["miembros"].pop(usuario, None)
        guardar_equipo(perfil["proyecto"], equipo)
        # La cuenta era solo de este proyecto: se elimina y se cierran sus sesiones.
        reg.pop(usuario, None)
        guardar_registro(reg)
    with _candado:
        for t in [t for t, x in _sesiones.items() if x.get("usuario") == usuario]:
            _sesiones.pop(t, None)
    return []


def revocar_invitacion(perfil, h):
    with _candado_equipos:
        equipo = leer_equipo(perfil["proyecto"])
        if h not in equipo["invitaciones"]:
            return ["Esa invitación ya no está pendiente."]
        equipo["invitaciones"].pop(h)
        guardar_equipo(perfil["proyecto"], equipo)
    return []


def enviar_invitacion(correo, enlace, proyecto_nombre, rol):
    """Correo opcional: solo si el servidor tiene PAAS_SMTP_HOST. Devuelve True si se envio."""
    host = os.environ.get("PAAS_SMTP_HOST", "")
    if not host or not correo:
        return False
    import smtplib
    from email.message import EmailMessage
    m = EmailMessage()
    m["Subject"] = "Invitación al proyecto %s" % proyecto_nombre
    m["From"] = os.environ.get("PAAS_SMTP_REMITENTE", "paas@localhost")
    m["To"] = correo
    m.set_content("Lo invitaron al proyecto %s con el rol %s.\n\nCree su cuenta en:\n%s\n\n"
                  "El enlace caduca en %d días y sirve una sola vez.\n"
                  % (proyecto_nombre, ROLES[rol], enlace, CADUCIDAD_INVITACION // 86400))
    try:
        with smtplib.SMTP(host, int(os.environ.get("PAAS_SMTP_PUERTO", "25")), timeout=10) as smtp:
            smtp.send_message(m)
        return True
    except (OSError, smtplib.SMTPException) as err:
        print("No se pudo enviar la invitacion por correo: %s" % err, flush=True)
        return False


def anotar_actor(perfil, accion):
    """
    Quien hace cada cambio. El watcher lo lee al anotar la entrada del historial
    (actor.json en la carpeta del proyecto, escritura atomica).
    """
    carpeta = os.path.dirname(perfil["archivo"])
    ruta = os.path.join(carpeta, "actor.json")
    try:
        tmp = ruta + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"usuario": perfil["usuario"], "accion": accion[:80],
                       "fecha": datetime.datetime.now().isoformat(timespec="seconds")}, fh)
        os.replace(tmp, ruta)
    except OSError as err:
        print("No se pudo anotar el actor de %s: %s" % (perfil["usuario"], err), flush=True)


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
        "saludRuta": "/", "saludPuerto": 0,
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
    # Bloque salud: ruta y puerto de las sondas (0 = el de la aplicacion).
    bloque = re.search(r"^salud:[ \t]*\n((?:[ \t]+.*\n?)*)", texto, re.M)
    if bloque:
        ruta = re.search(r'^\s+ruta:\s*"?([^"\n]*)"?\s*$', bloque.group(1), re.M)
        puerto = re.search(r"^\s+puerto:\s*([0-9]{1,6})\s*$", bloque.group(1), re.M)
        if ruta:
            d["saludRuta"] = ruta.group(1).strip()
        if puerto:
            d["saludPuerto"] = int(puerto.group(1))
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
          "salud:",
          "  ruta: %s" % json.dumps(d.get("saludRuta") or "/"),
          "  puerto: %d" % int(d.get("saludPuerto") or 0), "",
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
    if not RUTA_SALUD.match(str(d.get("saludRuta", ""))):
        errores.append("La ruta de comprobacion debe empezar por / y usar solo letras, numeros, "
                       "punto, guion, guion bajo, ~ y barra.")
    if not (0 <= int(d.get("saludPuerto") or 0) <= 65535):
        errores.append("El puerto de comprobacion debe estar entre 1 y 65535, o 0 para usar el de la aplicacion.")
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
    if presente("saludRuta"):
        ruta = (form.get("saludRuta", [""])[0] or "").strip() or "/"
        if RUTA_SALUD.match(ruta):
            d["saludRuta"] = ruta
        else:
            errores.append("La ruta de comprobacion debe empezar por / y usar solo letras, numeros, "
                           "punto, guion, guion bajo, ~ y barra.")
    if presente("saludPuerto"):
        crudo = (form.get("saludPuerto", [""])[0] or "").strip()
        if not crudo:
            d["saludPuerto"] = 0
        elif not crudo.isdigit() or int(crudo) > 65535:
            errores.append("El puerto de comprobacion debe estar entre 1 y 65535, o vacio para usar "
                           "el de la aplicacion.")
        else:
            d["saludPuerto"] = int(crudo)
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
# Direccion: DESIGN (8) Dub en tema claro (lienzo blanco, bordes de 1px en
# lugar de sombras, un solo azul de enlace y accion negra) sobre la estructura
# de consola de Openship: barra lateral, ruta, columna del proyecto.
# Dial ENERGY 1 / RHYTHM 2 / MOTION 1. Motivo propio de la plataforma: los
# metadatos tecnicos (version, rama, SHA) siempre en Geist Mono.
FUENTES = ('<link rel="preconnect" href="https://fonts.googleapis.com">'
           '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>'
           '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Geist+Mono:wght@400;500'
           '&family=Inter:wght@400;500;600&display=swap">')

CSS = r"""
:root{--canvas:#ffffff;--papel:#f5f5f5;--borde:#e5e5e5;--borde-fuerte:#d4d4d4;
--texto:#171717;--suave:#525252;--tenue:#737373;--acento:#2563eb;--acento-fondo:#dbeaff;
--accion:#0a0a0a;--accion-hover:#262626;--verde:#15803d;--verde-fondo:#dcfce7;--ambar:#b45309;
--ambar-fondo:#fef3c7;--rojo:#b91c1c;--rojo-fondo:#fee2e2;--terminal:#0a0a0a;--terminal-texto:#e5e5e5;
--terminal-suave:#a3a3a3;--fuente:"Inter",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
--mono:"Geist Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
--r-tag:9999px;--r-carta:12px;--r-boton:8px;--r-campo:6px;--lateral:248px;--lateral-plegada:76px;--ancho-max:1720px;--borde-campo:#737373;
--sombra-menu:rgba(0,0,0,.1) 0 10px 15px -3px,rgba(0,0,0,.1) 0 4px 6px -4px}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
[hidden]{display:none!important}
body{margin:0;background:var(--papel);color:var(--texto);font:14px/1.5 var(--fuente);
-webkit-font-smoothing:antialiased;overflow-wrap:break-word}
a{color:var(--acento);text-decoration:none}a:hover{text-decoration:underline}
code{font-family:var(--mono);font-size:12.5px;background:var(--papel);border:1px solid var(--borde);
border-radius:var(--r-campo);padding:1px 6px;overflow-wrap:anywhere}
.mono{font-family:var(--mono);font-size:12.5px}
svg{flex:none}
:focus-visible{outline:2px solid var(--acento);outline-offset:2px}
.saltar{position:absolute;left:12px;top:-60px;z-index:100;background:var(--accion);color:#fff;
padding:10px 14px;border-radius:var(--r-boton)}
.saltar:focus{top:12px}
h1,h2,h3{letter-spacing:-.01em}

/* ---------- estructura ---------- */
.app{display:flex;min-height:100vh}
.lateral{width:var(--lateral);flex:none;position:sticky;top:0;height:100vh;padding:12px 0 12px 12px}
.lateral-in{height:100%;display:flex;flex-direction:column;background:var(--canvas);border:1px solid var(--borde);
border-radius:16px;padding:14px 10px}
.marca{display:flex;align-items:center;gap:8px;padding:2px 10px 14px;margin-bottom:4px;border-bottom:1px solid var(--borde);
font-size:16px;font-weight:600;color:var(--texto)}
.marca:hover{text-decoration:none}
.marca small{font-weight:400;font-size:12px;color:var(--suave)}
.grupo-nav{font-size:11px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;color:var(--suave);
padding:14px 10px 6px;margin:0}
.nav{display:flex;flex-direction:column;gap:2px}
.nav a{display:flex;align-items:center;gap:10px;min-height:40px;padding:8px 10px;border-radius:var(--r-boton);
color:var(--suave);font-weight:500}
.nav a svg{width:18px;height:18px}
.nav a:hover{background:var(--papel);color:var(--texto);text-decoration:none}
.nav a[aria-current=page]{background:var(--acento-fondo);color:var(--texto)}
.nav .num{margin-left:auto;font-size:12px;color:var(--suave);font-variant-numeric:tabular-nums}
.cuenta{margin-top:auto;border-top:1px solid var(--borde);padding:12px 6px 0;display:flex;flex-direction:column;gap:8px}
.cuenta-fila{display:flex;align-items:center;gap:10px;min-width:0}
.inicial{width:32px;height:32px;border-radius:50%;background:var(--papel);border:1px solid var(--borde);
display:grid;place-items:center;font-weight:600;font-size:13px;flex:none}
.cuenta-fila b{display:block;font-size:13px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.cuenta-fila span{display:block;font-family:var(--mono);font-size:12px;color:var(--suave);white-space:nowrap;
overflow:hidden;text-overflow:ellipsis}
.cuenta-fila>div{min-width:0}
.cuenta a.salir{display:flex;align-items:center;gap:8px;min-height:36px;padding:6px 8px;border-radius:var(--r-boton);
color:var(--suave);font-weight:500}
.cuenta a.salir:hover{background:var(--papel);color:var(--texto);text-decoration:none}
.lat-cab{display:flex;align-items:center;justify-content:space-between;gap:4px;border-bottom:1px solid var(--borde);
margin-bottom:4px;padding-bottom:10px}
.lat-cab .marca{border-bottom:0;margin:0;padding:2px 10px}
.plegar{display:inline-grid;place-items:center;width:32px;height:32px;flex:none;border:1px solid transparent;
border-radius:var(--r-boton);background:transparent;color:var(--suave);cursor:pointer}
.plegar:hover{background:var(--papel);color:var(--texto)}
.plegar svg{width:16px;height:16px;transition:transform .15s}
.oculto-lat{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
/* Plegada (solo escritorio): la columna queda en iconos y el contenido gana el ancho. */
@media (min-width:761px){
  .app.plegada .lateral{width:var(--lateral-plegada)}
  .app.plegada .lateral-in{padding:12px 8px;align-items:center}
  .app.plegada .lat-cab{flex-direction:column;gap:8px;width:100%}
  .app.plegada .lat-cab .marca{padding:2px 0;font-size:14px}
  .app.plegada .marca small,.app.plegada .grupo-nav{display:none}
  .app.plegada .plegar svg{transform:rotate(180deg)}
  .app.plegada .lateral .nav{width:100%;align-items:center}
  .app.plegada .lateral .nav a{width:44px;justify-content:center;padding:8px 0}
  .app.plegada .lateral .nav a span:not(.num),.app.plegada .lateral .nav .num,
  .app.plegada .cuenta-fila>div,.app.plegada .cuenta a.salir span{position:absolute;width:1px;height:1px;
    overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
  .app.plegada .cuenta{align-items:center;padding:12px 0 0;width:100%}
  .app.plegada .cuenta a.salir{width:44px;justify-content:center;padding:6px 0}
}

.principal{flex:1;min-width:0;padding:12px 24px 56px}
.encabezado{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;flex-wrap:wrap;
padding:10px 0 20px;max-width:var(--ancho-max)}
.migas ol{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;gap:6px;font-size:13px;color:var(--suave)}
.migas li+li::before{content:"/";margin-right:6px;color:var(--tenue)}
.migas a{color:var(--suave)}
.migas [aria-current]{color:var(--texto);font-weight:500}
.encabezado h1{font-size:24px;line-height:1.33;font-weight:600;margin:4px 0 0}
.encabezado .sub{margin:2px 0 0;color:var(--suave)}
.cab-der{display:flex;align-items:center;gap:12px}
.cambios{display:none;align-items:center;gap:6px;font-size:13px;color:var(--suave)}
.cambios i{width:7px;height:7px;border-radius:50%;background:var(--ambar)}
.cambios.visible{display:inline-flex}
.cuerpo{display:grid;grid-template-columns:minmax(0,1fr) 300px;gap:20px;align-items:start;max-width:var(--ancho-max)}
/* El contenido usa el ancho disponible; los parrafos largos conservan una medida de lectura. */
.tarjeta>p,.tarjeta .ayuda,.nota-archivo,.tarjeta .nota{max-width:96ch}
.cuerpo.sin-lado{grid-template-columns:minmax(0,1fr)}
.contenido{min-width:0;display:flex;flex-direction:column;gap:16px}
.lado{position:sticky;top:12px;display:flex;flex-direction:column;gap:12px;min-width:0}

/* ---------- selector de entorno ---------- */
.entorno{position:relative}
.entorno summary{list-style:none;display:inline-flex;align-items:center;gap:8px;min-height:36px;padding:0 12px;
border:1px solid var(--borde);border-radius:var(--r-tag);background:var(--canvas);cursor:pointer;font-weight:500}
.entorno summary::-webkit-details-marker{display:none}
.entorno summary .mono{color:var(--suave);display:inline-flex;align-items:center;gap:4px}
.entorno[open] summary{border-color:var(--borde-fuerte)}
.entorno .menu{position:absolute;right:0;top:calc(100% + 6px);z-index:30;width:280px;background:var(--canvas);
border:1px solid var(--borde);border-radius:var(--r-carta);box-shadow:var(--sombra-menu);padding:6px}
.menu .titulo-menu{font-size:12px;color:var(--suave);padding:6px 10px 4px;margin:0}
.menu .opcion-menu{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:8px 10px;
border-radius:var(--r-boton);background:var(--papel)}
.menu .opcion-menu b{font-weight:500}
.menu a.enlace-menu{display:flex;align-items:center;gap:8px;min-height:36px;padding:8px 10px;border-radius:var(--r-boton);
color:var(--texto)}
.menu a.enlace-menu:hover{background:var(--papel);text-decoration:none}
.menu hr{border:0;border-top:1px solid var(--borde);margin:6px 0}

/* ---------- tarjetas y textos ---------- */
.tarjeta{background:var(--canvas);border:1px solid var(--borde);border-radius:var(--r-carta);padding:16px;min-width:0}
.tarjeta>h2,.tarjeta-cab h2{font-size:15px;line-height:1.4;font-weight:600;margin:0}
.tarjeta .ayuda{color:var(--suave);margin:4px 0 16px}
.tarjeta-cab{display:flex;align-items:center;gap:10px;margin-bottom:6px}
.tarjeta-cab .ico{width:32px;height:32px;border-radius:var(--r-boton);border:1px solid var(--borde);
background:var(--papel);display:grid;place-items:center;color:var(--texto)}
.tarjeta-cab .ico svg{width:16px;height:16px}
.tarjeta-cab .der{margin-left:auto}
.dos-col{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px}
.defs{margin:0}
.defs>div{display:flex;justify-content:space-between;align-items:baseline;gap:16px;padding:10px 0;border-top:1px solid var(--borde)}
.defs>div:first-child{border-top:0}
.defs dt{color:var(--suave);flex:none}
.defs dd{margin:0;font-weight:500;text-align:right;min-width:0;overflow-wrap:anywhere}
.encabezado-bloque{display:flex;align-items:center;justify-content:space-between;gap:12px}
.encabezado-bloque h2{font-size:15px;font-weight:600;margin:0}
.vacio{padding:32px 16px;text-align:center;color:var(--suave)}
.vacio b{display:block;color:var(--texto);font-weight:600;margin-bottom:4px}
.aviso-error{border:1px solid #fecaca;background:var(--rojo-fondo);color:var(--rojo);border-radius:var(--r-carta);
padding:12px 16px}
.aviso-error b{display:block}
.exito{border:1px solid #bbf7d0;background:var(--verde-fondo);color:var(--verde);border-radius:var(--r-carta);padding:12px 16px}
.errores{border:1px solid #fecaca;background:var(--rojo-fondo);border-radius:var(--r-carta);padding:12px 16px}
.errores p{margin:0 0 4px;font-weight:600;color:var(--rojo)}
.errores ul{margin:0;padding-left:18px}
.errores>span{color:var(--texto)}

/* ---------- botones y pastillas ---------- */
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;min-height:36px;padding:0 14px;
border-radius:var(--r-boton);border:1px solid transparent;font:500 14px/1 var(--fuente);cursor:pointer;
white-space:nowrap;text-decoration:none!important;transition:background .12s,border-color .12s}
.btn svg{width:16px;height:16px}
.btn-primario{background:var(--accion);color:#fff;box-shadow:rgba(0,0,0,.05) 0 1px 2px}
.btn-primario:hover{background:var(--accion-hover)}
.btn-linea{background:var(--canvas);color:var(--texto);border-color:var(--borde-fuerte)}
.btn-linea:hover{background:var(--papel)}
.btn-chico{min-height:30px;padding:0 10px;font-size:13px}
.btn[disabled],.btn[aria-disabled=true]{opacity:.55;cursor:default}
.btn .giro{display:none;width:12px;height:12px;border:2px solid rgba(255,255,255,.35);border-top-color:#fff;
border-radius:50%;animation:girar .7s linear infinite}
.btn.cargando .giro{display:inline-block}
@keyframes girar{to{transform:rotate(360deg)}}
.insignia{display:inline-flex;align-items:center;gap:6px;height:22px;padding:0 9px;border-radius:var(--r-tag);
font-size:12px;font-weight:500;background:var(--papel);color:var(--suave);white-space:nowrap}
.insignia::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}
.insignia.ok{background:var(--verde-fondo);color:var(--verde)}
.insignia.curso{background:var(--ambar-fondo);color:var(--ambar)}
.insignia.fallo{background:var(--rojo-fondo);color:var(--rojo)}
.salud .salud-dato{font-size:20px;font-weight:600;letter-spacing:-.01em;margin:4px 0 4px}
.tarjeta .nota{font-size:13px;color:var(--suave);margin:12px 0 0}
.salud .tarjeta-cab .insignia{margin-left:auto}
.insignia.neutro{background:var(--papel);color:var(--suave)}
.chip{display:inline-flex;align-items:center;gap:4px;height:22px;padding:0 8px;border-radius:var(--r-tag);
background:var(--papel);border:1px solid var(--borde);font-family:var(--mono);font-size:12px;color:var(--texto);
max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.chip svg{width:12px;height:12px}

/* ---------- tarjeta del proyecto ---------- */
.rotulo{font-size:11px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;color:var(--suave)}
.tarjeta.tp{padding:10px 14px}
.tp-cab{display:flex;align-items:center;justify-content:space-between;gap:8px;min-width:0}
.tp-nombre{display:inline-flex;align-items:center;gap:6px;min-width:0;font-size:15px;font-weight:600;
color:var(--texto);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tp-fila{display:flex;justify-content:space-between;align-items:center;gap:12px;font-size:13px;margin-top:4px}
.tp-fila span{color:var(--suave)}
.tp-fila a{display:inline-flex;align-items:center;gap:4px;font-weight:500;min-width:0;overflow-wrap:anywhere}
.tp-fila a svg{width:13px;height:13px}
.nav-proyecto{padding:6px}
.nav-proyecto .nav{gap:1px}
.nav-proyecto .nav a{min-height:36px;padding:6px 10px}

/* ---------- franja de despliegue ---------- */
.franja{display:flex;align-items:center;gap:16px;flex-wrap:wrap}
.franja .ico{width:40px;height:40px;border-radius:10px;background:var(--papel);border:1px solid var(--borde);
display:grid;place-items:center}
.franja .texto-franja{flex:1;min-width:220px}
.franja .texto-franja b{display:block;font-size:15px;font-weight:600}
.franja .texto-franja p{margin:2px 0 0;color:var(--suave)}
.franja form{margin:0}

/* ---------- historial ---------- */
.filtros{display:flex;gap:12px;align-items:center;flex-wrap:wrap}
.buscador{flex:1 1 260px;position:relative;margin:0;display:flex;gap:8px}
.buscador .lupa{position:absolute;left:12px;top:50%;transform:translateY(-50%);color:var(--suave);pointer-events:none}
.buscador input[type=search]{padding-left:36px}
.segmentos{display:flex;gap:4px;overflow-x:auto;max-width:100%}
.segmentos a{min-height:36px;display:inline-flex;align-items:center;padding:0 12px;border-radius:var(--r-boton);
color:var(--suave);font-weight:500;white-space:nowrap;border:1px solid transparent}
.segmentos a:hover{color:var(--texto);text-decoration:none;background:var(--canvas)}
.segmentos a[aria-current=page]{background:var(--canvas);color:var(--texto);border-color:var(--borde);
box-shadow:rgba(0,0,0,.05) 0 1px 2px}
.historial{background:var(--canvas);border:1px solid var(--borde);border-radius:var(--r-carta);overflow:hidden}
.desp{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:12px;align-items:center;padding:14px 16px;
border-bottom:1px solid var(--borde)}
.desp:last-child{border-bottom:0}
.desp:hover{background:#fafafa}
.desp-l1{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.desp-l1 a.nombre{font-weight:600;color:var(--texto)}
.version{font-family:var(--mono);font-size:12px;color:var(--suave);background:var(--papel);border-radius:var(--r-campo);
padding:1px 6px}
.marca-activo{display:inline-flex;align-items:center;gap:4px;font-size:12px;font-weight:500;color:var(--verde)}
.marca-activo svg{width:13px;height:13px}
.desp-l2{display:flex;flex-wrap:wrap;align-items:center;gap:4px 10px;margin-top:4px;font-size:13px;color:var(--suave)}
.desp-l2 .msj{color:var(--texto);max-width:52ch;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.desp-l2 .dato{display:inline-flex;align-items:center;gap:4px}
.desp-l2 svg{width:13px;height:13px}
.desp-motivo{margin-top:6px;font-size:13px;color:var(--rojo)}
.desp-nota{margin-top:6px;font-size:13px;color:var(--suave)}
.desp-der{display:flex;align-items:center;gap:12px}
.sha{font-family:var(--mono);font-size:12.5px;color:var(--suave)}

/* ---------- proyectos ---------- */
.proyectos{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:16px}
.proyecto-t{display:flex;flex-direction:column;gap:12px;color:var(--texto)}
.proyecto-t:hover{text-decoration:none;border-color:var(--borde-fuerte)}
.pt-cab b{font-size:15px;font-weight:600;margin-right:8px}
.pt-cab .dom{display:block;color:var(--suave);font-size:13px;overflow-wrap:anywhere}
.pt-meta{display:flex;flex-wrap:wrap;gap:6px}
.pt-pie{display:flex;justify-content:space-between;align-items:center;font-size:13px;color:var(--suave)}

/* ---------- pestanas de ajustes ---------- */
.pestanas{display:flex;gap:4px;border-bottom:1px solid var(--borde);overflow-x:auto}
.pestanas a{position:relative;display:inline-flex;align-items:center;min-height:40px;padding:0 12px;color:var(--suave);
font-weight:500;white-space:nowrap}
.pestanas a:hover{color:var(--texto);text-decoration:none}
.pestanas a[aria-current=page]{color:var(--texto)}
.pestanas a[aria-current=page]::after{content:"";position:absolute;left:8px;right:8px;bottom:-1px;height:2px;
background:var(--texto);border-radius:2px}

/* ---------- tablas ---------- */
.tabla-envoltura{overflow-x:auto;border:1px solid var(--borde);border-radius:var(--r-carta);background:var(--canvas)}
.tabla{border-collapse:collapse;width:100%;font-size:14px;min-width:520px}
.tabla th{text-align:left;font-size:12px;font-weight:600;color:var(--suave);padding:10px 16px;background:#fafafa;
border-bottom:1px solid var(--borde)}
.tabla td{padding:12px 16px;border-bottom:1px solid var(--borde);vertical-align:middle}
.tabla tr:last-child td{border-bottom:0}
.tabla .vacio{text-align:center;color:var(--suave);padding:20px}

/* ---------- formularios ---------- */
form{margin:0}
.rejilla{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:16px}
.campo{display:block;min-width:0}
.etiqueta{display:block;font-size:13px;font-weight:500;margin:0 0 6px}
.pista,.msg{display:block;font-size:12.5px;line-height:1.4;margin:6px 0 0}
.pista{color:var(--suave)}
.msg{color:var(--rojo)}
.campo.invalido .pista{display:none}
input[type=text],input[type=password],input[type=number],input[type=search]{width:100%;height:38px;margin:0;
background:var(--canvas);color:var(--texto);border:1px solid var(--borde-campo);border-radius:var(--r-campo);
padding:0 12px;font:14px var(--fuente);-webkit-appearance:none;appearance:none}
input::placeholder{color:var(--tenue);opacity:1}
input:focus{outline:none;border-color:var(--texto);box-shadow:0 0 0 3px rgba(37,99,235,.25)}
input[type=number]{font-variant-numeric:tabular-nums;-moz-appearance:textfield}
input[type=number]::-webkit-inner-spin-button,input[type=number]::-webkit-outer-spin-button{-webkit-appearance:none;margin:0}
.campo.invalido input{border-color:var(--rojo)}
.interruptor{display:flex;width:fit-content;max-width:100%;align-items:center;gap:10px;margin-bottom:12px;
cursor:pointer;min-height:36px}
.interruptor span{font-weight:500}
input[role=switch]{-webkit-appearance:none;appearance:none;width:36px;height:20px;margin:0;flex:none;border-radius:9999px;
background:var(--borde-campo);position:relative;cursor:pointer;transition:background .15s}
input[role=switch]::before{content:"";position:absolute;top:2px;left:2px;width:16px;height:16px;border-radius:50%;
background:#fff;transition:transform .15s}
input[role=switch]:checked{background:var(--accion)}
input[role=switch]:checked::before{transform:translateX(16px)}
.bloque+.bloque{margin-top:16px;padding-top:16px;border-top:1px solid var(--borde)}
.bloque .titulo-bloque{font-size:13px;font-weight:500;color:var(--suave);margin:0 0 12px}
.bloque.inactivo{opacity:.55}
.bloque.inactivo:focus-within{opacity:1}
.acciones{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:12px 16px;
background:var(--canvas);border:1px solid var(--borde);border-radius:var(--r-carta);position:sticky;bottom:12px}
.acciones>span{font-size:13px;color:var(--suave)}
.acciones .grupo-botones{display:flex;gap:8px}
.cabeza-vars,.fila-var{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.5fr) 36px;gap:8px}
.cabeza-vars{margin-bottom:6px;font-size:13px;font-weight:500}
.fila-var{align-items:start;margin-bottom:8px}
.fila-var input[name=envName]{font-family:var(--mono);font-size:13px}
.quitar{width:36px;height:38px;border-radius:var(--r-campo);border:1px solid transparent;background:transparent;
color:var(--suave);cursor:pointer;display:grid;place-items:center}
.quitar:hover{background:var(--rojo-fondo);color:var(--rojo)}
.pie-vars{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-top:12px}
.contador{font-size:13px;color:var(--suave);font-variant-numeric:tabular-nums}
.opciones{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-bottom:16px}
.opcion{display:flex;gap:10px;align-items:flex-start;border:1px solid var(--borde);border-radius:var(--r-carta);
padding:14px 16px;cursor:pointer;background:var(--canvas)}
.opcion:hover{border-color:var(--borde-fuerte)}
.opcion:has(input:checked){border-color:var(--texto);box-shadow:0 0 0 1px var(--texto)}
.opcion input{accent-color:var(--accion);width:16px;height:16px;margin:2px 0 0;flex:none}
.opcion b{display:block;font-weight:500}
.opcion em{display:block;font-style:normal;font-size:13px;color:var(--suave);margin-top:2px}
.zona{position:relative;display:flex;flex-direction:column;align-items:center;gap:4px;text-align:center;
border:1px dashed var(--borde-campo);border-radius:var(--r-carta);background:#fafafa;padding:28px 20px;cursor:pointer}
.zona svg{color:var(--suave);margin-bottom:6px;width:24px;height:24px}
.zona:hover,.zona.encima{border-color:var(--texto);background:var(--canvas)}
.zona:focus-within{border-color:var(--texto);box-shadow:0 0 0 3px rgba(37,99,235,.25)}
.zona input[type=file]{position:absolute;inset:0;width:100%;height:100%;opacity:0;cursor:pointer}
.zona .titulo{font-weight:500}
.zona .titulo u{color:var(--acento);text-decoration:none}
.zona .detalle{font-size:13px;color:var(--suave)}
.zona .elegido{margin-top:8px;font-family:var(--mono);font-size:12.5px;background:var(--canvas);
border:1px solid var(--borde);border-radius:var(--r-campo);padding:4px 10px}
.campo.invalido .zona{border-color:var(--rojo);background:var(--rojo-fondo)}
.nota-archivo{font-size:13px;color:var(--suave);margin:12px 0 0}
.informe{border:1px solid;border-radius:var(--r-carta);padding:12px 16px;margin:16px 0 0}
.informe p{margin:0 0 4px}.informe ul{margin:6px 0 0;padding-left:18px}
.informe.aceptado{background:#eff6ff;border-color:#bfdbfe}
.informe.rechazado{background:var(--rojo-fondo);border-color:#fecaca;color:var(--rojo)}
.informe .destacado{font-weight:600}
.repo-actual{border:1px solid var(--borde);border-radius:var(--r-carta);margin-bottom:16px;overflow:hidden}
.repo-fila{display:flex;gap:12px;align-items:flex-start;padding:14px 16px}
.repo-fila>svg{color:var(--suave);margin-top:2px}
.repo-nombre{display:flex;flex-direction:column;min-width:0;flex:1}
.repo-nombre a,.repo-nombre b{font-weight:500;color:var(--texto);overflow-wrap:anywhere}
.repo-meta{display:flex;flex-wrap:wrap;align-items:center;gap:6px 10px;font-size:13px;color:var(--suave);margin-top:2px}
.repo-commit{display:flex;flex-wrap:wrap;align-items:center;gap:8px 10px;padding:10px 16px;background:#fafafa;
border-top:1px solid var(--borde);font-size:13px;color:var(--suave)}
.repo-commit span:not(.insignia){color:var(--texto);min-width:0;overflow-wrap:anywhere}
.repo-commit time{margin-left:auto}
.repos{list-style:none;margin:0 0 16px;padding:0;border:1px solid var(--borde);border-radius:var(--r-carta)}
.repos li{display:flex;align-items:center;gap:12px;padding:10px 16px;border-bottom:1px solid var(--borde)}
.repos li:last-child{border-bottom:0}
.repos li>svg{color:var(--suave)}
.repo-campos{margin-bottom:16px}
#bloque-repositorio .titulo-bloque{font-size:13px;font-weight:500;color:var(--suave);margin:0 0 10px}
.registro-dns{display:grid;grid-template-columns:auto 1fr;gap:4px 16px;margin:16px 0 0;padding:12px 16px;
background:#fafafa;border:1px solid var(--borde);border-radius:var(--r-carta);font-size:13px}
.registro-dns dt{color:var(--suave)}.registro-dns dd{margin:0;font-family:var(--mono);overflow-wrap:anywhere}
.editor{display:block;width:100%;min-height:460px;background:var(--canvas);color:var(--texto);border:1px solid var(--borde-campo);
border-radius:var(--r-campo);padding:16px;font:13px/1.7 var(--mono);resize:vertical;tab-size:2}
.editor:focus{outline:none;border-color:var(--texto);box-shadow:0 0 0 3px rgba(37,99,235,.25)}
pre{background:var(--canvas);color:var(--texto);border:1px solid var(--borde);border-radius:var(--r-carta);
padding:16px;overflow-x:auto;margin:0;font:13px/1.7 var(--mono)}
.detalle-pre{background:var(--terminal);color:var(--terminal-texto);border-color:var(--terminal)}

/* ---------- acceso ---------- */
/* Dos columnas: a la izquierda solo lo necesario para entrar; a la derecha,
   sobre --papel, que hace la consola, con el producto real como imagen. */
.acceso{min-height:100vh;display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.15fr);background:var(--canvas)}
.acceso-form{display:flex;flex-direction:column;padding:28px 40px}
.acceso-form>.marca{align-self:flex-start;border:0;padding:0;margin:0;font-size:18px;font-weight:600;color:var(--texto)}
.acceso-centro{flex:1;display:flex;align-items:center;justify-content:center;padding:32px 0}
.acceso-caja{width:100%;max-width:360px}
.acceso-caja h1{font-size:30px;line-height:1.2;font-weight:600;letter-spacing:-.02em;margin:0 0 8px}
.acceso-caja .sub{color:var(--suave);margin:0 0 28px}
.acceso-campos{display:flex;flex-direction:column;gap:18px}
.acceso input[type=text],.acceso input[type=password]{min-height:44px}
.clave{position:relative}
.clave input{padding-right:84px}
.mostrar{position:absolute;right:0;top:0;height:44px;min-width:72px;padding:0 12px;border-radius:var(--r-campo);border:0;
background:transparent;color:var(--suave);font:500 13px var(--fuente);cursor:pointer}
.mostrar:hover{background:var(--papel);color:var(--texto)}
.pista.mayus{color:var(--ambar)}
.acceso .btn-primario{width:100%;min-height:44px;margin-top:28px;font-size:15px}
.aviso{background:var(--rojo-fondo);border:1px solid #fecaca;border-radius:var(--r-carta);padding:10px 12px;
margin-bottom:20px;font-size:13.5px;color:var(--rojo)}
.acceso-pie{display:flex;justify-content:space-between;gap:12px;font-size:13px;color:var(--suave)}
.acceso-pie a{display:inline-flex;align-items:center;min-height:44px}
/* La foto (ilustrativa) llena el panel; el texto va en una tarjeta blanca abajo. */
.acceso-muestra{position:relative;background:var(--papel);border-left:1px solid var(--borde);display:flex;
align-items:flex-end;justify-content:center;padding:40px;overflow:hidden}
.acceso-foto{position:absolute;inset:0;width:100%;height:100%;object-fit:cover}
.muestra-in{position:relative;width:100%;max-width:600px;background:var(--canvas);border:1px solid var(--borde);
border-radius:16px;padding:28px;box-shadow:rgba(0,0,0,.1) 0 0 0 4px}
.muestra-in h2{font-family:"Satoshi",var(--fuente);font-weight:500;font-size:32px;line-height:1.11;
letter-spacing:-.01em;margin:0 0 12px;max-width:16ch}
.muestra-in .lema{color:var(--suave);font-size:16px;margin:0 0 24px;max-width:46ch}
.funciones-acceso{list-style:none;margin:0;padding:0;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:20px}
.funciones-acceso li{display:flex;flex-direction:column;gap:6px;font-size:13.5px;color:var(--suave)}
.funciones-acceso b{display:flex;align-items:center;gap:8px;color:var(--texto);font-weight:600;font-size:14px}
.funciones-acceso svg{color:var(--acento)}
@media (max-width:1100px){
  .funciones-acceso{grid-template-columns:1fr;gap:12px}
}
@media (max-width:900px){
  .acceso{grid-template-columns:1fr}
  .acceso-muestra{display:none}
  .acceso-form{padding:20px 16px}
  .acceso-centro{align-items:flex-start;padding:40px 0 24px}
  .acceso-caja{max-width:none}
  .acceso-caja h1{font-size:26px}
}

/* ---------- pantallas medianas y moviles ---------- */
@media (max-width:1100px){
  .cuerpo{grid-template-columns:minmax(0,1fr)}
  .lado{position:static;order:-1}
  .nav-proyecto .nav{flex-direction:row;overflow-x:auto}
  .nav-proyecto .nav a{white-space:nowrap}
}
@media (max-width:760px){
  .nav-proyecto .nav a{min-height:44px}
  .tp-nombre,.tp-fila a{min-height:44px}
  .plegar{display:none}
  .lat-cab{border-bottom:0;margin:0;padding:0}
  .app{flex-direction:column}
  .lateral{position:static;width:auto;height:auto;padding:8px 8px 0}
  .lateral-in{flex-direction:row;align-items:center;flex-wrap:wrap;gap:4px;padding:6px 8px;border-radius:12px}
  .marca{border:0;padding:6px 8px;margin:0}
  .marca small,.grupo-nav,.cuenta-fila{display:none}
  .lateral .nav{flex-direction:row}
  .cuenta{margin:0 0 0 auto;border:0;padding:0}
  .principal{padding:8px 16px 48px}
  .btn,.nav a,.segmentos a,.pestanas a,.cuenta a.salir,.entorno summary{min-height:44px}
  input[type=text],input[type=password],input[type=number],input[type=search]{height:44px}
  .quitar{width:44px;height:44px}
  .desp{grid-template-columns:minmax(0,1fr)}
  .desp-der{justify-content:space-between}
  .cabeza-vars{display:none}
  .fila-var{grid-template-columns:minmax(0,1fr) 44px;padding-bottom:8px;border-bottom:1px solid var(--borde)}
  .fila-var .campo:nth-child(2){grid-row:2}
  .entorno .menu{right:auto;left:0;width:min(280px,calc(100vw - 32px))}
  .defs>div{flex-direction:column;gap:2px}
  .defs dd{text-align:left}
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

# Menus <details> de la consola: se cierran con Escape y al hacer clic fuera.
# La barra lateral se pliega a iconos. El servidor la pinta segun la cookie
# paas_lateral (sin parpadeo); localStorage es un respaldo por navegador.
JS_LATERAL = r"""
(function(){
'use strict';
var app=document.querySelector('.app'),b=document.getElementById('plegar');if(!app||!b)return;
function poner(plegada){
  app.classList.toggle('plegada',plegada);
  b.setAttribute('aria-expanded',String(!plegada));
  var t=plegada?'Desplegar la barra lateral':'Plegar la barra lateral';
  b.setAttribute('aria-label',t);b.title=t;
  document.cookie='paas_lateral='+(plegada?'plegada':'abierta')+'; Path=/; Max-Age=31536000; SameSite=Strict';
  try{localStorage.setItem('paas_lateral',plegada?'plegada':'abierta');}catch(e){}
}
if(document.cookie.indexOf('paas_lateral=')<0){
  try{var v=localStorage.getItem('paas_lateral');if(v)poner(v==='plegada');}catch(e){}
}
b.addEventListener('click',function(){poner(!app.classList.contains('plegada'));});
})();
"""

JS_MENUS = r"""
(function(){
'use strict';
var menus=Array.prototype.slice.call(document.querySelectorAll('details.entorno'));
document.addEventListener('keydown',function(e){
  if(e.key!=='Escape')return;
  menus.forEach(function(m){if(m.open){m.open=false;m.querySelector('summary').focus();}});
});
document.addEventListener('click',function(e){
  menus.forEach(function(m){if(m.open&&!m.contains(e.target))m.open=false;});
});
})();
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
    msg:'Use letras, números, punto, guion, guion bajo o barra. Ej.: main o release/1.0'},
  rutaSalud:{re:/^\/[A-Za-z0-9._~\/-]{0,200}$/,
    msg:'Empiece por / y use letras, números, punto, guion, guion bajo, ~ o barra. Ej.: /salud'}
};
var form=document.querySelector('form[id^="f-"]');if(!form)return;
// Tras un envio con errores la barra muestra /guardar/...; se corrige a la ruta
// canonica de la pantalla para que recargar no reenvie el formulario.
try{var propia=form.dataset.ruta;if(propia&&location.pathname!==propia)history.replaceState(null,'',propia);}catch(e){}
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
  if(r==='rutaSalud')return v===''||REGLAS.rutaSalud.re.test(v)?'':REGLAS.rutaSalud.msg;
  if(r==='puertoSalud'){
    if(v===''||v==='0')return '';
    if(!/^\d+$/.test(v))return 'Use solo números enteros, o déjelo vacío.';
    var p=parseInt(v,10);return p>=1&&p<=65535?'':'Debe estar entre 1 y 65535, o vacío.';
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
  if(av)av.hidden=true;sucio=false;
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
    "revertir": '<path d="M4 13a8 8 0 1 0 2.3-5.7"/><path d="M4 5v6h6"/>',
    "externo": '<path d="M14 4h6v6M20 4l-9 9"/><path d="M18 14v4.5a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 4 18.5v-11A1.5 1.5 0 0 1 5.5 6H10"/>',
    "general": '<circle cx="12" cy="12" r="3"/><path d="M12 2.5v3M12 18.5v3M4.2 6.2l2.1 2.1M17.7 15.7l2.1 2.1M2.5 12h3M18.5 12h3M4.2 17.8l2.1-2.1M17.7 8.3l2.1-2.1"/>',
    "subir": '<path d="M12 16V4"/><path d="m7 9 5-5 5 5"/><path d="M4 16v2.5A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5V16"/>',
    "repo": '<path d="M5 18.5V5a2 2 0 0 1 2-2h12v14H6.5A1.5 1.5 0 0 0 5 18.5 1.5 1.5 0 0 0 6.5 20H19"/><path d="M9 7h6"/>',
    "rama": '<circle cx="6" cy="5" r="2"/><circle cx="6" cy="19" r="2"/><circle cx="18" cy="7" r="2"/>'
            '<path d="M6 7v10"/><path d="M18 9a6 6 0 0 1-6 6H9a3 3 0 0 0-3 2"/>',
    "capas": '<path d="m12 3 9 5-9 5-9-5z"/><path d="m3 13 9 5 9-5"/>',
    "pulso": '<path d="M3 12h4l2.5-6 5 12 2.5-6h4"/>',
    "terminal": '<rect x="3" y="4.5" width="18" height="15" rx="2"/><path d="m7 9.5 3 2.5-3 2.5M12.5 15h4"/>',
    "campana": '<path d="M6 16.5V11a6 6 0 0 1 12 0v5.5l1.5 2h-15z"/><path d="M10 20.5a2 2 0 0 0 4 0"/>',
    "previa": '<rect x="3.5" y="5" width="17" height="14" rx="2"/><path d="M3.5 9h17"/><circle cx="12" cy="14" r="2.2"/>',
    "registros": '<path d="M4 5.5A1.5 1.5 0 0 1 5.5 4h13A1.5 1.5 0 0 1 20 5.5v13a1.5 1.5 0 0 1-1.5 1.5h-13A1.5 1.5 0 0 1 4 18.5z"/>'
                 '<path d="m8 9 3 3-3 3M13 15h3"/>',
    "carpeta": '<path d="M3.5 7.5A1.5 1.5 0 0 1 5 6h4l2 2h8a1.5 1.5 0 0 1 1.5 1.5v8A1.5 1.5 0 0 1 19 19H5a1.5 1.5 0 0 1-1.5-1.5z"/>',
    "servidor": '<rect x="4" y="4" width="16" height="7" rx="1.5"/><rect x="4" y="13" width="16" height="7" rx="1.5"/>'
                '<path d="M8 7.5h.01M8 16.5h.01"/>',
    "buscar": '<circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2"/>',
    "reloj": '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
    "check": '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
    "abajo": '<path d="m6 9 6 6 6-6"/>',
    "plegar": '<path d="m14 7-5 5 5 5"/><path d="M19 5v14"/>',
    "flecha": '<path d="M5 12h14M13 6l6 6-6 6"/>',
    "base": '<ellipse cx="12" cy="6" rx="7.5" ry="2.5"/><path d="M4.5 6v12c0 1.4 3.4 2.5 7.5 2.5s7.5-1.1 7.5-2.5V6"/>'
            '<path d="M4.5 12c0 1.4 3.4 2.5 7.5 2.5s7.5-1.1 7.5-2.5"/>',
    "factura": '<path d="M6 3.5h12v17l-3-2-3 2-3-2-3 2z"/><path d="M9 8h6M9 12h6"/>',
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
    """
    Acceso en dos columnas: el formulario a la izquierda y, en escritorio, que
    hace la consola con dos despliegues reales de los repositorios de prueba.
    """
    bloque = ('<div class="aviso" role="alert">%s</div>' % html.escape(aviso)) if aviso else ""
    funciones = "".join('<li><b>%s%s</b>%s</li>' % (icono(i, 16), html.escape(t), html.escape(x)) for i, t, x in (
        ("rama", "Desde GitHub", "Cada commit de su rama se construye y se despliega."),
        ("registros", "Registros en vivo", "La salida de sus pods mientras ocurre."),
        ("revertir", "Vuelta atrás", "Cualquier versión que estuvo activa, con un clic.")))
    return """<!DOCTYPE html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="light">%(fuentes)s<link rel="stylesheet" href="https://api.fontshare.com/v2/css?f[]=satoshi@500&display=swap">
<title>Iniciar sesión | PaaS</title><style>%(css)s</style></head><body>
<main class="acceso">
  <section class="acceso-form">
    <a class="marca" href="/">PaaS</a>
    <div class="acceso-centro">
      <div class="acceso-caja">
        <h1>Iniciar sesión</h1>
        <p class="sub">Entre a la consola de su proyecto.</p>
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
          <button class="btn btn-primario" type="submit" id="entrar"><span class="giro"></span><span class="txt">Entrar</span></button>
        </form>
      </div>
    </div>
    <p class="acceso-pie"><a href="/">Volver al inicio</a><span>Las cuentas las crea el administrador.</span></p>
  </section>
  <aside class="acceso-muestra" aria-label="Qué hace la consola">
    <img class="acceso-foto" src="/estatico/laboratorio.jpg" alt="" aria-hidden="true">
    <div class="muestra-in">
      <h2>Cada commit, en producción.</h2>
      <p class="lema">Conecte su repositorio y siga cada despliegue desde la consola de su proyecto.</p>
      <ul class="funciones-acceso">%(funciones)s</ul>
    </div>
  </aside>
</main>
<script>%(js)s</script></body></html>""" % {"css": CSS + CSS_MAQUETA, "aviso": bloque, "js": JS_COMUN + JS_ACCESO,
                                            "fuentes": FUENTES, "funciones": funciones}


# ------------------------------------------------------------ pagina publica
# La portada muestra el producto tal como es: la franja de despliegue y una
# fila del historial reales de la consola (sin interaccion), la secuencia que
# ejecuta de verdad el servicio de despliegue y los topes reales de los planes.
CSS_MAQUETA = r"""
.maqueta{margin:0}
.maqueta-marco{background:var(--papel);border:1px solid var(--borde);border-radius:16px;padding:16px;
box-shadow:rgba(0,0,0,.1) 0 0 0 4px;display:flex;flex-direction:column;gap:12px}
.maqueta figcaption{font-size:13px;color:var(--suave);margin-top:12px}
.maqueta .falso-btn{display:inline-flex;align-items:center;min-height:36px;padding:0 14px;border-radius:var(--r-boton);
background:var(--accion);color:#fff;font-weight:500}
"""

# Imagenes que sirve el panel en /estatico/. Las capturas son de la consola real
# con datos de ejemplo; la foto es ilustrativa (generada), no del laboratorio.
CARPETA_ESTATICO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "estatico")
ESTATICOS = {"consola-despliegues.jpg": "image/jpeg", "consola-registros.jpg": "image/jpeg",
             "consola-monitorizacion.jpg": "image/jpeg", "laboratorio.jpg": "image/jpeg",
             "laboratorio-960.jpg": "image/jpeg"}

CSS_INICIO = r"""
/* Portada con el patron de las plataformas reales: titular centrado, la
   consola como imagen principal y despues una seccion por funcion, alternando
   texto y captura. Las capturas son la identidad: el producto se muestra. */
.inicio{background:var(--canvas);min-height:100vh}
.inicio .envoltura{width:100%;max-width:1200px;margin:0 auto;padding:0 24px}
.inicio h1,.inicio h2{font-family:"Satoshi",var(--fuente);font-weight:500;letter-spacing:-.015em}
.nav-inicio{position:sticky;top:0;z-index:20;border-bottom:1px solid var(--borde);background:rgba(255,255,255,.92);
-webkit-backdrop-filter:saturate(180%) blur(8px);backdrop-filter:saturate(180%) blur(8px)}
.nav-inicio .envoltura{display:flex;align-items:center;justify-content:space-between;gap:16px;min-height:64px}
.nav-inicio .marca{border:0;padding:0;margin:0;font-size:18px}
.nav-inicio nav{display:flex;align-items:center;gap:4px}
.nav-inicio nav a:not(.btn){display:inline-flex;align-items:center;min-height:40px;padding:0 12px;border-radius:var(--r-tag);
color:var(--suave);font-weight:500}
.nav-inicio nav a:not(.btn):hover{background:var(--papel);color:var(--texto);text-decoration:none}
.nav-inicio .btn{margin-left:8px}
.heroe{padding:88px 0 0;text-align:center}
.heroe h1{font-size:60px;line-height:1.02;margin:0 auto 20px;max-width:15ch}
.heroe .lema{font-size:19px;line-height:1.55;color:var(--suave);margin:0 auto 32px;max-width:58ch}
.ctas{display:flex;gap:12px;flex-wrap:wrap;justify-content:center}
.ctas .btn{min-height:46px;padding:0 20px;font-size:15px}
.captura{margin:56px auto 0;max-width:1120px;border:1px solid var(--borde);border-bottom:0;border-radius:16px 16px 0 0;
background:var(--canvas);box-shadow:rgba(0,0,0,.08) 0 0 0 4px,rgba(0,0,0,.08) 0 24px 48px -24px;overflow:hidden}
.captura-barra{display:flex;align-items:center;gap:6px;height:36px;padding:0 14px;border-bottom:1px solid var(--borde);background:var(--papel)}
.captura-barra i{width:10px;height:10px;border-radius:50%;background:var(--borde-fuerte)}
.captura-barra span{margin-left:12px;font:12px var(--mono);color:var(--suave)}
.captura img{display:block;width:100%;height:auto}
.pila{border-top:1px solid var(--borde);background:var(--papel);padding:22px 0;text-align:center;font-size:14px;color:var(--suave)}
.pila b{color:var(--texto);font-weight:600}
.funcion{padding:96px 0;border-bottom:1px solid var(--borde)}
.funcion .envoltura{display:grid;grid-template-columns:minmax(0,.9fr) minmax(0,1.3fr);gap:56px;align-items:center}
.funcion.invertida .envoltura{grid-template-columns:minmax(0,1.3fr) minmax(0,.9fr)}
.funcion.invertida .funcion-texto{order:2}
.funcion .rotulo{display:inline-flex;align-items:center;gap:8px;font-size:14px;font-weight:600;color:var(--acento);margin-bottom:14px}
.funcion h2{font-size:38px;line-height:1.1;margin:0 0 16px}
.funcion p{font-size:16.5px;line-height:1.6;color:var(--suave);margin:0 0 20px}
.funcion ul{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:10px}
.funcion li{display:flex;gap:10px;font-size:15px}
.funcion li svg{color:var(--verde);margin-top:3px}
.funcion figure{margin:0;border:1px solid var(--borde);border-radius:12px;overflow:hidden;
box-shadow:rgba(0,0,0,.06) 0 0 0 4px}
.funcion figure img{display:block;width:100%;height:auto}
.funcion figcaption{font-size:12.5px;color:var(--suave);padding:8px 12px;border-top:1px solid var(--borde);background:var(--papel)}
.secuencia-seccion{padding:96px 0;border-bottom:1px solid var(--borde);background:var(--papel)}
.secuencia-seccion h2{font-size:38px;line-height:1.1;margin:0 0 12px}
.secuencia-seccion .intro{font-size:16.5px;color:var(--suave);margin:0 0 36px;max-width:60ch}
.secuencia{list-style:none;margin:0;padding:0;display:grid;grid-template-columns:repeat(5,minmax(0,1fr));
border:1px solid var(--borde);border-radius:16px;background:var(--canvas);overflow:hidden}
.secuencia li{padding:20px;border-left:1px solid var(--borde);display:flex;flex-direction:column;gap:10px}
.secuencia li:first-child{border-left:0}
.secuencia code{align-self:flex-start}
.secuencia b{font-weight:600}
.secuencia span{color:var(--suave);font-size:14px}
.infra{position:relative;border-bottom:1px solid var(--borde)}
.infra img{display:block;width:100%;height:min(560px,52vw);object-fit:cover}
.infra-tarjeta{position:absolute;left:max(24px,calc((100% - 1200px)/2 + 24px));bottom:40px;max-width:440px;
background:var(--canvas);border:1px solid var(--borde);border-radius:16px;padding:24px;box-shadow:rgba(0,0,0,.1) 0 0 0 4px}
.infra-tarjeta h2{font-size:28px;line-height:1.15;margin:0 0 10px}
.infra-tarjeta p{color:var(--suave);margin:0 0 8px}
.infra-tarjeta small{display:block;font-size:12px;color:var(--suave);margin-top:12px}
.planes-seccion{padding:96px 0;border-bottom:1px solid var(--borde)}
.planes-seccion .envoltura{display:grid;grid-template-columns:minmax(0,.8fr) minmax(0,1.2fr);gap:56px;align-items:start}
.planes-seccion h2{font-size:38px;line-height:1.1;margin:0 0 12px}
.planes-seccion p{color:var(--suave);margin:0}
.planes-tabla td:not(:first-child),.planes-tabla th:not(:first-child){text-align:right;font-variant-numeric:tabular-nums}
.cierre{padding:88px 0;text-align:center}
.cierre h2{font-size:44px;line-height:1.05;margin:0 0 16px}
.cierre p{color:var(--suave);margin:0 0 28px;font-size:17px}
.pie-inicio{border-top:1px solid var(--borde);padding:24px 0;font-size:13px;color:var(--suave)}
.pie-inicio .envoltura{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap}
@media (max-width:1000px){
  .secuencia{grid-template-columns:1fr}
  .secuencia li{border-left:0;border-top:1px solid var(--borde)}
  .secuencia li:first-child{border-top:0}
}
@media (max-width:900px){
  .inicio .envoltura{padding:0 16px}
  .nav-inicio nav a:not(.btn){display:none}
  .heroe{padding:48px 0 0}
  .heroe h1{font-size:40px}
  .heroe .lema{font-size:17px}
  .captura{margin-top:36px;border-radius:12px 12px 0 0}
  .funcion,.secuencia-seccion,.planes-seccion{padding:56px 0}
  .funcion .envoltura,.funcion.invertida .envoltura,.planes-seccion .envoltura{grid-template-columns:1fr;gap:28px}
  .funcion.invertida .funcion-texto{order:0}
  .funcion h2,.secuencia-seccion h2,.planes-seccion h2{font-size:30px}
  .infra img{height:320px}
  .infra-tarjeta{position:static;max-width:none;border-radius:0;border-width:1px 0 0;box-shadow:none}
  .cierre h2{font-size:32px}
}
"""

SECUENCIA_INICIO = [
    ("git ls-remote", "Detecta el commit",
     "Cada minuto pregunta a GitHub en qué commit está su rama. Con Redesplegar lo hace al instante."),
    ("git clone --depth 1", "Clona solo ese commit",
     "Descarga la rama con un tope de 100 MB y 2 minutos, sin enlaces simbólicos."),
    ("Dockerfile", "Revisa el Dockerfile",
     "Rechaza las imágenes que pertenecen a otro cliente antes de construir nada."),
    ("docker build", "Construye la imagen",
     "En un almacén que se vacía antes y después de cada construcción."),
    ("helm upgrade", "Despliega con Helm",
     "Con los topes de su plan, su dominio y su certificado. Si falla, la versión anterior sigue activa."),
]


# Commits reales de los repositorios de prueba (git ls-remote, rama master).
MUESTRAS = [("tienda-siman", "Jhosue-guevara/siman-inventario", "58ab6e1"),
            ("tienda-selectos", "Jhosue-guevara/selectos-catalogo", "b451841")]


def _fila_muestra(dos=False):
    """Filas del historial con los datos reales de los repositorios de prueba."""
    filas = "".join(
        '<div class="desp"><div>'
        '<div class="desp-l1"><span class="nombre" style="font-weight:600">%s</span>'
        '<span class="insignia ok">Desplegado</span>'
        '<span class="marca-activo">%s Activo</span></div>'
        '<div class="desp-l2"><span class="msj">Aplicacion inicial</span>'
        '<span class="dato">%s master</span><span class="dato">%s</span></div>'
        '</div><div class="desp-der"><span class="sha">%s</span></div></div>'
        % (app, icono("check", 13), icono("rama", 13), repo, sha)
        for app, repo, sha in MUESTRAS[:2 if dos else 1])
    return '<div class="historial">%s</div>' % filas


def _maqueta_producto(dos=False):
    """La franja de despliegue y una fila del historial, inertes: la consola tal como es."""
    return ('<div class="maqueta-marco" inert aria-hidden="true">'
            '<div class="tarjeta franja"><div class="ico">%s</div>'
            '<div class="texto-franja"><b>Desplegar los últimos cambios</b>'
            '<p>Trae el último commit de master y vuelve a construir la imagen.</p></div>'
            '<span class="falso-btn">Redesplegar proyecto</span></div>%s</div>'
            % (icono("redesplegar", 18), _fila_muestra(dos)))


def _bloque_funcion(rotulo, icono_n, titulo, texto, puntos, imagen, alt, invertida=False):
    e = html.escape
    lista = "".join("<li>%s<span>%s</span></li>" % (icono("check", 16), e(x)) for x in puntos)
    return ('<section class="funcion%s"><div class="envoltura">'
            '<div class="funcion-texto"><span class="rotulo">%s%s</span><h2>%s</h2><p>%s</p><ul>%s</ul></div>'
            '<figure><img src="/estatico/%s" alt="%s" loading="lazy" width="1280">'
            '<figcaption>Captura de la consola con datos de ejemplo.</figcaption></figure>'
            '</div></section>'
            % (" invertida" if invertida else "", icono(icono_n, 16), e(rotulo), e(titulo), e(texto), lista,
               imagen, e(alt)))


def pagina_inicio():
    """La pagina publica: que hace la plataforma, mostrada con la consola real."""
    e = html.escape
    pasos = "".join('<li><code>%s</code><b>%s</b><span>%s</span></li>' % (e(c), e(t), e(x))
                    for c, t, x in SECUENCIA_INICIO)
    funciones = (
        _bloque_funcion("Despliegues", "rama", "Cada commit de su rama, en producción.",
                        "Conecte su repositorio público de GitHub. La plataforma detecta los commits nuevos, "
                        "construye la imagen y la despliega. Si algo sale mal, vuelve a la versión anterior.",
                        ["Historial con el commit, la rama, la duración y el resultado.",
                         "Redesplegar al instante, sin esperar a la próxima revisión.",
                         "Revertir a cualquier versión que estuvo activa."],
                        "consola-despliegues.jpg", "Pantalla de despliegues de la consola")
        + _bloque_funcion("Registros", "registros", "Lo que pasa en su aplicación, mientras pasa.",
                          "La salida de sus pods y del Ingress en vivo, con búsqueda y los códigos de estado "
                          "resaltados. Para comprobar que su despliegue funcionó.",
                          ["Seguimiento en vivo, con pausa sin perder líneas.",
                           "Un selector por réplica y la vista del tráfico de entrada.",
                           "Copiar y descargar lo que está en pantalla."],
                          "consola-registros.jpg", "Pantalla de registros de la consola", invertida=True)
        + _bloque_funcion("Monitorización", "pulso", "Su consumo frente a su plan.",
                          "CPU, memoria y peticiones por minuto de la última hora, medidos solo en su espacio, "
                          "junto a los topes de su plan.",
                          ["Gráficos de 60 minutos que se actualizan cada minuto.",
                           "Barras de consumo con aviso al acercarse al tope.",
                           "Facturación mensual con el desglose de cada mes."],
                          "consola-monitorizacion.jpg", "Pantalla de monitorización de la consola"))
    return """<!DOCTYPE html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="light">
<meta name="description" content="Conecte su repositorio de GitHub y la plataforma construye y despliega cada commit en Kubernetes, con dominio y HTTPS.">
%(fuentes)s<link rel="stylesheet" href="https://api.fontshare.com/v2/css?f[]=satoshi@500&display=swap">
<title>PaaS | Cada commit de su repositorio, en producción</title><style>%(css)s</style></head><body>
<div class="inicio">
<header class="nav-inicio"><div class="envoltura">
  <a class="marca" href="/">PaaS</a>
  <nav aria-label="Principal">
    <a href="#producto">Producto</a><a href="#flujo">Cómo despliega</a><a href="#planes">Planes</a>
    <a class="btn btn-primario" href="/entrar">Iniciar sesión</a>
  </nav>
</div></header>

<main>
<section class="heroe"><div class="envoltura">
  <h1>Del git push a producción.</h1>
  <p class="lema">Conecte su repositorio y la plataforma construye, despliega y protege su aplicación en
     Kubernetes, con dominio, HTTPS y los registros a la vista.</p>
  <div class="ctas">
    <a class="btn btn-primario" href="/entrar">Iniciar sesión en la consola</a>
    <a class="btn btn-linea" href="#producto">Ver la consola</a>
  </div>
  <figure class="captura" style="margin-bottom:0">
    <div class="captura-barra" aria-hidden="true"><i></i><i></i><i></i><span>%(base)s / proyectos / tienda-siman / despliegues</span></div>
    <img src="/estatico/consola-despliegues.jpg" alt="Consola de la plataforma: historial de despliegues de un proyecto con la franja para redesplegar"
         width="1280" height="580">
  </figure>
</div></section>
<div class="pila">Construida sobre <b>Kubernetes</b>, <b>Helm</b>, <b>cert-manager</b>, <b>Prometheus</b> y <b>GitHub</b>.</div>

<div id="producto">%(funciones)s</div>

<section class="secuencia-seccion" id="flujo"><div class="envoltura">
  <h2>Qué pasa después de un git push</h2>
  <p class="intro">El servicio de despliegue ejecuta esta secuencia cada vez que su rama avanza.</p>
  <ol class="secuencia">%(pasos)s</ol>
</div></section>

<section class="infra">
  <img src="/estatico/laboratorio.jpg" srcset="/estatico/laboratorio-960.jpg 960w, /estatico/laboratorio.jpg 1344w"
       sizes="100vw" alt="Imagen ilustrativa de un rack de servidores en una sala con luz natural" loading="lazy">
  <div class="infra-tarjeta">
    <h2>Su propio espacio en el clúster.</h2>
    <p>Cada cliente tiene su namespace con cuota de recursos y políticas de red: lo que corre en uno no
       ve lo que corre en otro.</p>
    <small>Imagen ilustrativa.</small>
  </div>
</section>

<section class="planes-seccion" id="planes"><div class="envoltura">
  <div>
    <h2>Planes</h2>
    <p>Los topes protegen a los demás clientes del clúster. Se aplican en la consola y otra vez al
       desplegar. Las cuentas las crea el administrador de la plataforma.</p>
  </div>
  <div class="tabla-envoltura planes-tabla"><table class="tabla">
    <thead><tr><th>Tope</th><th>Básico</th><th>Profesional</th></tr></thead>
    <tbody>
      <tr><td>Réplicas con escalado automático</td><td>3</td><td>5</td></tr>
      <tr><td>Peticiones por minuto</td><td>300</td><td>600</td></tr>
      <tr><td>Conexiones simultáneas</td><td>10</td><td>20</td></tr>
      <tr><td>Dominio propio y HTTPS</td><td>Incluido</td><td>Incluido</td></tr>
      <tr><td>Despliegue desde GitHub, Dockerfile o imagen</td><td>Incluido</td><td>Incluido</td></tr>
    </tbody>
  </table></div>
</div></section>

<section class="cierre"><div class="envoltura">
  <h2>Su próximo commit, en producción.</h2>
  <p>Entre a la consola y conecte su repositorio.</p>
  <div class="ctas"><a class="btn btn-primario" href="/entrar">Iniciar sesión en la consola</a></div>
</div></section>
</main>

<footer class="pie-inicio"><div class="envoltura">
  <span>PaaS multiinquilino sobre Kubernetes</span><span>Laboratorio universitario</span>
</div></footer>
</div>
</body></html>""" % {"css": CSS + CSS_INICIO, "fuentes": FUENTES, "pasos": pasos,
                     "funciones": funciones, "base": e(DOMINIO_BASE)}


# ============================================================ consola
# Las secciones nuevas viven en modulos propios junto a este archivo. Si un
# servidor no los tiene, su pantalla muestra un estado de error honesto.
try:
    import consola_registros
except Exception as _err:                      # ImportError o un modulo a medio instalar
    print("AVISO: registros no disponibles (%s)" % _err, flush=True)
    consola_registros = None
try:
    import consola_metricas
except Exception as _err:
    print("AVISO: monitorizacion no disponible (%s)" % _err, flush=True)
    consola_metricas = None
try:
    import consola_facturacion
except Exception as _err:
    print("AVISO: facturacion no disponible (%s)" % _err, flush=True)
    consola_facturacion = None
try:
    import consola_bases
except Exception as _err:
    print("AVISO: bases de datos no disponibles (%s)" % _err, flush=True)
    consola_bases = None
NOMBRE_BASE = re.compile(r"^[a-z][a-z0-9-]{1,20}[a-z0-9]$")
try:
    import consola_admin
except Exception as _err:
    print("AVISO: administracion no disponible (%s)" % _err, flush=True)
    consola_admin = None
PERIODO = re.compile(r"^\d{4}-\d{2}$")


def _importar(nombre, seccion):
    try:
        return __import__(nombre)
    except Exception as err:
        print("AVISO: %s no disponible (%s)" % (seccion, err), flush=True)
        return None


consola_previas = _importar("consola_previas", "vistas previas")
consola_terminal = _importar("consola_terminal", "consola web")
consola_alertas = _importar("consola_alertas", "alertas")
consola_tareas = _importar("consola_tareas", "tareas programadas")
consola_deteccion = _importar("consola_deteccion", "deteccion de lenguaje")
consola_llaves = _importar("consola_llaves", "llaves de despliegue")
consola_catalogo = _importar("consola_catalogo", "catalogo de aplicaciones")
ID_CATALOGO = re.compile(r"^[a-z][a-z0-9-]{1,40}$")
NUMERO_PR = re.compile(r"^[1-9][0-9]{0,6}$")
NOMBRE_TAREA = re.compile(r"^[a-z][a-z0-9-]{1,30}[a-z0-9]$")

# Navegacion del proyecto (columna derecha), en el orden de la consola de referencia.
NAV_PROYECTO = [
    ("", "Resumen", "resumen"),
    ("servicios", "Servicios", "capas"),
    ("catalogo", "Catálogo", "carpeta"),
    ("bases", "Bases de datos", "base"),
    ("dominios", "Dominios y rutas", "dominios"),
    ("despliegues", "Despliegues", "despliegue"),
    ("previas", "Vistas previas", "previa"),
    ("monitorizacion", "Monitorización", "pulso"),
    ("alertas", "Alertas", "campana"),
    ("origen", "Origen y desencadenadores", "rama"),
    ("registros", "Registros", "registros"),
    ("consola", "Consola", "terminal"),
    ("tareas", "Tareas", "reloj"),
    ("facturacion", "Facturación", "factura"),
    ("ajustes", "Ajustes", "general"),
]
SUB_AJUSTES = [("ajustes", "General"), ("ajustes/variables", "Variables de entorno"),
               ("ajustes/limites", "Red y límites"), ("ajustes/alertas", "Alertas"),
               ("ajustes/previas", "Vistas previas"), ("ajustes/miembros", "Miembros"),
               ("ajustes/yaml", "Archivo YAML")]
# Formulario (POST /guardar/<seccion>) -> pantalla canonica dentro del proyecto.
RUTA_FORMULARIO = {"despliegue": "ajustes", "imagen": "origen", "dominios": "dominios",
                   "variables": "ajustes/variables", "limites": "ajustes/limites",
                   "configuracion": "ajustes/yaml"}
IDS_AJUSTES = list(RUTA_FORMULARIO)
# Rutas de la version anterior de la consola: 301 a la nueva.
RUTAS_VIEJAS = {"/despliegue": "ajustes", "/imagen": "origen", "/despliegues": "despliegues",
                "/metricas": "monitorizacion", "/dominios": "dominios", "/variables": "ajustes/variables",
                "/limites": "ajustes/limites", "/configuracion": "ajustes/yaml"}
FILTROS_HISTORIAL = [("todos", "Todos", None), ("correctos", "Correctos", "ok"),
                     ("fallidos", "Fallidos", "error"), ("compilando", "Compilando", "en_curso"),
                     ("esperando", "Esperando", "esperando"),
                     ("cancelados", "Cancelados", "cancelado")]
ESTADOS = {"ok": ("ok", "Desplegado"), "error": ("fallo", "Falló"),
           "en_curso": ("curso", "Compilando"), "cancelado": ("neutro", "Cancelado"),
           "esperando": ("curso", "Esperando aprobación")}
ID_ENTRADA = re.compile(r"^[0-9]{14,26}$")


def subdominio(d):
    """El subdominio que la plataforma asigna a partir del nombre de la aplicacion."""
    return "%s.%s" % (slug_de(d), DOMINIO_BASE)


def slug_de(d):
    """La misma etiqueta DNS que el chart y el watcher: es el nombre del proyecto en la URL."""
    return re.sub(r"[^a-z0-9\-]", "", str(d.get("appName", "app")).lower()) or "app"


def base_de(d):
    return "/proyectos/" + slug_de(d)


def url_publica(d):
    return "%s://%s" % ("https" if d.get("tls") else "http", subdominio(d))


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


def reversion_pendiente(perfil):
    return os.path.exists(os.path.join(os.path.dirname(perfil["archivo"]), "revertir.json"))


def _fecha(iso):
    try:
        return datetime.datetime.fromisoformat(iso).strftime("%d/%m/%Y %H:%M")
    except Exception:
        return "Sin fecha"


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
    return "hace %d d" % (s // 86400)


def _duracion(x):
    try:
        s = int(x.get("duracion"))
    except (TypeError, ValueError):
        return ""
    return "%dm %02ds" % (s // 60, s % 60) if s >= 60 else "%ds" % s


def estado_de(entrada, es_activo=False):
    return ESTADOS.get(entrada.get("estado"), ("neutro", "Sin estado"))


def indice_activo(historial):
    """La entrada activa es el despliegue correcto mas reciente."""
    return next((i for i, x in enumerate(historial) if x.get("estado") == "ok"), None)


def _revision(x):
    r = str(x.get("revision") or "")
    return int(r) if r.isdigit() else None


def es_revertible(historial, i):
    """Una entrada anterior que estuvo activa: correcta, con revision de Helm y no la activa."""
    activo = indice_activo(historial)
    x = historial[i]
    if activo is None or i == activo or x.get("estado") != "ok" or _revision(x) is None:
        return False
    return _revision(x) != _revision(historial[activo])


def estado_servicio(historial, pendiente=False):
    if pendiente:
        return "curso", "En cola"
    if historial and historial[0].get("estado") == "en_curso":
        return "curso", "Desplegando"
    if indice_activo(historial) is not None:
        return "ok", "En vivo"
    if historial and historial[0].get("estado") == "error":
        return "fallo", "Falló"
    return "neutro", "Sin desplegar"


def _origen(perfil, d):
    """Como obtiene la plataforma la imagen: repositorio, Dockerfile o imagen publicada."""
    if es_modo_git(d):
        actual, _ = leer_conexiones(perfil)
        if actual and normalizar_url_github(actual.get("url")):
            rama = actual.get("rama") or next((x.get("rama") for x in leer_historial(perfil)
                                               if x.get("rama")), "") or "predeterminada"
            return {"modo": "github", "texto": _slug(actual["url"]), "url": actual["url"], "rama": rama,
                    "auto": actual.get("auto", True) is not False}
    if str(d.get("repository", "")).startswith("paas/"):
        return {"modo": "dockerfile", "texto": "Dockerfile enviado", "url": "", "rama": "", "auto": False}
    return {"modo": "imagen", "texto": "%s:%s" % (d["repository"], d["tag"]), "url": "", "rama": "",
            "auto": False}


def _slug(url):
    return str(url)[len("https://github.com/"):]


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


def _recursos(modulo):
    """CSS y JS de un modulo opcional para la cascara, o nada si no esta."""
    return {"css": modulo.CSS, "js": modulo.JS} if modulo is not None else {}


def _no_disponible(nombre):
    return ('<div class="aviso-error" role="alert"><b>Esta sección no está disponible en este servidor.</b>'
            'Falta el componente de %s. Avise al administrador de la plataforma.</div>' % html.escape(nombre))


# ------------------------------------------------------------ cascara
def _nav(items, base, actual):
    filas = []
    for ruta, texto, ico in items:
        destino = base + ("/" + ruta if ruta else "")
        filas.append('<a href="%s"%s>%s<span>%s</span></a>'
                     % (destino, ' aria-current="page"' if ruta == actual else "", icono(ico), texto))
    return '<nav class="nav" aria-label="Proyecto">%s</nav>' % "".join(filas)


def _entorno(perfil, d):
    e = html.escape
    o = _origen(perfil, d)
    rama = o["rama"] or ("sin rama" if o["modo"] != "github" else "predeterminada")
    return """<details class="entorno">
  <summary aria-label="Entorno: Producción, rama %(rama)s">Producción <span class="mono">%(i_rama)s%(rama)s</span>%(i_abajo)s</summary>
  <div class="menu">
    <p class="titulo-menu">Entorno</p>
    <div class="opcion-menu"><b>Producción</b><span class="chip">%(i_rama)s%(rama)s</span></div>
    <p class="titulo-menu">Es el único entorno de su plan.</p>
    <hr>
    <a class="enlace-menu" href="%(base)s/origen">%(i_rama)s Cambiar la rama en Origen</a>
    <a class="enlace-menu" href="%(url)s" target="_blank" rel="noopener">%(i_externo)s Abrir %(sub)s</a>
  </div>
</details>""" % {"rama": e(rama), "base": perfil["base"], "url": e(url_publica(d)), "sub": e(subdominio(d)),
                 "i_rama": icono("rama", 13), "i_abajo": icono("abajo", 16), "i_externo": icono("externo", 14)}


def _tarjeta_proyecto(perfil, d):
    e = html.escape
    historial = leer_historial(perfil)
    clase, texto = estado_servicio(historial, redespliegue_pendiente(perfil))
    return """<div class="tarjeta tp" aria-label="Proyecto">
  <div class="tp-cab"><a class="tp-nombre" href="%(url)s" target="_blank" rel="noopener">%(app)s %(i_externo)s</a>
    <span class="insignia %(clase)s">%(texto)s</span></div>
  <div class="tp-fila"><span>Producción</span>
    <a href="%(url)s" target="_blank" rel="noopener">%(sub)s %(i_externo)s</a></div>
</div>""" % {"clase": clase, "texto": e(texto), "app": e(str(d["appName"])), "url": e(url_publica(d)),
             "sub": e(subdominio(d)), "i_externo": icono("externo", 13)}


def _cascara(perfil, d, clave, titulo, cuerpo, aviso="", formulario=None, refrescar=False,
             css="", js="", proyecto=True):
    """
    Pagina completa de la consola. clave es la entrada de la navegacion del
    proyecto que queda marcada; proyecto=False para la lista de proyectos.
    """
    e = html.escape
    base = perfil["base"]
    if proyecto:
        migas = ('<li><a href="/proyectos">Panel</a></li><li><a href="%s">%s</a></li>'
                 '<li><span aria-current="page">%s</span></li>' % (base, e(perfil["nombre"]), e(titulo)))
        visibles = [x for x in NAV_PROYECTO if puede(perfil, capacidad_de(x[0]))]
        lado = ('<aside class="lado" aria-label="Proyecto">%s<div class="tarjeta nav-proyecto">%s</div></aside>'
                % (_tarjeta_proyecto(perfil, d), _nav(visibles, base, clave)))
        derecha = _entorno(perfil, d)
    else:
        migas = '<li><a href="/proyectos">Panel</a></li><li><span aria-current="page">%s</span></li>' % e(titulo)
        lado, derecha = "", ""
    aviso_cliente = ('<div class="errores" id="aviso-cliente" role="alert" hidden><p><b></b></p>'
                     '<span>Corrija los campos marcados antes de guardar.</span></div>') if formulario else ""
    return """<!DOCTYPE html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="light">%(refresco)s
%(fuentes)s
<title>%(titulo)s · %(app)s | PaaS</title><style>%(css)s</style></head><body>
<a class="saltar" href="#contenido">Saltar al contenido</a>
<div class="app%(plegada)s">
  <aside class="lateral" id="lateral" aria-label="Navegación principal"><div class="lateral-in">
    <div class="lat-cab">
      <a class="marca" href="/proyectos" title="Proyectos">PaaS <small>Consola</small></a>
      <button class="plegar" type="button" id="plegar" aria-controls="lateral" aria-expanded="%(expandida)s"
              aria-label="%(rotulo_plegar)s" title="%(rotulo_plegar)s">%(i_plegar)s</button>
    </div>
    <p class="grupo-nav">Principal</p>
    <nav class="nav" aria-label="Principal">
      <a href="/proyectos"%(actual_proyectos)s title="Proyectos">%(i_carpeta)s<span>Proyectos</span><span class="num">1</span></a>
    </nav>
    <div class="cuenta">
      <p class="grupo-nav" style="padding-left:4px">Cuenta</p>
      <div class="cuenta-fila" title="%(persona)s · %(rol)s"><span class="inicial" aria-hidden="true">%(inicial)s</span>
        <div><b>%(persona)s</b><span>%(rol)s · %(ns)s</span></div></div>
      <a class="salir" href="/salir" title="Cerrar sesión">%(i_salir)s<span>Cerrar sesión</span></a>
    </div>
  </div></aside>
  <div class="principal">
    <header class="encabezado">
      <div><nav class="migas" aria-label="Ruta"><ol>%(migas)s</ol></nav><h1>%(titulo)s</h1></div>
      <div class="cab-der"><span class="cambios" id="cambios"><i></i>Cambios sin guardar</span>%(derecha)s</div>
    </header>
    <div class="cuerpo%(sin_lado)s">
      <main class="contenido" id="contenido" tabindex="-1">%(aviso)s%(aviso_cliente)s%(cuerpo)s</main>
      %(lado)s
    </div>
  </div>
</div>
<script>%(js)s</script></body></html>""" % {
        "css": CSS + css, "js": JS_COMUN + JS_MENUS + JS_LATERAL + JS + js, "fuentes": FUENTES,
        "plegada": " plegada" if perfil.get("lateral_plegada") else "",
        "expandida": "false" if perfil.get("lateral_plegada") else "true",
        "rotulo_plegar": "Desplegar la barra lateral" if perfil.get("lateral_plegada") else "Plegar la barra lateral",
        "i_plegar": icono("plegar", 16),
        "refresco": '\n<meta http-equiv="refresh" content="5">' if refrescar else "",
        "titulo": e(titulo), "app": e(str(d["appName"])), "cliente": e(perfil["nombre"]),
        "ns": e(perfil["namespace"]), "inicial": e((perfil.get("nombre_usuario") or perfil["nombre"] or "?")[:1].upper()),
        "persona": e(perfil.get("nombre_usuario") or perfil["nombre"]),
        "rol": e(ROLES.get(perfil.get("rol"), "Propietario")),
        "migas": migas, "derecha": derecha, "lado": lado, "sin_lado": "" if proyecto else " sin-lado",
        "aviso": aviso, "aviso_cliente": aviso_cliente, "cuerpo": cuerpo,
        "actual_proyectos": "" if proyecto else ' aria-current="page"',
        "i_carpeta": icono("carpeta"), "i_salir": icono("salir", 16),
    }


def _boton_guardar(seccion):
    texto = "Guardar y desplegar"
    return ('<button class="btn btn-primario" type="submit" form="f-%s" data-texto="%s">'
            '<span class="giro"></span><span class="txt">%s</span></button>' % (seccion, texto, texto))


def _acciones(seccion):
    return ('<div class="acciones"><span>Los cambios se aplican al guardar.</span>%s</div>'
            % _boton_guardar(seccion))


def _abrir_form(perfil, seccion, extra=""):
    """Etiqueta <form> de un ajuste: envia a /guardar/<seccion>, vive en su ruta canonica."""
    return ('<form method="post" action="/guardar/%s" id="f-%s" data-ruta="%s/%s" novalidate%s>'
            '<input type="hidden" name="csrf" value="%s">'
            % (seccion, seccion, perfil["base"], RUTA_FORMULARIO[seccion], extra, html.escape(perfil["csrf"])))


# ------------------------------------------------------------ piezas de las vistas
def _franja(perfil, d):
    """Desplegar los ultimos cambios: el watcher lo atiende en la siguiente vuelta (segundos)."""
    e = html.escape
    o = _origen(perfil, d)
    if o["modo"] == "github":
        texto = ("Trae el último commit de %s y vuelve a construir la imagen. No hace falta esperar "
                 "a la revisión de cada minuto." % o["rama"])
    elif o["modo"] == "dockerfile":
        texto = "Vuelve a aplicar la imagen construida desde su último Dockerfile y la configuración actual."
    else:
        texto = "Vuelve a descargar la imagen %s y aplica la configuración actual." % o["texto"]
    pendiente = redespliegue_pendiente(perfil)
    if not puede(perfil, "modificar"):
        return ('<section class="tarjeta franja" aria-label="Desplegar"><div class="ico">%s</div>'
                '<div class="texto-franja"><b>Desplegar los últimos cambios</b><p>%s Su rol de observador '
                'no permite redesplegar.</p></div></section>' % (icono("redesplegar"), e(texto)))
    boton = ('<button class="btn btn-linea" type="button" disabled>En cola</button>' if pendiente else
             '<form method="post" action="/redesplegar"><input type="hidden" name="csrf" value="%s">'
             '<button class="btn btn-primario" type="submit">Redesplegar proyecto</button></form>'
             % e(perfil["csrf"]))
    return ('<section class="tarjeta franja" aria-label="Desplegar"><div class="ico">%s</div>'
            '<div class="texto-franja"><b>Desplegar los últimos cambios</b><p>%s</p></div>%s</section>'
            % (icono("redesplegar"), e(texto), boton))


def capacidad_de(sub):
    """Que capacidad hace falta para ver cada pantalla del proyecto."""
    if sub == "facturacion" or sub.startswith("facturacion/"):
        return "facturacion"
    if sub == "ajustes/miembros":
        return "miembros"
    if sub in ("consola", "consola/ws"):
        return "consola"            # abrir una terminal es una accion, no una consulta
    return "ver"


def _fecha_corta(valor):
    try:
        if isinstance(valor, (int, float)):
            return datetime.datetime.fromtimestamp(valor).strftime("%d/%m/%Y %H:%M")
        return datetime.datetime.fromisoformat(str(valor)).strftime("%d/%m/%Y")
    except (ValueError, OSError, OverflowError):
        return ""


def vista_miembros(perfil, d, nuevo=None):
    e = html.escape
    base = perfil["base"]
    csrf = e(perfil["csrf"])
    opciones = lambda actual: "".join('<option value="%s"%s>%s</option>' % (r, " selected" if r == actual else "", t)
                                      for r, t in ROLES.items())
    filas = []
    for m in miembros_de(perfil["proyecto"]):
        yo = m["usuario"] == perfil["usuario"]
        quitar = "" if m["usuario"] == perfil["proyecto"] else (
            '<details class="confirmar"><summary class="btn btn-linea btn-chico">Quitar</summary>'
            '<form method="post" action="%s/ajustes/miembros/%s/quitar"><input type="hidden" name="csrf" value="%s">'
            '<label class="campo"><span class="etiqueta">Escriba <code>%s</code> para confirmar</span>'
            '<input type="text" name="confirmar" autocomplete="off" spellcheck="false"></label>'
            '<button class="btn btn-peligro btn-chico" type="submit">Quitar del proyecto</button></form></details>'
            % (base, e(m["usuario"]), csrf, e(m["usuario"])))
        filas.append(
            '<tr><td><b>%s</b>%s<br><span class="suave">%s</span></td>'
            '<td><form class="en-linea" method="post" action="%s/ajustes/miembros/%s/rol">'
            '<input type="hidden" name="csrf" value="%s"><label class="saltar" for="rol-%s">Rol de %s</label>'
            '<select id="rol-%s" name="rol">%s</select>'
            '<button class="btn btn-linea btn-chico" type="submit">Cambiar</button></form></td>'
            '<td>%s</td><td>%s</td><td>%s</td></tr>'
            % (e(m["usuario"]), " (usted)" if yo else "", e(m["nombre"]), base, e(m["usuario"]), csrf,
               e(m["usuario"]), e(m["usuario"]), e(m["usuario"]), opciones(m["rol"]),
               e(_fecha_corta(m["desde"])), e(m["invitado_por"] or "cuenta original"), quitar))
    equipo = leer_equipo(perfil["proyecto"])
    pendientes = sorted(_vigentes(equipo["invitaciones"]).items(), key=lambda x: -float(x[1].get("creada", 0)))
    if pendientes:
        inv = "".join(
            '<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td><form method="post" '
            'action="%s/ajustes/miembros/invitaciones/%s/revocar"><input type="hidden" name="csrf" value="%s">'
            '<button class="btn btn-linea btn-chico" type="submit">Revocar</button></form></td></tr>'
            % (e(i.get("correo") or "solo enlace"), e(ROLES.get(i.get("rol"), "")), e(i.get("creada_por", "")),
               e(_fecha_corta(i.get("caduca"))), base, h, csrf)
            for h, i in pendientes)
        inv = ('<div class="tabla-envoltura"><table class="tabla"><thead><tr><th>Para</th><th>Rol</th>'
               '<th>Creada por</th><th>Caduca</th><th></th></tr></thead><tbody>%s</tbody></table></div>' % inv)
    else:
        inv = '<div class="vacio"><b>No hay invitaciones pendientes</b></div>'
    bloque_nuevo = ""
    if nuevo:
        correo = ("Enviamos el enlace a %s." % e(nuevo["correo"]) if nuevo["enviado"] else
                  "El envío por correo está desactivado en este servidor: copie el enlace y compártalo usted."
                  if nuevo["correo"] or not os.environ.get("PAAS_SMTP_HOST") else "")
        bloque_nuevo = ('<div class="exito" role="status"><b>Invitación creada como %s.</b> %s Este enlace se '
                        'muestra una sola vez, caduca en %d días y sirve para una cuenta.'
                        '<div class="copiar-enlace"><input type="text" readonly value="%s" aria-label="Enlace de invitación" '
                        'onfocus="this.select()"></div></div>'
                        % (e(ROLES.get(nuevo["rol"], "")), correo, CADUCIDAD_INVITACION // 86400, e(nuevo["enlace"])))
    smtp = ("" if os.environ.get("PAAS_SMTP_HOST") else
            '<p class="nota">El envío por correo está preparado pero desactivado: este servidor no tiene un servidor '
            'de correo configurado. La invitación igual genera un enlace para copiar.</p>')
    return """%(nuevo)s
<section class="tarjeta">
  <h2>Miembros del proyecto</h2>
  <p class="ayuda">Propietario: todo, incluida la facturación y los miembros. Desarrollador: despliega, ve
     registros y edita la configuración, sin facturación ni miembros. Observador: solo consulta.</p>
  <div class="tabla-envoltura"><table class="tabla">
    <thead><tr><th>Usuario</th><th>Rol</th><th>Desde</th><th>Invitado por</th><th></th></tr></thead>
    <tbody>%(filas)s</tbody></table></div>
</section>
<section class="tarjeta">
  <h2>Invitar a alguien</h2>
  <form method="post" action="%(base)s/ajustes/miembros/invitar">
    <input type="hidden" name="csrf" value="%(csrf)s">
    <div class="rejilla">
      <label class="campo"><span class="etiqueta">Correo (opcional)</span>
        <input type="email" name="correo" autocomplete="off" spellcheck="false" placeholder="persona@ejemplo.com">
        <span class="pista">Sin correo, la invitación es solo un enlace para copiar.</span></label>
      <label class="campo"><span class="etiqueta">Rol</span>
        <select name="rol">%(roles)s</select></label>
    </div>
    %(smtp)s
    <button class="btn btn-primario" type="submit">Crear invitación</button>
  </form>
</section>
<section class="tarjeta">
  <h2>Invitaciones pendientes</h2>
  %(inv)s
</section>""" % {"nuevo": bloque_nuevo, "filas": "".join(filas), "base": base, "csrf": csrf,
                  "roles": opciones("desarrollador"), "smtp": smtp, "inv": inv}


def pagina_invitacion(proyecto_nombre, inv, errores=None, previo=None):
    """Aceptar una invitacion: crea la cuenta del invitado en ese proyecto."""
    e = html.escape
    previo = previo or {}
    if not inv:
        cuerpo = ('<h1>Invitación no válida</h1><p class="sub">El enlace no existe, ya se usó o caducó. '
                  'Pida una nueva invitación a un propietario del proyecto.</p>'
                  '%s<p class="acceso-pie"><a href="/">Volver al inicio</a></p>'
                  % "".join('<div class="aviso" role="alert">%s</div>' % e(x) for x in (errores or [])))
    else:
        avisos = "".join('<div class="aviso" role="alert">%s</div>' % e(x) for x in (errores or []))
        cuerpo = """<h1>Únase a %(proyecto)s</h1>
<p class="sub">Lo invitaron como <b>%(rol)s</b>. Cree su cuenta para entrar a la consola de este proyecto.</p>
%(avisos)s
<form method="post" novalidate>
  <div class="acceso-campos">
    <div class="campo"><label class="etiqueta" for="usuario">Usuario</label>
      <input type="text" id="usuario" name="usuario" value="%(usuario)s" autocomplete="username" autocapitalize="off" spellcheck="false" required></div>
    <div class="campo"><label class="etiqueta" for="nombre">Nombre</label>
      <input type="text" id="nombre" name="nombre" value="%(nombre)s" autocomplete="name"></div>
    <div class="campo"><label class="etiqueta" for="clave">Contraseña</label>
      <input type="password" id="clave" name="contrasena" autocomplete="new-password" required minlength="8"></div>
    <div class="campo"><label class="etiqueta" for="clave2">Repita la contraseña</label>
      <input type="password" id="clave2" name="contrasena2" autocomplete="new-password" required minlength="8"></div>
  </div>
  <button class="btn btn-primario" type="submit">Crear cuenta y entrar</button>
</form>""" % {"proyecto": e(proyecto_nombre), "rol": e(ROLES.get(inv.get("rol"), "")), "avisos": avisos,
             "usuario": e(previo.get("usuario", "")), "nombre": e(previo.get("nombre", ""))}
    return """<!DOCTYPE html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="light">%(fuentes)s
<title>Invitación | PaaS</title><style>%(css)s</style></head><body>
<main class="acceso" style="grid-template-columns:1fr">
  <section class="acceso-form"><a class="marca" href="/">PaaS</a>
    <div class="acceso-centro"><div class="acceso-caja">%(cuerpo)s</div></div>
  </section>
</main></body></html>""" % {"fuentes": FUENTES, "css": CSS, "cuerpo": cuerpo}


def _fila_despliegue(perfil, d, historial, i):
    e = html.escape
    x = historial[i]
    activo = indice_activo(historial)
    clase, texto = estado_de(x)
    rev = _revision(x)
    base = perfil["base"]
    enlace = "%s/despliegues/%s" % (base, e(str(x.get("id", ""))))
    l1 = ['<a class="nombre" href="%s">%s</a>' % (enlace, e(str(x.get("app") or d["appName"])))]
    if rev is not None:
        l1.append('<span class="version">v%d</span>' % rev)
    l1.append('<span class="insignia %s">%s</span>' % (clase, e(texto)))
    if i == activo:
        l1.append('<span class="marca-activo">%s Activo</span>' % icono("check", 13))
    if x.get("tipo") == "reversion":
        msj = "Reversión v%s a v%s" % (x.get("desde") or "?", x.get("hacia") or "?")
    else:
        msj = x.get("mensaje") or x.get("origen") or "Despliegue"
    l2 = ['<span class="msj" title="%s">%s</span>' % (e(str(msj)), e(str(msj))[:200])]
    if x.get("inicio"):
        l2.append('<span class="dato"><time datetime="%s">%s</time></span>'
                  % (e(str(x["inicio"])), e(_hace(x["inicio"]))))
    if x.get("estado") != "en_curso" and _duracion(x):
        l2.append('<span class="dato">%s %s</span>' % (icono("reloj", 13), _duracion(x)))
    if x.get("rama"):
        l2.append('<span class="dato">%s %s</span>' % (icono("rama", 13), e(str(x["rama"]))))
    if x.get("usuario"):
        l2.append('<span class="dato">por %s</span>' % e(str(x["usuario"])[:64]))
    motivo = ('<div class="desp-motivo">%s</div>' % e(str(x["motivo"]))) if x.get("motivo") else ""
    if x.get("nota"):
        motivo += '<div class="desp-nota">%s</div>' % e(str(x["nota"])[:200])
    der = ['<span class="sha" title="Commit">%s</span>' % e(str(x["commit"]))] if x.get("commit") else []
    if es_revertible(historial, i) and puede(perfil, "modificar"):
        der.append('<a class="btn btn-linea btn-chico" href="%s/revertir">%s Revertir</a>'
                   % (enlace, icono("revertir", 14)))
    return ('<div class="desp"><div><div class="desp-l1">%s</div><div class="desp-l2">%s</div>%s</div>'
            '<div class="desp-der">%s</div></div>' % ("".join(l1), "".join(l2), motivo, "".join(der)))


def _lista(perfil, d, historial, indices):
    if not indices:
        return ""
    return '<div class="historial">%s</div>' % "".join(
        _fila_despliegue(perfil, d, historial, i) for i in indices)


VACIO_DESPLIEGUES = ('<div class="historial"><div class="vacio"><b>Aún no hay despliegues registrados</b>'
                     'Cuando guarde un cambio o conecte un repositorio, el despliegue aparecerá aquí.</div></div>')


# ------------------------------------------------------------ vistas
def vista_proyectos(perfil, d):
    e = html.escape
    historial = leer_historial(perfil)
    clase, texto = estado_servicio(historial, redespliegue_pendiente(perfil))
    o = _origen(perfil, d)
    activo = indice_activo(historial)
    cuando = _hace(historial[activo].get("inicio", "")) if activo is not None else "sin despliegues"
    etiquetas = {"github": "GitHub", "dockerfile": "Dockerfile", "imagen": "Imagen publicada"}
    meta = ['<span class="chip">%s</span>' % etiquetas[o["modo"]]]
    if o["rama"]:
        meta.append('<span class="chip">%s %s</span>' % (icono("rama", 12), e(o["rama"])))
    meta.append('<span class="chip">%s</span>' % e(perfil["namespace"]))
    return """<p class="sub" style="margin:0;color:var(--suave)">1 proyecto</p>
<div class="proyectos">
  <a class="tarjeta proyecto-t" href="%(base)s">
    <div class="pt-cab"><b>%(app)s</b><span class="dom">%(sub)s</span></div>
    <div class="pt-meta">%(meta)s</div>
    <div class="pt-pie"><span class="insignia %(clase)s">%(texto)s</span>
      <span style="display:inline-flex;align-items:center;gap:6px">%(cuando)s %(i_flecha)s</span></div>
  </a>
</div>""" % {"base": perfil["base"], "app": e(str(d["appName"])), "sub": e(subdominio(d)),
             "meta": "".join(meta), "clase": clase, "texto": e(texto), "cuando": e(cuando),
             "i_flecha": icono("flecha", 16)}


def vista_resumen(perfil, d):
    e = html.escape
    historial = leer_historial(perfil)
    o = _origen(perfil, d)
    p = perfil["plan"]
    if d["autoscaling"]:
        rep = "%d a %d, automático al %d %% de CPU" % (d["minReplicas"], d["maxReplicas"], d["targetCPU"])
    else:
        rep = "%d fijas" % d["replicaCount"]
    if o["modo"] == "github":
        origen_filas = [("Repositorio", '<a href="%s" target="_blank" rel="noopener">%s</a>'
                         % (e(o["url"]), e(o["texto"]))),
                        ("Rama", '<span class="mono">%s</span>' % e(o["rama"])),
                        ("Despliegue automático", '<span class="insignia %s">%s</span>'
                         % (("ok", "Activo") if o["auto"] else ("neutro", "Inactivo"))),
                        ("Revisión de la rama", "cada minuto y al redesplegar")]
    else:
        origen_filas = [("Origen", "Dockerfile enviado" if o["modo"] == "dockerfile" else "Imagen publicada"),
                        ("Imagen", '<span class="mono">%s</span>' % e("%s:%s" % (d["repository"], d["tag"]))),
                        ("Despliegue automático", '<span class="insignia neutro">Inactivo</span>'),
                        ("Desencadenador", "al guardar cambios o redesplegar")]
    infra = [("Plataforma", "Kubernetes con Helm"),
             ("Namespace", '<span class="mono">%s</span>' % e(perfil["namespace"])),
             ("Réplicas", e(rep)),
             ("Puerto del contenedor", str(d["containerPort"])),
             ("Plan", "%d réplicas · %d peticiones/min · %d conexiones"
              % (p["maxReplicas"], p["maxRpm"], p["maxConexiones"]))]

    def defs(filas):
        return '<dl class="defs">%s</dl>' % "".join('<div><dt>%s</dt><dd>%s</dd></div>' % (k, v)
                                                    for k, v in filas)
    recientes = _lista(perfil, d, historial, list(range(min(3, len(historial))))) or VACIO_DESPLIEGUES
    return """%(franja)s
%(salud)s
<div class="dos-col">
  <section class="tarjeta"><div class="tarjeta-cab"><span class="ico">%(i_servidor)s</span><h2>Infraestructura</h2></div>%(infra)s</section>
  <section class="tarjeta"><div class="tarjeta-cab"><span class="ico">%(i_rama)s</span><h2>Origen y CI/CD</h2>
    <a class="der" href="%(base)s/origen">Cambiar</a></div>%(origen)s</section>
</div>
<div class="encabezado-bloque"><h2>Despliegues recientes</h2><a href="%(base)s/despliegues">Ver todos</a></div>
%(recientes)s""" % {"franja": _franja(perfil, d), "infra": defs(infra), "origen": defs(origen_filas),
                    "base": perfil["base"], "recientes": recientes, "salud": tarjeta_salud(perfil, d),
                    "i_servidor": icono("servidor"), "i_rama": icono("rama")}


def salud_actual(perfil, d):
    """(listas, total, error) de las replicas en ejecucion, segun el servicio de registros."""
    if consola_registros is None:
        return None, None, "No se pudo consultar el estado"
    try:
        lista, error = consola_registros.pods(perfil, d)
    except Exception:
        lista, error = None, "error"
    if error or lista is None:
        return None, None, "No se pudo consultar el estado"
    return sum(1 for x in lista if x.get("listo")), len(lista), None


def tarjeta_salud(perfil, d):
    e = html.escape
    listas, total, error = salud_actual(perfil, d)
    if error:
        clase, dato, nota = "neutro", error, "El servicio de registros no respondió."
    elif not total:
        clase, dato, nota = "neutro", "Sin réplicas en ejecución", "Aparecerán cuando termine un despliegue."
    else:
        clase = "ok" if listas == total else ("fallo" if listas == 0 else "curso")
        dato = "%d de %d réplicas responden" % (listas, total)
        nota = ("Todas pasan la comprobación." if listas == total else
                "Ninguna pasa la comprobación." if listas == 0 else
                "Algunas réplicas todavía no pasan la comprobación.")
    puerto = d.get("saludPuerto") or d["containerPort"]
    return ('<section class="tarjeta salud" aria-label="Salud"><div class="tarjeta-cab"><h2>Salud</h2>'
            '<span class="insignia %s">%s</span></div><p class="salud-dato">%s</p>'
            '<p class="ayuda">%s Se comprueba <span class="mono">%s</span> en el puerto %d. '
            '<a href="%s/ajustes">Cambiar</a></p></section>'
            % (clase, {"ok": "Saludable", "curso": "Degradado", "fallo": "Sin respuesta"}.get(clase, "Sin datos"),
               e(dato), e(nota), e(str(d.get("saludRuta") or "/")), puerto, perfil["base"]))


def vista_servicios(perfil, d):
    e = html.escape
    app = e(str(d["appName"]))
    rep = ("%d a %d (automático)" % (d["minReplicas"], d["maxReplicas"]) if d["autoscaling"]
           else "%d (fijas)" % d["replicaCount"])
    if consola_registros is None:
        pods_html = _no_disponible("registros, que también lista los pods")
    else:
        try:
            lista, error = consola_registros.pods(perfil, d)
        except Exception as err:
            lista, error = None, str(err)
        if error or lista is None:
            pods_html = ('<div class="aviso-error" role="alert"><b>No se pudo consultar los pods.</b>%s</div>'
                         % e(str(error or "El servicio de registros no respondió.")))
        elif not lista:
            pods_html = ('<div class="tabla-envoltura"><div class="vacio"><b>No hay pods en ejecución</b>'
                         'Si acaba de desplegar, recargue en unos segundos.</div></div>')
        else:
            filas = "".join(
                '<tr><td class="mono">%s</td><td><span class="insignia %s">%s</span></td><td>%s</td>'
                '<td>%d</td><td><a href="%s/registros?pod=%s">Ver registros</a></td></tr>'
                % (e(p["nombre"]), "ok" if p.get("listo") else "curso",
                   "Listo" if p.get("listo") else e(str(p.get("fase") or "Iniciando")),
                   e(_hace(str(p.get("inicio", "")).replace("Z", "")) or "sin dato"),
                   int(p.get("reinicios") or 0), perfil["base"], e(p["nombre"])) for p in lista)
            pods_html = ('<div class="tabla-envoltura"><table class="tabla"><thead><tr><th>Pod</th><th>Estado</th>'
                         '<th>Inicio</th><th>Reinicios</th><th></th></tr></thead><tbody>%s</tbody></table></div>'
                         % filas)
    return """<div class="dos-col">
  <section class="tarjeta"><div class="tarjeta-cab"><span class="ico">%(i_capas)s</span><h2>Deployment</h2></div>
    <dl class="defs"><div><dt>Nombre</dt><dd class="mono">%(app)s</dd></div>
      <div><dt>Réplicas</dt><dd>%(rep)s</dd></div>
      <div><dt>Imagen</dt><dd class="mono">%(imagen)s</dd></div>
      <div><dt>Puerto del contenedor</dt><dd>%(puerto)d</dd></div></dl></section>
  <section class="tarjeta"><div class="tarjeta-cab"><span class="ico">%(i_dominios)s</span><h2>Service e Ingress</h2></div>
    <dl class="defs"><div><dt>Service</dt><dd class="mono">%(app)s · ClusterIP · 80 a %(puerto)d</dd></div>
      <div><dt>Ingress</dt><dd class="mono">%(sub)s</dd></div>
      <div><dt>Límites</dt><dd>%(rpm)d peticiones/min · %(con)d conexiones</dd></div>
      <div><dt>TLS</dt><dd>%(tls)s</dd></div></dl></section>
</div>
<div class="encabezado-bloque"><h2>Pods</h2></div>
%(pods)s""" % {"app": app, "rep": e(rep), "imagen": e(_origen(perfil, d)["texto"] if es_modo_git(d)
                                                   else "%s:%s" % (d["repository"], d["tag"])),
               "puerto": d["containerPort"], "sub": e(subdominio(d)), "rpm": d["rpm"], "con": d["conexiones"],
               "tls": "Con certificado" if d.get("tls") else "Sin certificado", "pods": pods_html,
               "i_capas": icono("capas"), "i_dominios": icono("dominios")}


def _accesos_consola(perfil):
    """Rastro de las consolas abiertas en el contenedor: accion sensible, queda a la vista."""
    if consola_terminal is None:
        return ""
    try:
        accesos = consola_terminal.leer_accesos(perfil)[:10]
    except Exception:
        return ('<section class="tarjeta" style="margin-top:16px"><h2>Accesos a la consola</h2>'
                '<div class="aviso-error" role="alert">No se pudo leer el registro de accesos.</div></section>')
    e = html.escape
    if not accesos:
        filas = '<div class="vacio"><b>Nadie abrió todavía una consola en sus contenedores</b></div>'
    else:
        filas = "".join(
            '<div class="desp"><div><div class="desp-l1"><span class="nombre">Consola abierta en %s</span>'
            '<span class="insignia neutro">%s</span></div><div class="desp-l2"><span class="dato">%s</span>'
            '<span class="dato">%s</span><span class="dato">%s</span></div></div></div>'
            % (e(str(x.get("pod", ""))), e(str(x.get("shell", ""))), e(str(x.get("usuario") or perfil["usuario"])),
               e(_hace(x.get("inicio", ""))), e("duró %s s" % x["duracion"]) if x.get("duracion") is not None
               else "en curso")
            for x in accesos)
    return ('<section style="margin-top:24px"><h2 class="subtitulo">Accesos a la consola</h2>'
            '<p class="ayuda">Cada terminal abierta dentro de un contenedor queda registrada con el pod y la hora.</p>'
            '<div class="historial">%s</div></section>' % filas)


def vista_despliegues(perfil, d, consulta):
    e = html.escape
    historial = leer_historial(perfil)
    filtro = (consulta.get("estado", ["todos"])[0] or "todos").strip()
    if filtro not in [f[0] for f in FILTROS_HISTORIAL]:
        filtro = "todos"
    q = (consulta.get("q", [""])[0] or "").strip()[:80]
    estado_buscado = dict((f[0], f[2]) for f in FILTROS_HISTORIAL)[filtro]

    def coincide(x):
        if estado_buscado and x.get("estado") != estado_buscado:
            return False
        if not q:
            return True
        campos = [x.get(k) for k in ("mensaje", "commit", "imagen", "origen", "app", "rama", "revision")]
        return q.lower() in " ".join(str(c) for c in campos if c).lower()
    indices = [i for i, x in enumerate(historial) if coincide(x)]

    def enlace(f):
        destino = "%s/despliegues" % perfil["base"]
        params = [("estado", f)] if f != "todos" else []
        if q:
            params.append(("q", q))
        if params:
            destino += "?" + "&".join("%s=%s" % (k, quote(v)) for k, v in params)
        return destino
    segmentos = "".join('<a href="%s"%s>%s</a>' % (e(enlace(f)), ' aria-current="page"' if f == filtro else "", t)
                        for f, t, _ in FILTROS_HISTORIAL)
    if not historial:
        lista = VACIO_DESPLIEGUES
    elif not indices:
        lista = ('<div class="historial"><div class="vacio"><b>Ningún despliegue coincide</b>'
                 '<a href="%s/despliegues">Ver todos los despliegues</a></div></div>' % perfil["base"])
    else:
        lista = _lista(perfil, d, historial, indices)
    return """%(franja)s
<div class="filtros">
  <form class="buscador" method="get" action="%(base)s/despliegues" role="search">
    <span class="lupa">%(i_buscar)s</span>
    <label for="buscar-desp" class="saltar" style="position:absolute;left:-9999px">Buscar despliegues</label>
    <input type="search" id="buscar-desp" name="q" value="%(q)s" placeholder="Buscar por mensaje, SHA o imagen"
           autocomplete="off" spellcheck="false">%(oculto)s
    <button class="btn btn-linea" type="submit">Buscar</button>
  </form>
  <nav class="segmentos" aria-label="Filtrar por estado">%(segmentos)s</nav>
</div>
%(lista)s""" % {"franja": _franja(perfil, d), "base": perfil["base"], "q": e(q), "lista": lista,
                "segmentos": segmentos, "i_buscar": icono("buscar", 16),
                "oculto": ('<input type="hidden" name="estado" value="%s">' % e(filtro)) if filtro != "todos" else ""}


def _buscar_entrada(perfil, ident):
    historial = leer_historial(perfil)
    for i, x in enumerate(historial):
        if str(x.get("id", "")) == ident:
            return historial, i
    return historial, None


def vista_detalle(perfil, d, historial, i):
    e = html.escape
    x = historial[i]
    clase, texto = estado_de(x)
    filas = [("Estado", '<span class="insignia %s">%s</span>%s'
              % (clase, e(texto), ' <span class="marca-activo">%s Activo</span>' % icono("check", 13)
                 if i == indice_activo(historial) else ""))]
    if _revision(x) is not None:
        filas.append(("Versión", '<span class="mono">v%d</span>' % _revision(x)))
    if x.get("tipo") == "reversion":
        filas.append(("Reversión", "de v%s a v%s" % (e(str(x.get("desde") or "?")), e(str(x.get("hacia") or "?")))))
    filas.append(("Origen", e(str(x.get("origen") or ""))))
    for clave, rotulo in (("repositorio", "Repositorio"), ("rama", "Rama"), ("commit", "Commit"),
                          ("mensaje", "Mensaje"), ("imagen", "Imagen")):
        if x.get(clave):
            valor = e(str(x[clave]))
            filas.append((rotulo, '<span class="mono">%s</span>' % valor if clave in ("rama", "commit", "imagen")
                          else valor))
    filas.append(("Inicio", e(_fecha(x.get("inicio", "")))))
    if _duracion(x):
        filas.append(("Duración", _duracion(x)))
    motivo = ('<div class="aviso-error" role="alert"><b>%s</b></div>' % e(str(x["motivo"]))) if x.get("motivo") else ""
    detalle = ('<section class="tarjeta"><h2>Detalle</h2><p class="ayuda">Últimas líneas que devolvió el '
               'servicio de despliegue.</p><pre class="detalle-pre">%s</pre></section>'
               % e("\n".join(str(l) for l in x["detalle"]))) if x.get("detalle") else ""
    revertir = ('<a class="btn btn-linea" href="%s/despliegues/%s/revertir">%s Revertir a esta versión</a>'
                % (perfil["base"], e(str(x["id"])), icono("revertir", 16))) if es_revertible(historial, i) else ""
    return """%(motivo)s
<section class="tarjeta"><div class="tarjeta-cab"><h2>Despliegue</h2><span class="der">%(revertir)s</span></div>
  <dl class="defs">%(filas)s</dl></section>
%(detalle)s
<p><a href="%(base)s/despliegues">Volver a los despliegues</a></p>""" % {
        "motivo": motivo, "revertir": revertir, "detalle": detalle, "base": perfil["base"],
        "filas": "".join('<div><dt>%s</dt><dd>%s</dd></div>' % (k, v) for k, v in filas)}


def vista_revertir(perfil, d, historial, i):
    e = html.escape
    x = historial[i]
    activo = historial[indice_activo(historial)]
    return """<section class="tarjeta">
  <div class="tarjeta-cab"><span class="ico">%(i_revertir)s</span><h2>¿Revertir a la versión v%(hacia)d?</h2></div>
  <p class="ayuda">Helm vuelve a aplicar la imagen y la configuración de v%(hacia)d como una versión nueva.
     La versión activa ahora es v%(desde)s. Antes de revertir, la plataforma comprueba otra vez su plan y
     sus dominios.</p>
  <dl class="defs">
    <div><dt>Versión de destino</dt><dd class="mono">v%(hacia)d</dd></div>
    <div><dt>Desplegada</dt><dd>%(fecha)s</dd></div>
    <div><dt>Imagen</dt><dd class="mono">%(imagen)s</dd></div>%(commit)s
  </dl>
  <p class="ayuda" style="margin-top:16px">Su configuración guardada en Ajustes no cambia: el próximo cambio
     que guarde, o el próximo commit, se desplegará sobre ella.</p>
  <form method="post" action="%(base)s/despliegues/%(id)s/revertir" class="grupo-botones"
        style="display:flex;gap:8px;flex-wrap:wrap">
    <input type="hidden" name="csrf" value="%(csrf)s">
    <button class="btn btn-primario" type="submit">Revertir a v%(hacia)d</button>
    <a class="btn btn-linea" href="%(base)s/despliegues">Cancelar</a>
  </form>
</section>""" % {"hacia": _revision(x), "desde": e(str(_revision(activo) or "?")), "base": perfil["base"],
                 "id": e(str(x["id"])), "csrf": e(perfil["csrf"]), "fecha": e(_fecha(x.get("inicio", ""))),
                 "imagen": e(str(x.get("imagen") or "sin dato")), "i_revertir": icono("revertir"),
                 "commit": ('<div><dt>Commit</dt><dd class="mono">%s %s</dd></div>'
                            % (e(str(x["commit"])), e(str(x.get("mensaje") or "")))) if x.get("commit") else ""}


def vista_ajustes(perfil, d, actual, cuerpo):
    pestanas = "".join('<a href="%s/%s"%s>%s</a>' % (perfil["base"], ruta,
                                                       ' aria-current="page"' if ruta == actual else "", texto)
                       for ruta, texto in SUB_AJUSTES if puede(perfil, capacidad_de(ruta)))
    return '<nav class="pestanas" aria-label="Ajustes">%s</nav>%s' % (pestanas, cuerpo)


def vista_general(perfil, d):
    e = html.escape
    return _abrir_form(perfil, "despliegue") + """<input type="hidden" name="seccion_escalado" value="1">
<section class="tarjeta">
  <h2>Identidad</h2>
  <p class="ayuda">Cómo se llama su aplicación. Su subdominio y la dirección de esta consola salen de este nombre.</p>
  <div class="rejilla">
    <label class="campo"><span class="etiqueta">Nombre de la aplicación</span>
      <input type="text" name="appName" value="%(app)s" data-regla="nombre"
             autocomplete="off" autocapitalize="off" spellcheck="false">
      <span class="pista">Letras, números, punto y guion. Ej.: mi-tienda</span></label>
    <label class="campo"><span class="etiqueta">Puerto de la aplicación</span>
      <input type="number" name="containerPort" value="%(puerto)d" min="1" max="65535"
             inputmode="numeric" step="1">
      <span class="pista">El puerto que expone su Dockerfile.</span></label>
  </div>
</section>
<section class="tarjeta">
  <h2>Escalado</h2>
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
</section>
<section class="tarjeta">
  <h2>Comprobación de salud</h2>
  <p class="ayuda">Kubernetes consulta esta ruta en cada réplica. Con la sonda de disponibilidad no le manda
     tráfico a una réplica hasta que responde, así que un despliegue roto no reemplaza al anterior. Con la
     sonda de vitalidad reinicia la réplica si deja de responder.</p>
  <div class="rejilla">
    <label class="campo"><span class="etiqueta">Ruta de comprobación</span>
      <input type="text" name="saludRuta" value="%(sruta)s" placeholder="/" data-regla="rutaSalud"
             autocomplete="off" autocapitalize="off" spellcheck="false">
      <span class="pista">Debe responder con un código 2xx o 3xx. Ej.: / o /salud</span></label>
    <label class="campo"><span class="etiqueta">Puerto de comprobación</span>
      <input type="text" name="saludPuerto" value="%(spuerto)s" placeholder="%(puerto)d" data-regla="puertoSalud"
             inputmode="numeric" autocomplete="off">
      <span class="pista">Vacío: el de la aplicación (%(puerto)d).</span></label>
  </div>
  <p class="nota">Disponibilidad: empieza a los 5 s y comprueba cada 10 s; tras 3 fallos la réplica deja de
     recibir tráfico. Vitalidad: empieza a los 30 s y comprueba cada 15 s; solo reinicia tras 5 fallos
     seguidos, para que una aplicación lenta al arrancar no entre en un ciclo de reinicios.</p>
</section>
%(acciones)s
</form>""" % {
        "sruta": e(str(d.get("saludRuta") or "/")),
        "spuerto": str(d["saludPuerto"]) if d.get("saludPuerto") else "",
        "app": e(str(d["appName"])), "puerto": d["containerPort"], "auto": "checked" if d["autoscaling"] else "",
        "rep": d["replicaCount"], "minrep": d["minReplicas"], "maxcfg": d["maxReplicas"],
        "cpu": d["targetCPU"], "maxrep": perfil["plan"]["maxReplicas"], "acciones": _acciones("despliegue"),
    }


def _aviso_propuesta(perfil):
    """Si el ultimo despliegue espera que el cliente apruebe el Dockerfile generado, se avisa en Origen."""
    ultimo = next(iter(leer_historial(perfil)), None)
    if not ultimo or ultimo.get("estado") != "esperando":
        return ""
    return ('<section class="tarjeta" id="propuesta"><h2>Su repositorio no tiene Dockerfile</h2>'
            '<p class="ayuda">La plataforma dedujo el entorno y preparó un Dockerfile. Revíselo, edítelo si hace '
            'falta y apruébelo para construir.</p><a class="btn btn-primario" href="%s/origen/dockerfile">'
            'Revisar el Dockerfile propuesto</a></section>' % perfil["base"])


def _seccion_llave(perfil, url):
    """La llave de despliegue del repositorio privado, fuera del formulario principal."""
    if not url:
        return ""
    if consola_llaves is None:
        return '<section class="tarjeta" id="llave">%s</section>' % _no_disponible("llaves de despliegue")
    try:
        return '<section class="tarjeta" id="llave">%s</section>' % consola_llaves.bloque_llave(perfil, url)
    except Exception as err:
        print("llaves de despliegue fallo: %s" % err, flush=True)
        return ('<section class="tarjeta" id="llave"><div class="aviso-error" role="alert">'
                '<b>No se pudo leer la llave de despliegue.</b></div></section>')


def url_llave(perfil, d, conexion=None, consulta=None):
    """Que repositorio privado mostrar: el que se intenta conectar, el pedido en ?repo= o el conectado."""
    if conexion and conexion.get("privado"):
        return normalizar_url_github(conexion.get("url"))
    pedido = normalizar_url_github(((consulta or {}).get("repo") or [""])[0])
    if pedido:
        return pedido
    actual, _ = leer_conexiones(perfil)
    if actual and actual.get("privado") and es_modo_git(d):
        return normalizar_url_github(actual.get("url"))
    return None


def vista_origen(perfil, d, modo="enlace", informe=None, conexion=None, consulta=None):
    e = html.escape
    bloque = ""
    if informe:
        if informe["tipo"] == "rechazado":
            lineas = "".join("<li>%s</li>" % e(p) for p in informe["problemas"])
            av = ('<p class="destacado">%s</p>' % e(informe["aviso"])) if informe.get("aviso") else ""
            bloque = ('<div class="informe rechazado" role="alert"><p><b>Archivo rechazado</b> · '
                      'nombre declarado <code>%s</code>, contenido real <code>%s</code></p>%s<ul>%s</ul></div>'
                      % (e(informe["nombre"]), e(str(informe["formato"])), av, lineas))
        else:
            clase = "Dockerfile" if informe["tipo"] == "dockerfile" else "contexto de construcción"
            bloque = ('<div class="informe aceptado" role="status"><p><b>Archivo aceptado</b> · '
                      'identificado como %s (formato real <code>%s</code>)</p>'
                      '<p>Imagen base detectada: <code>%s</code>. La plataforma construirá '
                      'su imagen en los próximos segundos.</p></div>'
                      % (clase, e(str(informe["formato"])), e(str(informe["base"]))))
    archivo, git = modo == "archivo", modo == "repositorio"
    o = _origen(perfil, d)
    if o["modo"] == "github":
        disparadores = [("Commit nuevo en %s" % o["rama"], "Activo" if o["auto"] else "Inactivo", o["auto"]),
                        ("Revisión de la rama", "cada minuto", o["auto"])]
    else:
        disparadores = [("Commit nuevo", "solo con un repositorio conectado", False)]
    disparadores += [("Guardar cambios en Ajustes", "Activo", True),
                     ("Botón Redesplegar proyecto", "Activo", True)]
    filas = "".join('<div><dt>%s</dt><dd><span class="insignia %s">%s</span></dd></div>'
                    % (e(a), "ok" if activo else "neutro", e(b)) for a, b, activo in disparadores)
    return _abrir_form(perfil, "imagen", ' enctype="multipart/form-data"') + """
<section class="tarjeta">
  <h2>Origen de la imagen</h2>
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
</section>
%(acciones)s
</form>
%(llave)s%(propuesta)s
<section class="tarjeta">
  <h2>Desencadenadores</h2>
  <p class="ayuda">Qué hace que la plataforma vuelva a desplegar su aplicación.</p>
  <dl class="defs">%(disparadores)s</dl>
</section>""" % {
        "repo": e(str(d["repository"])), "tag": e(str(d["tag"])),
        "m_e": "checked" if modo == "enlace" else "", "m_a": "checked" if archivo else "",
        "m_g": "checked" if git else "",
        "o_e": "" if modo == "enlace" else " hidden", "o_a": "" if archivo else " hidden",
        "o_g": "" if git else " hidden", "repositorio": _bloque_repositorio(perfil, d, conexion),
        "informe": bloque, "i_subir": icono("subir", 28), "acciones": _acciones("imagen"),
        "disparadores": filas, "llave": _seccion_llave(perfil, url_llave(perfil, d, conexion, consulta)),
        "propuesta": _aviso_propuesta(perfil),
    }


def _modo_de(d):
    return ("repositorio" if es_modo_git(d) else
            "archivo" if str(d["repository"]).startswith("paas/") else "enlace")


def _bloque_repositorio(perfil, d, propuesta=None):
    """
    El repositorio conectado con su rama y su ultimo commit, los que ya se
    conectaron antes (un clic para volver a usarlos) y el campo para pegar la
    URL de un repositorio publico.
    """
    e = html.escape
    actual, lista = leer_conexiones(perfil)
    conectado = actual if (actual and es_modo_git(d) and normalizar_url_github(actual.get("url"))) else None
    propuesta = propuesta or {}
    partes = []
    if conectado:
        ultimo = next((x for x in leer_historial(perfil) if x.get("commit")), None)
        if ultimo:
            clase, texto = estado_de(ultimo)
            commit = ('<div class="repo-commit"><span class="insignia %s">%s</span>'
                      '<code>%s</code><span>%s</span><time>%s</time></div>'
                      % (clase, e(texto), e(ultimo["commit"]), e(ultimo.get("mensaje") or ""),
                         e(_hace(ultimo.get("inicio", "")))))
        else:
            commit = ('<div class="repo-commit"><span class="insignia curso">Pendiente</span>'
                      '<span>La plataforma clonará la rama en unos segundos.</span></div>')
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
            accion = ('<span class="insignia ok">Conectado</span>' if es_actual else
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
  <label class="campo"><span class="etiqueta">URL del repositorio</span>
    <input type="text" name="repo_url" value="%(url)s" data-regla="github"%(conectado)s placeholder="https://github.com/usuario/repositorio"
           autocomplete="off" autocapitalize="off" spellcheck="false" inputmode="url">
    <span class="pista">De github.com. Si es privado, marque la casilla de abajo.</span></label>
  <label class="campo"><span class="etiqueta">Rama</span>
    <input type="text" name="repo_rama" value="%(rama)s" data-regla="rama" placeholder="predeterminada"
           autocomplete="off" autocapitalize="off" spellcheck="false">
    <span class="pista">Vacío: la rama predeterminada (main o master).</span></label>
</div>
<label class="interruptor"><input type="checkbox" role="switch" name="repo_auto" %(auto)s>
  <span>Desplegar automáticamente con cada commit</span></label>
<label class="interruptor"><input type="checkbox" role="switch" name="repo_privado" %(privado)s>
  <span>Repositorio privado: usar una llave de despliegue de solo lectura</span></label>
<p class="nota-archivo">La plataforma revisa la rama cada minuto. El Dockerfile debe estar en la raíz del
   repositorio; se aplican las mismas revisiones que a un Dockerfile enviado, con un tope de 100 MB
   y 2 minutos de descarga. Indique el puerto que expone su Dockerfile en <a href="%(base)s/ajustes">General</a>.</p>"""
                  % {"titulo": "Conectar otro repositorio" if (conectado or lista) else "Conectar un repositorio",
                     "url": e(propuesta.get("url", "")), "rama": e(propuesta.get("rama", "")),
                     "auto": "checked" if auto else "", "base": perfil["base"],
                     "privado": "checked" if propuesta.get("privado", (conectado or {}).get("privado")) else "",
                     "conectado": ' data-conectado="1"' if conectado else ""})
    return "".join(partes)


def vista_dominios(perfil, d):
    e = html.escape
    sub = subdominio(d)
    propio = str(d.get("dominioPropio", "") or "")
    tls = bool(d.get("tls"))
    cifrado = "TLS con cert-manager" if tls else "Sin TLS"
    filas = ['<tr><td><code>%s</code></td><td>Asignado por la plataforma</td>'
             '<td><span class="insignia ok">Activo</span></td><td>%s</td></tr>' % (e(sub), cifrado)]
    if propio:
        filas.append('<tr><td><code>%s</code></td><td>Propio</td>'
                     '<td><span class="insignia curso">Pendiente de DNS</span></td><td>%s</td></tr>'
                     % (e(propio), cifrado))
    else:
        filas.append('<tr><td colspan="4" class="vacio">Sin dominio propio configurado</td></tr>')
    hosts = [sub] + ([propio] if propio else [])
    rutas = "".join('<tr><td><code>%s/</code></td><td>Prefix</td><td class="mono">%s:80</td>'
                    '<td class="mono">%d</td></tr>' % (e(h), e(str(d["appName"])), d["containerPort"])
                    for h in hosts)
    return _abrir_form(perfil, "dominios") + """<input type="hidden" name="seccion_dominio" value="1">
<section class="tarjeta">
  <h2>Direcciones activas</h2>
  <p class="ayuda">La plataforma le asigna un subdominio a partir del nombre de su aplicación. Si tiene un
     dominio propio, puede añadirlo y lo serviremos junto al asignado.</p>
  <div class="tabla-envoltura">
    <table class="tabla">
      <thead><tr><th>Dominio</th><th>Origen</th><th>Estado</th><th>Cifrado</th></tr></thead>
      <tbody>%(filas)s</tbody>
    </table>
  </div>
</section>
<section class="tarjeta">
  <h2>Rutas</h2>
  <p class="ayuda">Cómo llega una petición a su aplicación: el Ingress la envía al Service, y el Service
     al puerto de su contenedor.</p>
  <div class="tabla-envoltura">
    <table class="tabla">
      <thead><tr><th>Ruta</th><th>Tipo</th><th>Service</th><th>Puerto del contenedor</th></tr></thead>
      <tbody>%(rutas)s</tbody>
    </table>
  </div>
</section>
<section class="tarjeta">
  <h2>Dominio propio</h2>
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
</section>
<section class="tarjeta">
  <h2>Certificado de seguridad</h2>
  <p class="ayuda">Con el certificado activo su aplicación responde en <code>https://%(sub)s</code>
     y el tráfico sin cifrar se redirige automáticamente.</p>
  <label class="interruptor" style="margin-bottom:0">
    <input type="checkbox" role="switch" id="tls" name="tls" %(tls)s>
    <span>Emitir certificado TLS automático</span></label>
</section>
%(acciones)s
</form>""" % {"filas": "".join(filas), "rutas": rutas, "sub": e(sub), "propio": e(propio),
              "base": e(DOMINIO_BASE), "tls": "checked" if tls else "",
              "nombre_dns": e(propio) if propio else "su dominio", "acciones": _acciones("dominios")}


def vista_variables(perfil, d):
    filas = "".join(fila_variable(v["name"], v["value"]) for v in d["env"]) or fila_variable()
    return _abrir_form(perfil, "variables") + """<input type="hidden" name="seccion_variables" value="1">
<section class="tarjeta">
  <h2>Variables de entorno</h2>
  <p class="ayuda">Credenciales de base de datos, claves de API y cualquier parámetro que su aplicación lea
     del entorno. Hasta 12 variables de 512 caracteres.</p>
  <div class="cabeza-vars" aria-hidden="true"><span>Nombre</span><span>Valor</span><span></span></div>
  <div id="variables">%(filas)s</div>
  <div class="pie-vars">
    <button type="button" id="agregar" class="btn btn-linea">%(i_mas)s<span>Agregar variable</span></button>
    <span class="contador" id="contador-vars"></span>
  </div>
</section>
<template id="plantilla-var">%(plantilla)s</template>
%(acciones)s
</form>""" % {
        "filas": filas, "i_mas": icono("mas", 16),
        "plantilla": fila_variable(ph_nombre="API_URL", ph_valor="https://api.ejemplo.sv"),
        "acciones": _acciones("variables"),
    }


def vista_limites(perfil, d):
    p = perfil["plan"]
    return _abrir_form(perfil, "limites") + """
<section class="tarjeta">
  <h2>Límites de tráfico</h2>
  <p class="ayuda">Protegen su aplicación de picos de tráfico. Las peticiones que superen estos valores
     reciben una respuesta 429.</p>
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
</section>
%(acciones)s
</form>""" % {"rpm": d["rpm"], "con": d["conexiones"], "maxrpm": p["maxRpm"], "maxcon": p["maxConexiones"],
              "acciones": _acciones("limites")}


def vista_yaml(perfil, d, contenido, editando=False):
    e = html.escape
    p = perfil["plan"]
    if not editando:
        return ("""<section class="tarjeta">
  <div class="tarjeta-cab"><h2>Archivo de configuración</h2>
    <a class="btn btn-linea btn-chico der" href="%s/ajustes/yaml?editar=1">Editar como texto</a></div>
  <p class="ayuda">Así queda registrada su aplicación en la plataforma. Puede editarlo a mano:
     la plataforma lo valida con las mismas reglas y topes que los formularios.</p>
  <pre>%s</pre>
</section>""" % (perfil["base"], e(contenido)))
    return _abrir_form(perfil, "configuracion") + """
<section class="tarjeta">
  <h2>Editar configuración</h2>
  <p class="ayuda">La plataforma verifica el contenido antes de aplicarlo: si algún valor supera
     los topes de su plan, el cambio se rechaza. Su plan permite hasta %(maxrep)d réplicas,
     %(maxrpm)d peticiones por minuto y %(maxcon)d conexiones simultáneas.</p>
  <textarea name="contenido" class="editor" spellcheck="false" autocapitalize="off"
            aria-label="Contenido de values.yaml">%(contenido)s</textarea>
</section>
<div class="acciones"><span>Use espacios, no tabulaciones.</span>
  <div class="grupo-botones"><a class="btn btn-linea" href="%(base)s/ajustes/yaml">Cancelar</a>%(guardar)s</div>
</div>
</form>""" % {"contenido": e(contenido), "guardar": _boton_guardar("configuracion"), "base": perfil["base"],
              "maxrep": p["maxReplicas"], "maxrpm": p["maxRpm"], "maxcon": p["maxConexiones"]}


def _leer_archivo(perfil):
    try:
        with open(perfil["archivo"], "r", encoding="utf-8") as fh:
            return fh.read()
    except Exception as err:
        return "No se pudo leer la configuracion: %s" % err


# ------------------------------------------------------------ administracion (solo lectura)
def es_admin(c):
    return isinstance(c, dict) and c.get("rol") == "administrador"


def inquilinos():
    """Los clientes del registro. Es la unica lista de namespaces que acepta /admin."""
    return [{"usuario": u, "nombre": c.get("nombre", u), "namespace": c["namespace"], "plan": c.get("plan", {})}
            for u, c in sorted(cargar_registro().items())
            if isinstance(c, dict) and not es_admin(c) and isinstance(c.get("namespace"), str)]


def _cascara_admin(nombre, titulo, cuerpo, css="", js=""):
    e = html.escape
    return """<!DOCTYPE html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="light">
%(fuentes)s
<title>%(titulo)s | PaaS</title><style>%(css)s</style></head><body>
<a class="saltar" href="#contenido">Saltar al contenido</a>
<div class="app">
  <aside class="lateral" aria-label="Navegación principal"><div class="lateral-in">
    <a class="marca" href="/admin">PaaS <small>Administración</small></a>
    <p class="grupo-nav">Plataforma</p>
    <nav class="nav" aria-label="Administración">
      <a href="/admin" aria-current="page">%(i_resumen)s<span>Administración</span></a>
    </nav>
    <div class="cuenta">
      <div class="cuenta-fila"><span class="inicial" aria-hidden="true">%(inicial)s</span>
        <div><b>%(nombre)s</b><span>solo lectura</span></div></div>
      <a class="salir" href="/salir">%(i_salir)s<span>Cerrar sesión</span></a>
    </div>
  </div></aside>
  <div class="principal">
    <header class="encabezado">
      <div><nav class="migas" aria-label="Ruta"><ol><li><a href="/admin">Administración</a></li>
        <li><span aria-current="page">%(titulo)s</span></li></ol></nav><h1>%(titulo)s</h1></div>
      <div class="cab-der"><span class="insignia neutro">Solo lectura</span></div>
    </header>
    <div class="cuerpo sin-lado"><main class="contenido" id="contenido" tabindex="-1">%(cuerpo)s</main></div>
  </div>
</div>
<script>%(js)s</script></body></html>""" % {
        "css": CSS + css, "js": JS_COMUN + JS_MENUS + js, "fuentes": FUENTES, "titulo": e(titulo),
        "nombre": e(nombre), "inicial": e((nombre or "?")[:1].upper()), "cuerpo": cuerpo,
        "i_resumen": icono("resumen"), "i_salir": icono("salir", 16)}


# ============================================================ servidor
class Manejador(BaseHTTPRequestHandler):
    server_version = "PanelPaaS/3.0"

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
        """
        El proyecto, su namespace, su carpeta y su plan salen de la membresia de
        la cuenta de la sesion; nunca de la peticion.
        """
        reg = cargar_registro()
        m = membresia(usuario, reg)
        if not m:
            return None
        proyecto, rol = m
        o, c = reg[proyecto], reg[usuario]
        return {
            "usuario": usuario, "nombre": o["nombre"], "namespace": o["namespace"],
            "archivo": o["archivo"], "plan": o["plan"], "rol": rol, "proyecto": proyecto,
            "nombre_usuario": c.get("nombre", usuario),
        }

    def _sin_permiso(self, perfil, d):
        cuerpo = ('<section class="tarjeta"><div class="vacio"><b>Su rol no permite esta acción</b>'
                  'Su rol en este proyecto es %s. Pida a un propietario que lo cambie si lo necesita.'
                  '<br><br><a class="btn btn-linea" href="%s">Volver al resumen</a></div></section>'
                  % (html.escape(ROLES.get(perfil.get("rol"), "")), perfil["base"]))
        self._enviar(_cascara(perfil, d, None, "Sin permiso", cuerpo), 403)

    def _cliente(self, form=None, capacidad=None):
        """
        (perfil, d) del cliente con sesion, o None si ya se respondio. El
        namespace, la carpeta y el plan salen siempre del registro por la
        sesion, nunca de la peticion. Con form, exige ademas el csrf.
        """
        token, s = self._sesion()
        if not s:
            self._enviar(pagina_acceso("Su sesion expiro. Vuelva a entrar." if form is not None else ""))
            return None
        if form is not None and not secrets.compare_digest(form.get("csrf", [""])[0], s["csrf"]):
            self._enviar(pagina_acceso("La peticion no es valida. Vuelva a entrar."))
            return None
        perfil = self._perfil(s["usuario"])
        if not perfil:
            cerrar_sesion(token)
            self._enviar(pagina_acceso("Su cuenta ya no esta disponible."))
            return None
        d = leer_valores(perfil["archivo"])
        perfil.update(csrf=s["csrf"], base=base_de(d), dominio_base=DOMINIO_BASE)
        # Con un unico proyecto la barra lateral arranca plegada; la cookie guarda la eleccion.
        galleta = SimpleCookie(self.headers.get("Cookie", ""))
        eleccion = galleta["paas_lateral"].value if "paas_lateral" in galleta else ""
        perfil["lateral_plegada"] = eleccion != "abierta"
        # Los modulos solo pintan contrasenas si el rol puede verlas (no el observador).
        perfil["ver_credenciales"] = puede(perfil, "credenciales")
        if form is not None:
            # Toda peticion que modifica pasa por aqui: el rol se comprueba en
            # este unico punto, y queda anotado quien la hizo.
            if not puede(perfil, capacidad or "modificar"):
                self._sin_permiso(perfil, d)
                return None
            anotar_actor(perfil, self.path.split("?")[0])
        return perfil, d

    def _es_admin(self):
        _, s = self._sesion()
        return bool(s) and es_admin(cargar_registro().get(s["usuario"]))

    def _prohibido(self):
        """El administrador solo consulta: ninguna ruta de inquilino ni ningun cambio."""
        cuerpo = ('<section class="tarjeta"><div class="vacio"><b>Acceso de solo lectura</b>'
                  'La sesión de administración no entra a la consola de los clientes ni modifica nada.'
                  '<br><br><a class="btn btn-linea" href="/admin">Volver a Administración</a></div></section>')
        self._enviar(_cascara_admin("Administración", "Sin acceso", cuerpo), 403)

    def _admin(self, ruta, consulta):
        _, s = self._sesion()
        nombre = cargar_registro().get(s["usuario"], {}).get("nombre", s["usuario"])
        lista = inquilinos()
        if ruta == "/admin":
            if consola_admin is None:
                cuerpo, css, js = _no_disponible("administración"), "", ""
            else:
                cuerpo, css, js = consola_admin.vista_admin(lista, consulta), consola_admin.CSS, consola_admin.JS
            self._enviar(_cascara_admin(nombre, "Administración", cuerpo, css, js)); return
        m = re.fullmatch(r"/admin/facturas/([a-z0-9-]{1,63})/(\d{4}-\d{2})", ruta)
        inquilino = next((x for x in lista if m and x["namespace"] == m.group(1)), None)
        cuerpo, css, js = None, "", ""
        if inquilino is not None:
            if consola_admin is None:
                cuerpo = _no_disponible("administración")
            else:
                cuerpo = consola_admin.vista_admin_factura(inquilino, m.group(2))
                css, js = consola_admin.CSS, consola_admin.JS
        if cuerpo is None:
            cuerpo = ('<section class="tarjeta"><div class="vacio"><b>Factura no encontrada</b>'
                      '<a href="/admin">Volver a Administración</a></div></section>')
            self._enviar(_cascara_admin(nombre, "Factura no encontrada", cuerpo), 404); return
        self._enviar(_cascara_admin(nombre, "Factura %s · %s" % (m.group(2), inquilino["nombre"]), cuerpo, css, js))

    def _no_encontrado(self, perfil, d):
        cuerpo = ('<section class="tarjeta"><div class="vacio"><b>Página no encontrada</b>'
                  'La dirección que abrió no existe en esta consola.<br><br>'
                  '<a class="btn btn-linea" href="%s">Volver al resumen</a></div></section>' % perfil["base"])
        self._enviar(_cascara(perfil, d, None, "Página no encontrada", cuerpo), 404)

    # ---------------- GET ----------------
    def _estatico(self, nombre):
        """Imagenes de la portada y del acceso: solo los nombres de la lista, sin rutas."""
        tipo = ESTATICOS.get(nombre)
        if not tipo:
            self._enviar("<h1>404</h1>", 404); return
        try:
            with open(os.path.join(CARPETA_ESTATICO, nombre), "rb") as fh:
                datos = fh.read()
        except OSError:
            self._enviar("<h1>404</h1>", 404); return
        self.send_response(200)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(len(datos)))
        self.send_header("Cache-Control", "public, max-age=86400")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(datos)

    def do_GET(self):
        ruta = self.path.split("?")[0].rstrip("/") or "/"
        crudo = self.path.split("?", 1)[1] if "?" in self.path else ""
        consulta = parse_qs(crudo)

        if ruta == "/salud":
            self._enviar("ok"); return
        if ruta.startswith("/invitacion/"):
            self._invitacion(ruta[len("/invitacion/"):]); return
        if ruta.startswith("/estatico/"):
            self._estatico(ruta[len("/estatico/"):]); return
        if ruta == "/salir":
            token, _ = self._sesion()
            cerrar_sesion(token)
            self._enviar("", 303, cookie="paas_sesion=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict",
                         redirigir="/"); return

        token, s = self._sesion()
        if not s:
            # Sin sesion, la portada es la pagina publica; el resto pide entrar.
            self._enviar(pagina_inicio() if ruta == "/" else pagina_acceso()); return
        if self._es_admin():
            if ruta in ("/", "/entrar"):
                self._enviar("", 303, redirigir="/admin"); return
            if ruta == "/admin" or ruta.startswith("/admin/"):
                self._admin(ruta, consulta); return
            self._prohibido(); return
        if ruta == "/entrar":
            self._enviar("", 303, redirigir="/"); return
        r = self._cliente()
        if not r:
            return
        perfil, d = r
        base = perfil["base"]
        if ruta == "/admin" or ruta.startswith("/admin/"):
            # Para un cliente la administracion no existe.
            self._no_encontrado(perfil, d); return
        if ruta == "/":
            self._enviar("", 303, redirigir=base); return
        if ruta in RUTAS_VIEJAS:
            self._enviar("", 301, redirigir="%s/%s%s" % (base, RUTAS_VIEJAS[ruta], "?" + crudo if crudo else ""))
            return
        if ruta == "/proyectos":
            self._enviar(_cascara(perfil, d, None, "Proyectos", vista_proyectos(perfil, d), proyecto=False))
            return
        if not ruta.startswith("/proyectos/"):
            self._no_encontrado(perfil, d); return
        slug, _, sub = ruta[len("/proyectos/"):].partition("/")
        if slug != slug_de(d):
            # Solo existe el proyecto del cliente de la sesion.
            self._no_encontrado(perfil, d); return
        if not puede(perfil, capacidad_de(sub)):
            self._sin_permiso(perfil, d); return
        if sub == "ajustes/miembros":
            self._miembros(perfil, d, consulta); return

        aviso = _avisos([], consulta.get("ok", ["0"])[0] == "1")

        if sub == "":
            pendiente = redespliegue_pendiente(perfil)
            self._enviar(_cascara(perfil, d, "", "Resumen", vista_resumen(perfil, d), aviso,
                                  refrescar=pendiente)); return
        if sub == "servicios":
            self._enviar(_cascara(perfil, d, "servicios", "Servicios", vista_servicios(perfil, d), aviso)); return
        if sub == "dominios":
            self._enviar(_cascara(perfil, d, "dominios", "Dominios y rutas", vista_dominios(perfil, d), aviso,
                                  formulario=True)); return
        if sub == "despliegues":
            if consulta.get("redespliegue", ["0"])[0] == "1":
                aviso = ('<div class="exito" role="status">Redespliegue solicitado. El servicio de despliegue '
                         'lo toma en unos segundos y aparecerá en la lista.</div>')
            if consulta.get("revertir", ["0"])[0] == "1":
                aviso = ('<div class="exito" role="status">Reversión solicitada. Aparecerá en la lista '
                         'cuando el servicio de despliegue la ejecute.</div>')
            historial = leer_historial(perfil)
            en_curso = (redespliegue_pendiente(perfil) or reversion_pendiente(perfil)
                        or bool(historial and historial[0].get("estado") == "en_curso"))
            self._enviar(_cascara(perfil, d, "despliegues", "Despliegues",
                                  vista_despliegues(perfil, d, consulta) + _accesos_consola(perfil),
                                  aviso, refrescar=en_curso)); return
        if sub.startswith("despliegues/"):
            partes = sub.split("/")
            if len(partes) in (2, 3) and ID_ENTRADA.match(partes[1]) and (len(partes) == 2 or partes[2] == "revertir"):
                historial, i = _buscar_entrada(perfil, partes[1])
                if i is not None:
                    if len(partes) == 2:
                        self._enviar(_cascara(perfil, d, "despliegues", "Despliegue",
                                              vista_detalle(perfil, d, historial, i))); return
                    if es_revertible(historial, i):
                        self._enviar(_cascara(perfil, d, "despliegues", "Revertir despliegue",
                                              vista_revertir(perfil, d, historial, i))); return
            self._no_encontrado(perfil, d); return
        if sub == "monitorizacion":
            if consola_metricas is None:
                cuerpo, css, js = _no_disponible("monitorización"), "", ""
            else:
                cuerpo = consola_metricas.vista_monitorizacion(perfil, d)
                css, js = consola_metricas.CSS, consola_metricas.JS
            self._enviar(_cascara(perfil, d, "monitorizacion", "Monitorización", cuerpo, css=css, js=js)); return
        if sub == "bases" or sub.startswith("bases/"):
            self._bases(perfil, d, sub, consulta); return
        if sub == "facturacion" or sub.startswith("facturacion/"):
            self._facturacion(perfil, d, sub, consulta); return
        if sub == "origen":
            self._enviar(_cascara(perfil, d, "origen", "Origen y desencadenadores",
                                  vista_origen(perfil, d, modo=_modo_de(d), consulta=consulta), aviso,
                                  formulario=True, **_recursos(consola_llaves))); return
        if sub == "registros":
            if consola_registros is None:
                cuerpo, css, js = _no_disponible("registros"), "", ""
            else:
                cuerpo = consola_registros.vista_registros(perfil, d, consulta)
                css, js = consola_registros.CSS, consola_registros.JS
            self._enviar(_cascara(perfil, d, "registros", "Registros", cuerpo, css=css, js=js)); return
        if sub == "registros/flujo":
            if consola_registros is None:
                self._enviar("", 404); return
            consola_registros.servir_flujo(self, perfil, d, consulta); return
        if self._modulos_get(perfil, d, sub, consulta):
            return
        if sub in ("ajustes/alertas", "ajustes/previas"):
            self._ajustes_modulo(perfil, d, sub, consulta); return
        if sub in ("ajustes", "ajustes/variables", "ajustes/limites", "ajustes/yaml"):
            titulos = dict(SUB_AJUSTES)
            if sub == "ajustes":
                cuerpo, form = vista_general(perfil, d), True
            elif sub == "ajustes/variables":
                cuerpo, form = vista_variables(perfil, d), True
            elif sub == "ajustes/limites":
                cuerpo, form = vista_limites(perfil, d), True
            else:
                editando = consulta.get("editar", ["0"])[0] == "1"
                cuerpo, form = vista_yaml(perfil, d, _leer_archivo(perfil), editando), editando
            self._enviar(_cascara(perfil, d, "ajustes", titulos[sub], vista_ajustes(perfil, d, sub, cuerpo),
                                  aviso, formulario=form)); return
        self._no_encontrado(perfil, d)

    def _modulo(self, perfil, d, clave, titulo, modulo, nombre, producir, aviso="", codigo=200):
        """Pinta la pantalla de un modulo opcional, con error honesto si falta o falla."""
        if modulo is None:
            cuerpo, css, js = _no_disponible(nombre), "", ""
        else:
            try:
                cuerpo = producir()
            except Exception as err:
                print("[%s] %s fallo: %s" % (self.log_date_time_string(), nombre, err), flush=True)
                cuerpo = ('<div class="aviso-error" role="alert"><b>No se pudo preparar esta pantalla.</b>'
                          'Intente de nuevo en unos minutos.</div>')
            if cuerpo is None:
                self._no_encontrado(perfil, d); return
            css, js = modulo.CSS, modulo.JS
        self._enviar(_cascara(perfil, d, clave, titulo, cuerpo, aviso, css=css, js=js), codigo)

    def _modulos_get(self, perfil, d, sub, consulta):
        """Pantallas de los modulos opcionales. Devuelve True si respondio."""
        aviso = _avisos([], consulta.get("ok", ["0"])[0] == "1")
        if sub == "previas":
            self._modulo(perfil, d, "previas", "Vistas previas", consola_previas, "vistas previas",
                         lambda: consola_previas.vista_previas(perfil, d, consulta), aviso)
            return True
        if sub == "consola":
            self._modulo(perfil, d, "consola", "Consola", consola_terminal, "consola web",
                         lambda: consola_terminal.vista_consola(perfil, d, consulta))
            return True
        if sub == "consola/ws":
            if consola_terminal is None:
                self._enviar("", 404)
            else:
                consola_terminal.servir_websocket(self, perfil, d, consulta)
            return True
        if sub == "alertas":
            self._modulo(perfil, d, "alertas", "Alertas", consola_alertas, "alertas",
                         lambda: consola_alertas.vista_alertas(perfil, consulta))
            return True
        if sub == "tareas":
            self._modulo(perfil, d, "tareas", "Tareas", consola_tareas, "tareas programadas",
                         lambda: consola_tareas.vista_tareas(perfil, d, consulta), aviso)
            return True
        m = re.fullmatch(r"tareas/([^/]+)/salida", sub)
        if m:
            if not NOMBRE_TAREA.match(m.group(1)):
                self._no_encontrado(perfil, d); return True
            self._modulo(perfil, d, "tareas", "Salida de %s" % m.group(1), consola_tareas, "tareas programadas",
                         lambda: consola_tareas.vista_salida(perfil, m.group(1)))
            return True
        if sub == "catalogo":
            self._modulo(perfil, d, "catalogo", "Catálogo", consola_catalogo, "catalogo de aplicaciones",
                         lambda: consola_catalogo.vista_catalogo(perfil, d, consulta))
            return True
        mc = re.fullmatch(r"catalogo/([^/]+)", sub)
        if mc:
            if not ID_CATALOGO.match(mc.group(1)):
                self._no_encontrado(perfil, d); return True
            self._modulo(perfil, d, "catalogo", "Catálogo", consola_catalogo, "catalogo de aplicaciones",
                         lambda: consola_catalogo.vista_entrada(perfil, d, mc.group(1)))
            return True
        if sub == "apps":
            self._modulo(perfil, d, "catalogo", "Aplicaciones instaladas", consola_catalogo,
                         "catalogo de aplicaciones", lambda: consola_catalogo.vista_apps(perfil, d, consulta), aviso)
            return True
        if sub == "origen/dockerfile":
            self._modulo(perfil, d, "origen", "Dockerfile propuesto", consola_deteccion, "deteccion de lenguaje",
                         lambda: consola_deteccion.vista_propuesta(perfil, d, consulta=consulta), aviso)
            return True
        return False

    def _ajustes_modulo(self, perfil, d, sub, consulta, errores=None, form=None):
        """Ajustes de alertas y de vistas previas, dentro de la pestana Ajustes."""
        ok = consulta.get("ok", ["0"])[0] == "1"
        if sub == "ajustes/alertas":
            modulo, nombre = consola_alertas, "alertas"
            producir = lambda: consola_alertas.ajustes_alertas(perfil, errores=errores, guardado=ok, form=form)
        else:
            modulo, nombre = consola_previas, "vistas previas"
            producir = lambda: consola_previas.ajustes_previas(perfil)
        aviso = "" if sub == "ajustes/alertas" else _avisos(errores or [], ok)
        if modulo is None:
            cuerpo, css, js = _no_disponible(nombre), "", ""
        else:
            try:
                cuerpo = producir()
            except Exception as err:
                print("[%s] %s fallo: %s" % (self.log_date_time_string(), nombre, err), flush=True)
                cuerpo = '<div class="aviso-error" role="alert"><b>No se pudo preparar esta pantalla.</b></div>'
            css, js = modulo.CSS, modulo.JS
        self._enviar(_cascara(perfil, d, "ajustes", dict(SUB_AJUSTES)[sub], vista_ajustes(perfil, d, sub, cuerpo),
                              aviso, css=css, js=js), 400 if errores else 200)

    def _modulos_post(self, ruta, form):
        """Acciones de los modulos opcionales. Devuelve True si la ruta era de un modulo."""
        m = re.fullmatch(r"/proyectos/([a-z0-9-]+)/(previas|alertas|tareas|origen|catalogo|apps)(?:/(.+))?", ruta)
        if not m:
            return False
        slug, modulo_ruta, resto = m.group(1), m.group(2), m.group(3) or ""
        r = self._cliente(form)
        if not r:
            return True
        perfil, d = r
        if slug != slug_de(d):
            self._no_encontrado(perfil, d); return True
        base = perfil["base"]

        def hacer(modulo, nombre, accion):
            if modulo is None:
                self._enviar(_cascara(perfil, d, None, nombre, _no_disponible(nombre)), 503); return None
            try:
                return list(accion() or [])
            except Exception as err:
                print("[%s] %s fallo: %s" % (self.log_date_time_string(), nombre, err), flush=True)
                return ["No se pudo completar la operacion. Intente de nuevo en unos minutos."]

        def registrar_accion(texto):
            print("[%s] %s %s" % (self.log_date_time_string(), perfil["usuario"], texto), flush=True)

        if modulo_ruta == "previas" and resto == "ajustes":
            errores = hacer(consola_previas, "vistas previas", lambda: consola_previas.guardar_interruptor(perfil, form))
            if errores is None:
                return True
            if errores:
                self._ajustes_modulo(perfil, d, "ajustes/previas", {}, errores=errores); return True
            registrar_accion("cambio el interruptor de vistas previas")
            self._enviar("", 303, redirigir=base + "/ajustes/previas?ok=1"); return True
        mm = re.fullmatch(r"([^/]+)/eliminar", resto)
        if modulo_ruta == "previas" and mm and NUMERO_PR.match(mm.group(1)):
            errores = hacer(consola_previas, "vistas previas",
                            lambda: consola_previas.pedir_eliminar(perfil, int(mm.group(1)), form))
            if errores is None:
                return True
            if errores:
                self._modulo(perfil, d, "previas", "Vistas previas", consola_previas, "vistas previas",
                             lambda: consola_previas.vista_previas(perfil, d, {}), _avisos(errores, False), 400)
                return True
            registrar_accion("pidio eliminar la vista previa del PR %s" % mm.group(1))
            self._enviar("", 303, redirigir=base + "/previas?ok=1"); return True
        if modulo_ruta == "alertas" and resto in ("ajustes", "prueba"):
            accion = consola_alertas.guardar if resto == "ajustes" else consola_alertas.pedir_prueba
            errores = hacer(consola_alertas, "alertas", lambda: accion(perfil, form))
            if errores is None:
                return True
            if errores:
                self._ajustes_modulo(perfil, d, "ajustes/alertas", {}, errores=errores, form=form); return True
            registrar_accion("guardo sus alertas" if resto == "ajustes" else "pidio una alerta de prueba")
            self._enviar("", 303, redirigir=base + "/ajustes/alertas?ok=1"); return True
        if modulo_ruta == "tareas":
            if resto == "":
                errores = hacer(consola_tareas, "tareas programadas", lambda: consola_tareas.crear(perfil, d, form))
                texto = "creo una tarea programada"
            else:
                mt = re.fullmatch(r"([^/]+)/(eliminar|ejecutar)", resto)
                if not mt or not NOMBRE_TAREA.match(mt.group(1)):
                    self._no_encontrado(perfil, d); return True
                accion = consola_tareas.eliminar if (consola_tareas and mt.group(2) == "eliminar") else \
                    (consola_tareas.ejecutar if consola_tareas else None)
                errores = hacer(consola_tareas, "tareas programadas", lambda: accion(perfil, mt.group(1), form))
                texto = "%s la tarea %s" % ("elimino" if mt.group(2) == "eliminar" else "ejecuto", mt.group(1))
            if errores is None:
                return True
            if errores:
                self._modulo(perfil, d, "tareas", "Tareas", consola_tareas, "tareas programadas",
                             lambda: consola_tareas.vista_tareas(perfil, d, {}), _avisos(errores, False), 400)
                return True
            registrar_accion(texto)
            self._enviar("", 303, redirigir=base + "/tareas?ok=1"); return True
        if modulo_ruta == "catalogo" and ID_CATALOGO.match(resto):
            errores = hacer(consola_catalogo, "catalogo de aplicaciones",
                            lambda: consola_catalogo.instalar(perfil, form, id_def=resto))
            if errores is None:
                return True
            if errores:
                self._modulo(perfil, d, "catalogo", "Catálogo", consola_catalogo, "catalogo de aplicaciones",
                             lambda: consola_catalogo.vista_entrada(perfil, d, resto, errores=errores, previo=form),
                             "", 400)
                return True
            registrar_accion("instalo %s del catalogo" % resto)
            self._enviar("", 303, redirigir=base + "/apps?ok=1"); return True
        ma = re.fullmatch(r"([^/]+)/eliminar", resto)
        if modulo_ruta == "apps" and ma and NOMBRE_BASE.match(ma.group(1)):
            errores = hacer(consola_catalogo, "catalogo de aplicaciones",
                            lambda: consola_catalogo.eliminar(perfil, ma.group(1), form))
            if errores is None:
                return True
            if errores:
                self._modulo(perfil, d, "catalogo", "Aplicaciones instaladas", consola_catalogo,
                             "catalogo de aplicaciones",
                             lambda: consola_catalogo.vista_apps(perfil, d, {}, errores=errores), "", 400)
                return True
            registrar_accion("elimino la aplicacion %s" % ma.group(1))
            self._enviar("", 303, redirigir=base + "/apps?ok=1"); return True
        if modulo_ruta == "origen" and resto in ("llave", "llave/comprobar"):
            accion = (consola_llaves.pedir_llave if resto == "llave" else consola_llaves.pedir_comprobacion) \
                if consola_llaves is not None else None
            errores = hacer(consola_llaves, "llaves de despliegue", lambda: accion(perfil, form))
            if errores is None:
                return True
            repo = normalizar_url_github((form.get("repositorio") or [""])[0]) or ""
            if errores:
                conexion = {"url": repo, "privado": True}
                self._enviar(_cascara(perfil, d, "origen", "Origen y desencadenadores",
                                      vista_origen(perfil, d, modo="repositorio", conexion=conexion),
                                      _avisos(errores, False), formulario=True, **_recursos(consola_llaves)), 400)
                return True
            registrar_accion("pidio %s la llave de despliegue de %s"
                             % ("generar" if resto == "llave" else "comprobar", repo))
            self._enviar("", 303, redirigir="%s/origen?repo=%s#llave" % (base, quote(repo, safe="")))
            return True
        if modulo_ruta == "origen" and resto == "dockerfile":
            # El subdominio editable de la pantalla es el nombre de la aplicacion: se comprueba
            # antes de aprobar que no pertenezca a otro cliente.
            nuevo = None
            pedido = consola_deteccion.subdominio_pedido(form) if consola_deteccion is not None else None
            if pedido and pedido != slug_de(d):
                nuevo = dict(d, appName=pedido)
                choques = recursos_de_otros(nuevo, perfil["namespace"])
                if choques:
                    self._modulo(perfil, d, "origen", "Dockerfile propuesto", consola_deteccion,
                                 "deteccion de lenguaje",
                                 lambda: consola_deteccion.vista_propuesta(perfil, d, choques, consulta=form),
                                 "", 400)
                    return True
            errores = hacer(consola_deteccion, "deteccion de lenguaje", lambda: consola_deteccion.aprobar(perfil, form))
            if errores is None:
                return True
            if errores:
                self._modulo(perfil, d, "origen", "Dockerfile propuesto", consola_deteccion, "deteccion de lenguaje",
                             lambda: consola_deteccion.vista_propuesta(perfil, d, errores, consulta=form),
                             "", 400)
                return True
            if nuevo is not None:
                escribir_valores(perfil["archivo"], nuevo, perfil["nombre"])
                base = base_de(nuevo)
            registrar_accion("aprobo el Dockerfile generado")
            self._enviar("", 303, redirigir=base + "/despliegues?ok=1"); return True
        self._no_encontrado(perfil, d)
        return True

    def _bases(self, perfil, d, sub, consulta, errores=None):
        """Bases de datos del cliente de la sesion; el modulo recibe el perfil, nunca un namespace."""
        nombre = None
        if sub != "bases":
            nombre = sub[len("bases/"):]
            if not NOMBRE_BASE.match(nombre):
                self._no_encontrado(perfil, d); return
        if consola_bases is None:
            cuerpo, css, js = _no_disponible("bases de datos"), "", ""
        else:
            try:
                cuerpo = (consola_bases.vista_bases(perfil, d, consulta) if nombre is None
                          else consola_bases.vista_base(perfil, d, nombre))
            except Exception as err:
                print("[%s] bases de datos fallo: %s" % (self.log_date_time_string(), err), flush=True)
                cuerpo = ('<div class="aviso-error" role="alert"><b>No se pudo consultar sus bases de datos.</b>'
                          'Intente de nuevo en unos minutos.</div>')
            if cuerpo is None:
                self._no_encontrado(perfil, d); return
            css, js = consola_bases.CSS, consola_bases.JS
        aviso = _avisos(errores or [], consulta.get("ok", ["0"])[0] == "1")
        self._enviar(_cascara(perfil, d, "bases", "Bases de datos" if nombre is None else nombre, cuerpo,
                              aviso, css=css, js=js), 200 if not errores else 400)

    def _bases_post(self, form, slug, nombre):
        r = self._cliente(form)
        if not r:
            return
        perfil, d = r
        if slug != slug_de(d) or (nombre is not None and not NOMBRE_BASE.match(nombre)):
            self._no_encontrado(perfil, d); return
        if consola_bases is None:
            self._enviar(_cascara(perfil, d, "bases", "Bases de datos", _no_disponible("bases de datos")), 503)
            return
        try:
            errores = (consola_bases.crear(perfil, form) if nombre is None
                       else consola_bases.eliminar(perfil, nombre, form))
        except Exception as err:
            print("[%s] bases de datos fallo: %s" % (self.log_date_time_string(), err), flush=True)
            errores = ["No se pudo completar la operacion. Intente de nuevo en unos minutos."]
        if errores:
            self._bases(perfil, d, "bases", {}, errores=list(errores)); return
        print("[%s] %s %s una base de datos" % (self.log_date_time_string(), perfil["usuario"],
                                                 "creo" if nombre is None else "elimino"), flush=True)
        self._enviar("", 303, redirigir="%s/bases%s" % (perfil["base"], "?ok=1" if nombre is None else ""))

    def _facturacion(self, perfil, d, sub, consulta):
        """Facturacion del cliente de la sesion: el modulo recibe el perfil, nunca un namespace de la URL."""
        periodo = None
        if sub != "facturacion":
            periodo = sub[len("facturacion/"):]
            if not PERIODO.match(periodo):
                self._no_encontrado(perfil, d); return
        if consola_facturacion is None:
            cuerpo, css, js = _no_disponible("facturación"), "", ""
        else:
            try:
                cuerpo = (consola_facturacion.vista_facturacion(perfil, consulta) if periodo is None
                          else consola_facturacion.vista_factura(perfil, periodo))
            except Exception as err:
                print("[%s] facturacion fallo: %s" % (self.log_date_time_string(), err), flush=True)
                cuerpo = ('<div class="aviso-error" role="alert"><b>No se pudo preparar la facturación.</b>'
                          'Intente de nuevo en unos minutos.</div>')
            if cuerpo is None:
                self._no_encontrado(perfil, d); return
            css, js = consola_facturacion.CSS, consola_facturacion.JS
        titulo = "Facturación" if periodo is None else "Factura %s" % periodo
        self._enviar(_cascara(perfil, d, "facturacion", titulo, cuerpo, css=css, js=js))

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
        if ruta.startswith("/invitacion/"):
            self._aceptar(ruta[len("/invitacion/"):], form); return
        if self._es_admin():
            self._prohibido(); return
        m = re.fullmatch(r"/proyectos/([a-z0-9-]+)/ajustes/miembros/(.+)", ruta)
        if m:
            self._miembros_post(form, m.group(1), m.group(2)); return
        if ruta == "/redesplegar":
            self._redesplegar(form); return
        m = re.fullmatch(r"/proyectos/([a-z0-9-]+)/despliegues/([0-9]{14,26})/revertir", ruta)
        if m:
            self._revertir(form, m.group(1), m.group(2)); return
        m = re.fullmatch(r"/proyectos/([a-z0-9-]+)/bases(?:/([^/]+)/eliminar)?", ruta)
        if m:
            self._bases_post(form, m.group(1), m.group(2)); return
        if self._modulos_post(ruta, form):
            return
        if not ruta.startswith("/guardar"):
            self._enviar("<h1>404</h1>", 404); return

        seccion = ruta[len("/guardar"):].lstrip("/") or "despliegue"
        if seccion not in IDS_AJUSTES:
            self._enviar("<h1>404</h1>", 404); return

        r = self._cliente(form)
        if not r:
            return
        perfil, actuales = r
        usuario = perfil["usuario"]
        modo = (form.get("modo", ["enlace"])[0] or "enlace").strip()
        informe = None
        etiqueta_local = None
        conexion = None

        def responder(d, errores=(), informe=None, modo="enlace", cuerpo=None):
            aviso = _avisos(list(errores), False)
            sub = RUTA_FORMULARIO[seccion]
            if seccion == "imagen":
                cuerpo = vista_origen(perfil, d, modo=modo, informe=informe, conexion=conexion)
                self._enviar(_cascara(perfil, actuales, "origen", "Origen y desencadenadores", cuerpo, aviso,
                                      formulario=True, **_recursos(consola_llaves))); return
            if seccion == "dominios":
                self._enviar(_cascara(perfil, actuales, "dominios", "Dominios y rutas", vista_dominios(perfil, d),
                                      aviso, formulario=True)); return
            if cuerpo is None:
                cuerpo = {"despliegue": vista_general, "variables": vista_variables,
                          "limites": vista_limites}[seccion](perfil, d)
            self._enviar(_cascara(perfil, actuales, "ajustes", dict(SUB_AJUSTES)[sub],
                                  vista_ajustes(perfil, d, sub, cuerpo), aviso, formulario=True))

        if seccion == "configuracion":
            texto = form.get("contenido", [""])[0]
            d, errores = validar_yaml_crudo(texto, perfil["plan"])
            if not errores:
                errores = recursos_de_otros(d, perfil["namespace"])
            if not errores:
                try:
                    escribir_valores(perfil["archivo"], d, perfil["nombre"])
                except Exception as err:
                    errores = ["No se pudo guardar: %s" % err]
            if errores:
                responder(actuales, errores, cuerpo=vista_yaml(perfil, actuales, texto, editando=True))
                return
            print("[%s] %s edito su configuracion como texto" % (self.log_date_time_string(), usuario), flush=True)
            self._enviar("", 303, redirigir="%s/ajustes/yaml?ok=1" % base_de(d))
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
                            "auto": form.get("repo_auto", ["off"])[0] == "on",
                            "privado": bool(elegido.get("privado"))}
            else:
                conexion = {"url": (form.get("repo_url", [""])[0] or "").strip(),
                            "rama": (form.get("repo_rama", [""])[0] or "").strip(),
                            "auto": form.get("repo_auto", ["off"])[0] == "on",
                            "privado": form.get("repo_privado", ["off"])[0] == "on"}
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
            if not errores and conexion.get("privado"):
                # Un repositorio privado solo se conecta con la llave ya verificada en GitHub.
                estado = None
                if consola_llaves is not None:
                    try:
                        estado = consola_llaves.estado_llave(perfil, url)
                    except Exception:
                        estado = None
                if not estado or estado.get("estado") != "verificada":
                    conexion["url"] = url
                    errores.append("Este repositorio es privado. Genere la llave de despliegue, agréguela en "
                                   "GitHub y pulse Comprobar acceso; cuando quede verificada, guarde de nuevo.")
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
                  % (self.log_date_time_string(), usuario, nombre_archivo[:40],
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
                guardar_conexion(perfil, conexion["url"], conexion["rama"], conexion["auto"],
                                 conexion.get("privado", False))
            escribir_valores(perfil["archivo"], d, perfil["nombre"])
        except Exception as err:
            responder(d, ["No se pudo guardar: %s" % err], informe=informe, modo=modo); return
        print("[%s] %s guardo la seccion '%s'"
              % (self.log_date_time_string(), usuario, seccion), flush=True)
        # Si cambio el nombre de la aplicacion, la ruta del proyecto cambia con el.
        self._enviar("", 303, redirigir="%s/%s?ok=1" % (base_de(d), RUTA_FORMULARIO[seccion]))

    def _redesplegar(self, form):
        """Deja una marca que el watcher recoge en la siguiente vuelta (segundos)."""
        r = self._cliente(form)
        if not r:
            return
        perfil, d = r
        marca = os.path.join(os.path.dirname(perfil["archivo"]), "redesplegar")
        try:
            with open(marca, "w", encoding="utf-8") as fh:
                fh.write(datetime.datetime.now().isoformat(timespec="seconds"))
        except Exception as err:
            print("[%s] %s no pudo solicitar redespliegue: %s"
                  % (self.log_date_time_string(), perfil["usuario"], err), flush=True)
            self._enviar("", 303, redirigir="%s/despliegues" % perfil["base"]); return
        print("[%s] %s solicito un redespliegue" % (self.log_date_time_string(), perfil["usuario"]), flush=True)
        self._enviar("", 303, redirigir="%s/despliegues?redespliegue=1" % perfil["base"])

    def _revertir(self, form, slug, ident):
        """
        Pide al watcher una reversion. Solo se acepta una entrada del historial
        del cliente de la sesion que estuvo activa; el archivo se escribe en SU
        carpeta y lleva solo la revision. El watcher decide el release y el
        namespace por la carpeta y vuelve a comprobarlo todo con Helm.
        """
        r = self._cliente(form)
        if not r:
            return
        perfil, d = r
        if slug != slug_de(d):
            self._no_encontrado(perfil, d); return
        historial, i = _buscar_entrada(perfil, ident)
        if i is None or not es_revertible(historial, i):
            self._no_encontrado(perfil, d); return
        carpeta = os.path.dirname(perfil["archivo"])
        pedido = {"revision": _revision(historial[i]), "id": ident,
                  "solicitado": datetime.datetime.now().isoformat(timespec="seconds")}
        import tempfile
        fd, tmp = tempfile.mkstemp(prefix=".revertir-", suffix=".json", dir=carpeta)
        # mkstemp crea el archivo con 600. Con 640 lo leen el watcher y los servicios
        # (paas-admin, miembro de paas-edicion); el grupo lo hereda de la carpeta 2770.
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o640)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(pedido, fh)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, os.path.join(carpeta, "revertir.json"))
        except Exception as err:
            try:
                os.remove(tmp)
            except OSError:
                pass
            print("[%s] %s no pudo solicitar la reversion: %s"
                  % (self.log_date_time_string(), perfil["usuario"], err), flush=True)
            self._enviar("", 303, redirigir="%s/despliegues" % perfil["base"]); return
        print("[%s] %s solicito revertir a la revision %d"
              % (self.log_date_time_string(), perfil["usuario"], pedido["revision"]), flush=True)
        self._enviar("", 303, redirigir="%s/despliegues?revertir=1" % perfil["base"])

    def _url_panel(self):
        base = os.environ.get("PAAS_URL_PANEL", "").rstrip("/")
        if base:
            return base
        host = re.sub(r"[^A-Za-z0-9.:\-\[\]]", "", self.headers.get("Host", ""))[:120] or "localhost"
        return "http://" + host

    def _miembros(self, perfil, d, consulta, errores=None, nuevo=None):
        cuerpo = vista_miembros(perfil, d, nuevo)
        aviso = _avisos(errores or [], consulta.get("ok", ["0"])[0] == "1")
        self._enviar(_cascara(perfil, d, "ajustes", "Miembros", vista_ajustes(perfil, d, "ajustes/miembros", cuerpo),
                              aviso), 400 if errores else 200)

    def _miembros_post(self, form, slug, resto):
        r = self._cliente(form, capacidad="miembros")
        if not r:
            return
        perfil, d = r
        if slug != slug_de(d):
            self._no_encontrado(perfil, d); return
        valor = lambda k: (form.get(k, [""])[0] or "").strip()
        if resto == "invitar":
            token, errores = crear_invitacion(perfil, valor("rol"), valor("correo"))
            if errores:
                self._miembros(perfil, d, {}, errores=errores); return
            enlace = "%s/invitacion/%s" % (self._url_panel(), token)
            enviado = enviar_invitacion(valor("correo"), enlace, perfil["nombre"], valor("rol"))
            print("[%s] %s invito a un %s" % (self.log_date_time_string(), perfil["usuario"], valor("rol")), flush=True)
            self._miembros(perfil, d, {}, nuevo={"enlace": enlace, "correo": valor("correo"), "enviado": enviado,
                                                 "rol": valor("rol")}); return
        m = re.fullmatch(r"invitaciones/([0-9a-f]{64})/revocar", resto)
        if m:
            errores = revocar_invitacion(perfil, m.group(1))
        else:
            m = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._\-]{0,62})/(rol|quitar)", resto)
            if not m:
                self._no_encontrado(perfil, d); return
            errores = (cambiar_rol(perfil, m.group(1), valor("rol")) if m.group(2) == "rol"
                       else quitar_miembro(perfil, m.group(1), valor("confirmar")))
        if errores:
            self._miembros(perfil, d, {}, errores=errores); return
        print("[%s] %s cambio el equipo (%s)" % (self.log_date_time_string(), perfil["usuario"], resto), flush=True)
        self._enviar("", 303, redirigir="%s/ajustes/miembros?ok=1" % perfil["base"])

    def _invitacion(self, token, errores=None, previo=None):
        ip = self.client_address[0]
        espera = bloqueado(ip)
        if espera:
            self._enviar(pagina_invitacion(None, None, ["Demasiados intentos. Intente de nuevo en %d segundos." % espera]),
                         429); return
        hallada = buscar_invitacion(token)
        if not hallada:
            fallo_login(ip)
            self._enviar(pagina_invitacion(None, None), 404); return
        proyecto, _, inv = hallada
        nombre = cargar_registro().get(proyecto, {}).get("nombre", proyecto)
        self._enviar(pagina_invitacion(nombre, inv, errores, previo), 400 if errores else 200)

    def _aceptar(self, token, form):
        ip = self.client_address[0]
        if bloqueado(ip):
            self._invitacion(token); return
        valor = lambda k: form.get(k, [""])[0] or ""
        if not buscar_invitacion(token):
            fallo_login(ip)
            self._enviar(pagina_invitacion(None, None), 404); return
        usuario, errores = aceptar_invitacion(token, valor("usuario"), valor("nombre"),
                                              valor("contrasena"), valor("contrasena2"))
        if errores:
            self._invitacion(token, errores, {"usuario": valor("usuario").strip(), "nombre": valor("nombre").strip()})
            return
        sesion = crear_sesion(usuario)
        print("[%s] %s acepto una invitacion desde %s" % (self.log_date_time_string(), usuario, ip), flush=True)
        self._enviar("", 303, redirigir="/",
                     cookie="paas_sesion=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Strict" % (sesion, DURACION_SESION))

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
        self._enviar("", 303, redirigir="/admin" if es_admin(c) else "/",
                     cookie="paas_sesion=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Strict"
                            % (token, DURACION_SESION))


# ============================================================ administracion
GRUPO_EDICION = os.environ.get("PAAS_GRUPO_EDICION", "paas-edicion")


def preparar_carpeta_cliente(carpeta):
    """
    La carpeta de un cliente nuevo nace 2770 con el grupo paas-edicion: el panel
    crea archivos en ella y el watcher (paas-admin, miembro del grupo) los lee.
    """
    try:
        os.makedirs(carpeta, exist_ok=True)
        try:
            import grp
            os.chown(carpeta, -1, grp.getgrnam(GRUPO_EDICION).gr_gid)
        except (ImportError, KeyError):
            pass
        os.chmod(carpeta, 0o2770)
    except OSError as err:
        print("  AVISO: no se pudo preparar %s (%s). Ejecute scripts/activar-servicios.sh como root."
              % (carpeta, err.strerror or err))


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
    preparar_carpeta_cliente(os.path.dirname(archivo))
    print("\n  Cliente '%s' registrado en %s" % (usuario, REGISTRO))


def crear_admin():
    """Una cuenta de administracion: solo lectura, sin namespace, sin archivo y sin plan."""
    import getpass
    reg = cargar_registro()
    print("Registro de un administrador\n")
    usuario = input("  usuario            : ").strip()
    if not SEGURO.match(usuario):
        print("  El usuario solo admite letras, numeros, punto, guion y guion bajo."); return
    if usuario in reg:
        print("  Ese usuario ya existe."); return
    nombre = input("  nombre             : ").strip() or usuario
    clave = getpass.getpass("  contrasena         : ")
    if len(clave) < 8:
        print("  La contrasena debe tener al menos 8 caracteres."); return
    if clave != getpass.getpass("  repita contrasena  : "):
        print("  Las contrasenas no coinciden."); return
    sal, h = hashear(clave)
    reg[usuario] = {"nombre": nombre, "rol": "administrador", "sal": sal, "hash": h,
                    "creado": datetime.datetime.now().isoformat(timespec="seconds")}
    guardar_registro(reg)
    print("\n  Administrador '%s' registrado en %s" % (usuario, REGISTRO))


def listar_clientes():
    reg = cargar_registro()
    if not reg:
        print("No hay clientes registrados."); return
    print("%-16s %-14s %-16s %-22s %-18s %s" % ("USUARIO", "ROL", "PROYECTO", "NOMBRE", "NAMESPACE", "PLAN"))
    for u, c in reg.items():
        if es_admin(c):
            print("%-16s %-14s %-16s %-22s %-18s %s" % (u, "administrador", "-", c.get("nombre", "")[:22], "-", "-"))
            continue
        m = membresia(u, reg)
        if c.get("proyecto") and c.get("proyecto") != u:
            print("%-16s %-14s %-16s %-22s %-18s %s" % (u, m[1] if m else "sin acceso", c["proyecto"],
                                                        c.get("nombre", "")[:22], "-", "-"))
            continue
        p = c["plan"]
        print("%-16s %-14s %-16s %-22s %-18s %d replicas · %d rpm · %d conex."
              % (u, m[1] if m else "sin acceso", u, c["nombre"][:22], c["namespace"], p["maxReplicas"],
                 p["maxRpm"], p["maxConexiones"]))


if __name__ == "__main__":
    if "--crear-cliente" in sys.argv:
        crear_cliente(); sys.exit(0)
    if "--crear-admin" in sys.argv:
        crear_admin(); sys.exit(0)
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
