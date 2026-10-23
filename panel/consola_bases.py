"""
Pantalla de bases de datos administradas (pestaña del proyecto).

El panel solo escribe el estado DESEADO en la carpeta del cliente de la
sesion (bases.json: nombre, motor y prefijo de las variables). El watcher crea,
espera y elimina las bases en el cluster y deja el estado REAL en la zona del
administrador (BASES/<ns>/estado.json), que aqui solo se lee.

El namespace sale siempre del perfil de la sesion y el nombre de la base se
valida con NOMBRE_BASE antes de construir cualquier ruta: ni "../" ni el
nombre de una base de otro inquilino llegan a leer un archivo ajeno.
"""

import os
import sys
import re
import json
import html
import stat
import datetime
import tempfile

BASES = os.environ.get("PAAS_BASES", "/opt/paas/bases")
SEGURO_NS = re.compile(r"^[a-z0-9-]{1,63}$")
NOMBRE_BASE = re.compile(r"^[a-z][a-z0-9-]{1,20}[a-z0-9]$")
PREFIJO_BASE = re.compile(r"^[A-Z](?:[A-Z0-9_]{0,18}[A-Z0-9])?$")
MAX_BASES = 2
CLAVES = ("HOST", "PORT", "NAME", "USER", "PASSWORD", "URL")
MOTORES = {"postgresql": "PostgreSQL 16", "mysql": "MySQL 8.4", "redis": "Redis 7.4"}
PERSISTENCIA = {
    True: "Activada: los datos sobreviven a reinicios y redespliegues (útil para sesiones).",
    False: "Desactivada: Redis guarda todo en memoria y se vacía al reiniciar (adecuado para caché, "
           "más rápido y sin consumir disco).",
}
ESTADOS = {
    "pendiente": ("curso", "En cola"),
    "creando": ("curso", "Creando"),
    "inicializando": ("curso", "Inicializando"),
    "disponible": ("ok", "Disponible"),
    "error": ("fallo", "Error"),
    "eliminando": ("neutro", "Eliminando"),
}
EXPLICA = {
    "pendiente": "La plataforma la creará en unos segundos.",
    "creando": "Se están creando el volumen, el Secret y el motor.",
    "inicializando": "El motor está arrancando. La base no se usa ni se inyecta hasta que responda.",
    "eliminando": "Se están borrando el motor, el volumen y el Secret.",
}


class ErrorLectura(Exception):
    pass


def _ns(perfil):
    ns = str(perfil.get("namespace", ""))
    if not SEGURO_NS.match(ns):
        raise ErrorLectura("La cuenta no tiene un espacio válido.")
    return ns


def _registrar(ruta, motivo):
    """El cliente ve un mensaje general; el motivo real queda en la bitacora del panel."""
    print("[bases de datos] %s: %s" % (ruta, motivo), file=sys.stderr, flush=True)


def _leer(ruta, maximo=256 * 1024):
    """Bytes del archivo, None si no existe. Sin seguir enlaces y con tope de tamaño."""
    banderas = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_BINARY", 0))
    try:
        fd = os.open(ruta, banderas)
    except FileNotFoundError:
        return None
    except OSError as err:
        _registrar(ruta, "no se pudo abrir (%s)" % (err.strerror or err))
        raise ErrorLectura("No se pudo leer el estado de las bases.")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximo:
            _registrar(ruta, "no es un archivo regular o supera %d bytes" % maximo)
            raise ErrorLectura("El estado de las bases no es válido.")
        return os.read(fd, maximo + 1)
    finally:
        os.close(fd)


def _json(ruta, maximo=256 * 1024):
    datos = _leer(ruta, maximo)
    if datos is None:
        return None
    try:
        return json.loads(datos.decode("utf-8"))
    except ValueError as err:
        _registrar(ruta, "JSON dañado (%s)" % err)
        raise ErrorLectura("El estado de las bases está dañado.")


def variables(prefijo):
    return ["%s_%s" % (prefijo, k) for k in CLAVES]


def deseadas(perfil):
    datos = _json(os.path.join(os.path.dirname(perfil["archivo"]), "bases.json"), 16 * 1024)
    lista = datos.get("bases") if isinstance(datos, dict) else []
    return [b for b in (lista or []) if isinstance(b, dict) and NOMBRE_BASE.match(str(b.get("nombre", "")))]


def estado_real(ns):
    datos = _json(os.path.join(BASES, ns, "estado.json"))
    bases = datos.get("bases") if isinstance(datos, dict) else None
    return {k: v for k, v in (bases or {}).items() if isinstance(v, dict) and NOMBRE_BASE.match(k)}


def credenciales(ns, nombre):
    if not SEGURO_NS.match(ns) or not NOMBRE_BASE.match(nombre or ""):
        return None
    datos = _json(os.path.join(BASES, ns, nombre + ".json"), 16 * 1024)
    return datos if isinstance(datos, dict) else None


def _env_del_cliente(perfil):
    """Nombres de las variables que el cliente ya define en su values.yaml."""
    try:
        texto = (_leer(perfil["archivo"], 64 * 1024) or b"").decode("utf-8", "replace")
    except ErrorLectura:
        return set()
    return set(re.findall(r'^\s*-\s*name:\s*"?([A-Za-z_][A-Za-z0-9_]*)"?\s*$', texto, re.M))


def listado(perfil):
    """Las bases del cliente con su estado: lo deseado cruzado con lo real."""
    ns = _ns(perfil)
    pedidas = deseadas(perfil)
    try:
        real = estado_real(ns)
    except ErrorLectura:
        # Sin bases pedidas no hace falta el estado real: la pantalla muestra el
        # estado vacio con el formulario para crear (el motivo ya quedo registrado).
        if not pedidas:
            return []
        raise
    filas, vistas = [], set()
    for b in pedidas:
        nombre = b["nombre"]
        vistas.add(nombre)
        info = dict(real.get(nombre) or {})
        info.setdefault("estado", "pendiente")
        info.setdefault("motor", b.get("motor"))
        info.setdefault("prefijo", b.get("prefijo", "DB"))
        if b.get("motor") == "redis":
            info.setdefault("persistencia", b.get("persistencia", True) is not False)
        info["nombre"] = nombre
        filas.append(info)
    for nombre, info in sorted(real.items()):
        if nombre not in vistas:
            filas.append(dict(info, nombre=nombre, estado="eliminando"))
    return filas


def _escribir_deseadas(perfil, lista):
    carpeta = os.path.dirname(perfil["archivo"])
    fd, tmp = tempfile.mkstemp(prefix=".bases-", suffix=".json", dir=carpeta)
    # mkstemp crea el archivo con 600. Con 640 lo leen el watcher y los servicios
    # (paas-admin, miembro de paas-edicion); el grupo lo hereda de la carpeta 2770.
    if hasattr(os, "fchmod"):
        os.fchmod(fd, 0o640)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"bases": lista}, fh, indent=2, ensure_ascii=False)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, os.path.join(carpeta, "bases.json"))
        tmp = None
    finally:
        if tmp:
            try:
                os.remove(tmp)
            except OSError:
                pass


def _campo(form, clave):
    valor = form.get(clave, [""])
    return (valor[0] if isinstance(valor, list) and valor else str(valor or "")).strip()


def crear(perfil, form):
    """Agrega la base al estado deseado. Devuelve la lista de errores (vacía si se aceptó)."""
    nombre = _campo(form, "nombre").lower()
    motor = _campo(form, "motor")
    prefijo = _campo(form, "prefijo") or "DB"
    errores = []
    if not NOMBRE_BASE.match(nombre):
        errores.append("El nombre debe tener de 3 a 22 caracteres: minúsculas, números y guion, "
                       "empezando por una letra.")
    if motor not in MOTORES:
        errores.append("Elija PostgreSQL, MySQL o Redis.")
    # Solo Redis puede ir sin volumen; el formulario envia "si" o "no".
    persistencia = _campo(form, "persistencia") != "no"
    if not PREFIJO_BASE.match(prefijo):
        errores.append("El prefijo debe empezar por una letra mayúscula y usar solo mayúsculas, números "
                       "y guion bajo, sin guion bajo al final (hasta 20 caracteres).")
    try:
        ns = _ns(perfil)
        actuales = deseadas(perfil)
        real = estado_real(ns)
    except ErrorLectura as err:
        return [str(err)]
    if len(actuales) >= MAX_BASES:
        errores.append("Su plan admite %d bases de datos." % MAX_BASES)
    if any(b["nombre"] == nombre for b in actuales) or nombre in real:
        errores.append("Ya existe una base llamada %s (o todavía se está eliminando)." % nombre)
    if any(b.get("prefijo", "DB") == prefijo for b in actuales):
        errores.append("Otra de sus bases ya usa el prefijo %s." % prefijo)
    choques = sorted(set(variables(prefijo)) & _env_del_cliente(perfil))
    if choques:
        errores.append("Su configuración ya define %s. Quite esas variables en Ajustes o elija otro "
                       "prefijo." % ", ".join(choques))
    if errores:
        return errores
    nueva = {"nombre": nombre, "motor": motor, "prefijo": prefijo,
             "creada": datetime.datetime.now().isoformat(timespec="seconds")}
    if motor == "redis":
        nueva["persistencia"] = persistencia
    actuales.append(nueva)
    try:
        _escribir_deseadas(perfil, [{k: b[k] for k in ("nombre", "motor", "prefijo", "persistencia", "creada")
                                     if k in b} for b in actuales])
    except OSError as err:
        return ["No se pudo guardar: %s" % err]
    return []


def eliminar(perfil, nombre, form):
    """Quita la base del estado deseado. Exige escribir su nombre para confirmar."""
    if not NOMBRE_BASE.match(nombre or ""):
        return ["Esa base no existe."]
    try:
        actuales = deseadas(perfil)
    except ErrorLectura as err:
        return [str(err)]
    if not any(b["nombre"] == nombre for b in actuales):
        return ["Esa base no existe."]
    if _campo(form, "confirmar") != nombre:
        return ["Escriba %s para confirmar la eliminación." % nombre]
    try:
        _escribir_deseadas(perfil, [{k: b[k] for k in ("nombre", "motor", "prefijo", "persistencia", "creada")
                                     if k in b} for b in actuales if b["nombre"] != nombre])
    except OSError as err:
        return ["No se pudo guardar: %s" % err]
    return []


# ------------------------------------------------------------ vistas
def _motor(fila):
    texto = MOTORES.get(fila.get("motor"), str(fila.get("motor", "")))
    if fila.get("motor") == "redis":
        texto += " con persistencia" if fila.get("persistencia", True) is not False else " solo en memoria"
    return texto


def _insignia(estado):
    clase, texto = ESTADOS.get(estado, ("neutro", estado))
    return '<span class="insignia %s">%s</span>' % (clase, html.escape(texto))


def _hace(iso):
    try:
        s = int((datetime.datetime.now() - datetime.datetime.fromisoformat(iso)).total_seconds())
    except (TypeError, ValueError):
        return ""
    if s < 60:
        return "hace %d s" % max(s, 0)
    if s < 3600:
        return "hace %d min" % (s // 60)
    if s < 86400:
        return "hace %d h" % (s // 3600)
    return "hace %d días" % (s // 86400)


def _formulario(perfil, errores, previo):
    e = html.escape
    previo = previo or {}
    prefijo = previo.get("prefijo") or "DB"
    opciones = "".join('<option value="%s"%s>%s</option>'
                       % (k, " selected" if previo.get("motor", "postgresql") == k else "", e(v))
                       for k, v in MOTORES.items())
    avisos = ""
    if errores:
        avisos = ('<div class="aviso-error" role="alert"><ul>%s</ul></div>'
                  % "".join("<li>%s</li>" % e(x) for x in errores))
    return """<form class="tarjeta bd-crear" method="post" action="%(accion)s" id="bd-crear">
  <input type="hidden" name="csrf" value="%(csrf)s">
  <h3>Crear una base de datos</h3>
  %(avisos)s
  <div class="bd-campos">
    <label class="bd-campo"><span>Nombre</span>
      <input type="text" name="nombre" value="%(nombre)s" required pattern="[a-z][a-z0-9\\-]{1,20}[a-z0-9]"
             maxlength="22" autocomplete="off" spellcheck="false" placeholder="principal">
      <small>Minúsculas, números y guion. No se puede cambiar después.</small></label>
    <label class="bd-campo"><span>Motor</span><select name="motor" id="bd-motor">%(opciones)s</select></label>
    <label class="bd-campo"><span>Prefijo de las variables</span>
      <input type="text" name="prefijo" value="%(prefijo)s" required pattern="[A-Z](?:[A-Z0-9_]{0,18}[A-Z0-9])?"
             maxlength="20" autocomplete="off" spellcheck="false" id="bd-prefijo">
      <small>Su aplicación recibirá: <code id="bd-vista">%(vista)s</code></small></label>
  </div>
  <fieldset class="bd-persistencia" id="bd-persistencia"%(ocultar_redis)s>
    <legend>Persistencia (solo Redis)</legend>
    <label class="bd-opcion"><input type="radio" name="persistencia" value="si"%(si)s>
      <span><b>Activada</b>%(texto_si)s</span></label>
    <label class="bd-opcion"><input type="radio" name="persistencia" value="no"%(no)s>
      <span><b>Desactivada</b>%(texto_no)s</span></label>
  </fieldset>
  <div class="bd-pie"><span>La base queda disponible cuando el motor responde; hasta entonces no se
    inyecta en su aplicación.</span>
    <button class="btn btn-primario" type="submit">Crear base de datos</button></div>
</form>""" % {"accion": e(perfil["base"] + "/bases"), "csrf": e(perfil.get("csrf", "")),
              "avisos": avisos, "nombre": e(previo.get("nombre", "")), "opciones": opciones,
              "prefijo": e(prefijo), "vista": e(", ".join(variables(prefijo))),
              "ocultar_redis": "" if previo.get("motor") == "redis" else ' data-solo-redis="1"',
              "si": "" if previo.get("persistencia") == "no" else " checked",
              "no": " checked" if previo.get("persistencia") == "no" else "",
              "texto_si": e(PERSISTENCIA[True][len("Activada:"):]),
              "texto_no": e(PERSISTENCIA[False][len("Desactivada:"):])}


def vista_bases(perfil, d, consulta, errores=None, previo=None):
    e = html.escape
    try:
        filas = listado(perfil)
    except ErrorLectura as err:
        return '<div class="aviso-error" role="alert">%s</div>' % e(str(err))
    pendiente = any(f["estado"] in ("pendiente", "creando", "inicializando", "eliminando") for f in filas)
    if filas:
        items = []
        for f in filas:
            nota = f.get("mensaje") if f["estado"] == "error" else EXPLICA.get(f["estado"], "")
            if f["estado"] == "disponible":
                nota = "Inyectada en su aplicación como %s_*" % f.get("prefijo", "DB")
            items.append(
                '<li class="bd-fila"><div><a class="bd-nombre" href="%s">%s</a>'
                '<div class="bd-meta">%s · prefijo <code>%s</code>%s</div>%s</div>%s</li>'
                % (e(perfil["base"] + "/bases/" + f["nombre"]), e(f["nombre"]),
                   e(_motor(f)), e(str(f.get("prefijo", "DB"))),
                   (" · " + e(_hace(f.get("desde", "")))) if f.get("desde") else "",
                   ('<p class="bd-nota">%s</p>' % e(nota)) if nota else "", _insignia(f["estado"])))
        lista = '<ul class="tarjeta bd-lista"%s>%s</ul>' % (
            ' data-bd-pendiente="1"' if pendiente else "", "".join(items))
    else:
        lista = ('<div class="tarjeta vacio"><b>Todavía no tiene bases de datos</b>'
                 '<p>Cree una y la plataforma inyectará sus credenciales en su aplicación como '
                 'variables de entorno, sin escribirlas en su configuración.</p></div>')
    activas = len([f for f in filas if f["estado"] != "eliminando"])
    if activas >= MAX_BASES:
        formulario = ('<p class="bd-tope">Su plan admite %d bases de datos. Elimine una para crear otra.</p>'
                      % MAX_BASES)
    else:
        formulario = _formulario(perfil, errores, previo)
    return '<div class="bd">%s%s</div>' % (lista, formulario)


def vista_base(perfil, d, nombre, errores=None):
    """Detalle de una base del cliente de la sesión; None si no es suya o no existe."""
    e = html.escape
    if not NOMBRE_BASE.match(nombre or ""):
        return None
    try:
        fila = next((f for f in listado(perfil) if f["nombre"] == nombre), None)
    except ErrorLectura as err:
        return '<div class="aviso-error" role="alert">%s</div>' % e(str(err))
    if fila is None:
        return None
    estado = fila["estado"]
    prefijo = str(fila.get("prefijo", "DB"))
    nota = fila.get("mensaje") if estado == "error" else EXPLICA.get(estado, "")
    conexion = ""
    if estado == "disponible":
        try:
            cred = credenciales(_ns(perfil), nombre) or {}
        except ErrorLectura:
            cred = {}
        filas_cred = "".join('<dt>%s</dt><dd><code>%s</code></dd>' % (e(k), e(str(cred.get(k, ""))))
                             for k in ("HOST", "PORT", "NAME", "USER"))
        secreto = ""
        if not perfil.get("ver_credenciales", True):
            secreto = ('<dt>PASSWORD</dt><dd>Su rol no permite ver la contraseña. '
                       'Pídasela al propietario del proyecto.</dd>')
        elif cred.get("PASSWORD"):
            secreto = """<dt>PASSWORD</dt><dd class="bd-secreto">
  <input type="password" readonly value="%s" id="bd-clave" aria-label="Contraseña">
  <button type="button" class="btn btn-linea btn-chico" data-bd-mostrar="bd-clave" aria-pressed="false">Mostrar</button>
  <button type="button" class="btn btn-linea btn-chico" data-bd-copiar="bd-clave">Copiar</button></dd>""" % e(cred["PASSWORD"])
        conexion = ('<section class="tarjeta"><h3>Conexión</h3><dl class="bd-datos">%s%s</dl>'
                    '<p class="bd-nota">La contraseña vive en el Secret <code>db-%s</code> de su espacio; '
                    'su archivo de configuración no la contiene.</p></section>'
                    % (filas_cred, secreto, e(nombre)))
    elif estado in ("pendiente", "creando", "inicializando"):
        conexion = ('<section class="tarjeta" data-bd-pendiente="1"><h3>Conexión</h3>'
                    '<p class="bd-nota">Las credenciales se muestran cuando la base está disponible.</p></section>')
    vars_html = "".join("<li><code>%s</code></li>" % e(v) for v in variables(prefijo))
    eliminar_html = ""
    if estado != "eliminando":
        avisos = ""
        if errores:
            avisos = ('<div class="aviso-error" role="alert"><ul>%s</ul></div>'
                      % "".join("<li>%s</li>" % e(x) for x in errores))
        eliminar_html = """<form class="tarjeta bd-eliminar" method="post" action="%(accion)s">
  <input type="hidden" name="csrf" value="%(csrf)s">
  <h3>Eliminar la base</h3>
  %(avisos)s
  <p>Se borran el motor, el volumen con todos los datos y el Secret, y las variables se retiran de su
     aplicación con un nuevo despliegue. No se puede deshacer.</p>
  <label class="bd-campo"><span>Escriba <b>%(nombre)s</b> para confirmar</span>
    <input type="text" name="confirmar" autocomplete="off" spellcheck="false" required></label>
  <button class="btn bd-peligro" type="submit">Eliminar %(nombre)s</button>
</form>""" % {"accion": e(perfil["base"] + "/bases/" + nombre + "/eliminar"),
              "csrf": e(perfil.get("csrf", "")), "nombre": e(nombre), "avisos": avisos}
    redis = ""
    if fila.get("motor") == "redis":
        persiste = fila.get("persistencia", True) is not False
        redis = ('<section class="tarjeta"><h3>Redis</h3><p class="bd-nota">%s</p>'
                 '<p class="bd-nota">En Redis, <code>%s_NAME</code> es el número de base lógica (0) y '
                 '<code>%s_USER</code> es el usuario predeterminado (default). Para cambiar la '
                 'persistencia, elimine la base y créela de nuevo.</p></section>'
                 % (e(PERSISTENCIA[persiste]), e(prefijo), e(prefijo)))
    return """<div class="bd">
<section class="tarjeta bd-cabeza"><div><h3>%(nombre)s</h3>
  <div class="bd-meta">%(motor)s%(desde)s</div></div>%(insignia)s</section>
%(nota)s
%(conexion)s
%(redis)s
<section class="tarjeta"><h3>Variables en su aplicación</h3>
  <ul class="bd-vars">%(vars)s</ul>
  <p class="bd-nota">%(inyeccion)s El prefijo <code>%(prefijo)s</code> no se puede cambiar: para usar
     otro, elimine la base y créela de nuevo.</p></section>
%(eliminar)s
<p><a href="%(volver)s">Volver a las bases de datos</a></p>
</div>""" % {"nombre": e(nombre), "motor": e(_motor(fila)), "redis": redis,
             "desde": (" · " + e(_hace(fila.get("desde", "")))) if fila.get("desde") else "",
             "insignia": _insignia(estado),
             "nota": ('<p class="bd-estado %s">%s</p>' % ("fallo" if estado == "error" else "", e(nota))) if nota else "",
             "conexion": conexion, "vars": vars_html, "prefijo": e(prefijo),
             "inyeccion": ("Se inyectan con secretKeyRef desde el Secret." if estado == "disponible"
                           else "Se inyectarán cuando la base esté disponible."),
             "eliminar": eliminar_html, "volver": e(perfil["base"] + "/bases")}


CSS = r"""
.bd{display:flex;flex-direction:column;gap:16px}
.bd h3{font-size:16px;font-weight:600;margin:0 0 12px}
.bd-lista{list-style:none;margin:0;padding:0}
.bd-fila{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;padding:14px 16px;
border-bottom:1px solid var(--borde)}
.bd-fila:last-child{border-bottom:0}
.bd-nombre{font-weight:600;color:var(--texto)}
.bd-meta{font-size:13px;color:var(--suave);margin-top:2px}
.bd-meta code,.bd-nota code,.bd-vars code{font-family:var(--mono);font-size:12.5px}
.bd-nota{font-size:13px;color:var(--suave);margin:6px 0 0}
.bd-estado{margin:0;padding:10px 14px;border-radius:var(--r-carta);background:var(--ambar-fondo);color:var(--ambar);font-size:14px}
.bd-estado.fallo{background:var(--rojo-fondo);color:var(--rojo)}
.bd-cabeza{display:flex;justify-content:space-between;align-items:flex-start;gap:12px}
.bd-cabeza h3{margin:0}
.bd-campos{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px}
.bd-campo{display:flex;flex-direction:column;gap:6px;font-size:14px}
.bd-campo>span{font-weight:500}
.bd-campo small{font-size:12.5px;color:var(--suave)}
.bd input[type=text],.bd select{min-height:40px;padding:8px 12px;border:1px solid var(--borde-fuerte);
border-radius:var(--r-campo);font:inherit;background:var(--canvas);color:var(--texto);width:100%}
.bd-pie{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;margin-top:16px;
font-size:13px;color:var(--suave)}
.bd-pie span{flex:1 1 280px}
.bd-tope{font-size:14px;color:var(--suave);margin:0}
.bd-datos{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:8px 16px;margin:0;font-size:14px}
.bd-datos dt{color:var(--suave);font-family:var(--mono);font-size:12.5px;padding-top:2px}
.bd-datos dd{margin:0;min-width:0;overflow-wrap:anywhere}
.bd-secreto{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.bd-secreto input{flex:1 1 180px;min-height:36px;padding:6px 10px;border:1px solid var(--borde);
border-radius:var(--r-campo);font-family:var(--mono);font-size:13px;background:var(--papel);color:var(--texto)}
.bd-vars{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;gap:8px}
.bd-vars li{padding:4px 10px;border:1px solid var(--borde);border-radius:var(--r-tag);background:var(--papel)}
.bd-eliminar p{font-size:14px;color:var(--suave);margin:0 0 12px}
.bd-eliminar .bd-campo{margin-bottom:12px;max-width:360px}
.bd-persistencia{border:1px solid var(--borde);border-radius:var(--r-carta);padding:12px 14px;margin:16px 0 0;
display:flex;flex-direction:column;gap:10px}
.bd-persistencia legend{font-size:14px;font-weight:500;padding:0 4px}
.bd-opcion{display:flex;gap:10px;align-items:flex-start;font-size:13.5px;color:var(--suave);cursor:pointer}
.bd-opcion input{margin-top:3px;accent-color:var(--accion);width:16px;height:16px}
.bd-opcion b{display:block;color:var(--texto);font-weight:600}
.bd-peligro{background:var(--rojo);color:#fff;border:1px solid var(--rojo)}
.bd-peligro:hover{background:#991b1b}
@media (max-width:640px){.bd .btn{min-height:44px}.bd-fila{flex-direction:column}}
"""

JS = r"""
(function(){
  var p=document.getElementById('bd-prefijo'),v=document.getElementById('bd-vista');
  var claves=['HOST','PORT','NAME','USER','PASSWORD','URL'];
  if(p&&v){p.addEventListener('input',function(){
    var pos=p.selectionStart;p.value=p.value.toUpperCase();try{p.setSelectionRange(pos,pos);}catch(e){}
    var x=p.value.trim()||'DB';
    v.textContent=claves.map(function(k){return x+'_'+k;}).join(', ');
  });}
  // La persistencia solo aplica a Redis: sin JS el bloque se ve siempre, con su rotulo.
  var motor=document.getElementById('bd-motor'),pers=document.getElementById('bd-persistencia');
  function verPers(){if(motor&&pers)pers.hidden=motor.value!=='redis';}
  if(motor&&pers){motor.addEventListener('change',verPers);verPers();}
  document.addEventListener('click',function(ev){
    var m=ev.target.closest('[data-bd-mostrar]'),c=ev.target.closest('[data-bd-copiar]');
    if(m){var i=document.getElementById(m.getAttribute('data-bd-mostrar'));var ver=i.type==='password';
      i.type=ver?'text':'password';m.textContent=ver?'Ocultar':'Mostrar';m.setAttribute('aria-pressed',String(ver));}
    if(c){var j=document.getElementById(c.getAttribute('data-bd-copiar'));
      if(navigator.clipboard){navigator.clipboard.writeText(j.value).then(function(){c.textContent='Copiada';
        setTimeout(function(){c.textContent='Copiar';},1500);},function(){c.textContent='No se pudo copiar';});}}
  });
  // Mientras una base se crea o se elimina, la pantalla se actualiza sola.
  if(document.querySelector('[data-bd-pendiente]')){setTimeout(function(){location.reload();},5000);}
})();
"""
