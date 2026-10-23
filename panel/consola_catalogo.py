"""
Catalogo de aplicaciones (pestana del proyecto).

El panel solo lee las definiciones (zona del administrador) y el estado que
deja el watcher, y escribe el estado DESEADO en la carpeta del cliente de la
sesion (apps.json: id, nombre y subdominio). El watcher instala, espera y
elimina en el cluster.

El namespace sale siempre del perfil de la sesion; el nombre de la app y el id
de la definicion se validan con su expresion antes de construir cualquier
ruta: ni "../" ni el nombre de una app de otro inquilino llegan a leer un
archivo ajeno.
"""

import os
import re
import json
import html
import datetime
import tempfile

import catalogo as cat

try:
    import marcas
except ImportError:                         # sin iconos, las tarjetas muestran solo el texto
    marcas = None

SEGURO_NS = re.compile(r"^[a-z0-9-]{1,63}$")
DOMINIO_BASE = os.environ.get("PAAS_DOMINIO_BASE", "paas.local")
REGISTRO_DOMINIOS = os.environ.get("PAAS_DOMINIOS", "/opt/paas/dominios.json")

ESTADOS = {
    "pendiente": ("curso", "En cola"),
    "creando_base": ("curso", "Creando la base"),
    "desplegando": ("curso", "Desplegando"),
    "activa": ("ok", "Activa"),
    "rechazada": ("fallo", "Rechazada"),
    "error": ("fallo", "Error"),
    "eliminando": ("neutro", "Eliminando"),
}
EXPLICA = {
    "pendiente": "La plataforma la instalará en unos segundos.",
    "creando_base": "Se está creando su base de datos. La aplicación se instala cuando la base responda.",
    "desplegando": "Se está instalando la aplicación.",
    "eliminando": "Se están borrando la aplicación, su volumen, sus secretos y su base.",
}


class ErrorLectura(Exception):
    pass


def _ns(perfil):
    ns = str(perfil.get("namespace", ""))
    if not SEGURO_NS.match(ns):
        raise ErrorLectura("La cuenta no tiene un espacio válido.")
    return ns


def _carpeta(perfil):
    return os.path.dirname(perfil["archivo"])


def _deseadas(perfil):
    lista = cat.leer_apps_deseadas(_carpeta(perfil))
    return lista if lista is not None else []


def _escribir_deseadas(perfil, lista):
    """apps.json de forma atomica en la carpeta de la sesion."""
    carpeta = _carpeta(perfil)
    fd, tmp = tempfile.mkstemp(prefix=".apps-", suffix=".json", dir=carpeta)
    # mkstemp crea el archivo con 600. Con 640 lo leen el watcher y los servicios
    # (paas-admin, miembro de paas-edicion); el grupo lo hereda de la carpeta 2770.
    if hasattr(os, "fchmod"):
        os.fchmod(fd, 0o640)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"apps": lista}, fh, indent=2, ensure_ascii=False)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, os.path.join(carpeta, "apps.json"))
        tmp = None
    finally:
        if tmp:
            try:
                os.remove(tmp)
            except OSError:
                pass


def _registro():
    datos = cat.leer_json(REGISTRO_DOMINIOS, 1024 * 1024)
    hosts = datos.get("hosts") if isinstance(datos, dict) else None
    return {h: v for h, v in (hosts or {}).items() if isinstance(v, dict)}


def _etiqueta(app):
    return re.sub(r"[^a-z0-9\-]", "", str(app).lower()) or "app"


def _app_principal(perfil):
    """appName del values.yaml de la sesion, para no repetir su subdominio."""
    try:
        texto = cat.leer_regular(perfil["archivo"], 64 * 1024).decode("utf-8", "replace")
    except (OSError, ValueError):
        return ""
    m = re.search(r'^appName:\s*"?([^"\n]+)"?\s*$', texto, re.M)
    return m.group(1).strip() if m else ""


def listado(perfil):
    """Las apps del cliente de la sesion: lo pedido mas el estado real."""
    ns = _ns(perfil)
    real = cat.leer_estado(ns)
    filas = []
    for a in _deseadas(perfil):
        info = dict(real.get(a["nombre"]) or {})
        if info.get("id") != a["id"] or info.get("subdominio") != a["subdominio"]:
            info = {"estado": "pendiente"}
        filas.append(dict(a, **{k: v for k, v in info.items() if k in ("estado", "motivo", "url", "base")}))
    pedidos = {a["nombre"] for a in filas}
    for nombre, info in real.items():
        if nombre not in pedidos and info.get("estado") == "eliminando":
            filas.append({"id": info.get("id", ""), "nombre": nombre, "subdominio": info.get("subdominio", ""),
                          "estado": "eliminando", "motivo": info.get("motivo", "")})
    return filas


def credenciales(ns, nombre):
    if not SEGURO_NS.match(ns) or not cat.NOMBRE_APP.match(nombre or ""):
        return []
    datos = cat.leer_json(cat.ruta_credenciales(ns, nombre), 16 * 1024)
    lista = datos.get("credenciales") if isinstance(datos, dict) else None
    return [c for c in (lista or []) if isinstance(c, dict) and isinstance(c.get("etiqueta"), str)]


def _campo(form, clave):
    return (form.get(clave, [""])[0] or "").strip()


# ------------------------------------------------------------ acciones
def instalar(perfil, form, id_def=None):
    """Valida y agrega la app a apps.json de la sesion. Devuelve la lista de errores."""
    id_def = id_def or _campo(form, "id")
    nombre = _campo(form, "nombre").lower()
    subdominio = _campo(form, "subdominio").lower()
    errores = []
    defs = cat.leer_definiciones()
    if not cat.ID.match(id_def or "") or id_def not in defs:
        return ["Esa aplicación no está en el catálogo."]
    if not cat.NOMBRE_APP.match(nombre):
        errores.append("El nombre debe tener de 3 a 22 caracteres: minúsculas, números y guiones, "
                       "empezando por una letra.")
    if not cat.SUBDOMINIO.match(subdominio):
        errores.append("El subdominio admite minúsculas, números y guiones (hasta 42 caracteres), "
                       "sin guion al inicio ni al final.")
    if errores:
        return errores
    actuales = cat.leer_apps_deseadas(_carpeta(perfil))
    if actuales is None:
        return ["No se pudo leer la lista de aplicaciones. Intente de nuevo en unos minutos."]
    if len(actuales) >= cat.MAX_APPS:
        return ["Ya tiene %d aplicaciones del catálogo, el máximo de su plan." % cat.MAX_APPS]
    if any(a["nombre"] == nombre for a in actuales):
        errores.append("Ya tiene una aplicación llamada %s." % nombre)
    if any(a["subdominio"] == subdominio for a in actuales):
        errores.append("Ya usa el subdominio %s en otra aplicación." % subdominio)
    host = "%s.%s" % (subdominio, DOMINIO_BASE)
    if subdominio == _etiqueta(_app_principal(perfil)):
        errores.append("El subdominio %s es el de su aplicación principal." % host)
    v = _registro().get(host)
    if v and v.get("inquilino") != perfil["namespace"]:
        errores.append("El subdominio %s ya pertenece a otro cliente de la plataforma." % host)
    elif v and v.get("app") != nombre:
        errores.append("El subdominio %s ya lo usa otro servicio de su proyecto." % host)
    if errores:
        return errores
    actuales.append({"id": id_def, "nombre": nombre, "subdominio": subdominio,
                     "creada": datetime.datetime.now().isoformat(timespec="seconds")})
    _escribir_deseadas(perfil, actuales)
    return []


def eliminar(perfil, nombre, form):
    if not cat.NOMBRE_APP.match(nombre or ""):
        return ["Esa aplicación no existe."]
    if _campo(form, "confirmar") != nombre:
        return ["Escriba el nombre exacto de la aplicación para confirmar."]
    actuales = cat.leer_apps_deseadas(_carpeta(perfil))
    if actuales is None:
        return ["No se pudo leer la lista de aplicaciones. Intente de nuevo en unos minutos."]
    if not any(a["nombre"] == nombre for a in actuales):
        return ["Esa aplicación no existe."]
    _escribir_deseadas(perfil, [a for a in actuales if a["nombre"] != nombre])
    return []


# ------------------------------------------------------------ piezas
def _icono(defi, tam=32):
    if marcas is None:
        return ""
    return marcas.icono(defi.get("icono") or "", defi["nombre"], tam)


def _recursos(defi):
    r = defi["recursos"]["limits"]
    return "hasta %s de CPU y %s de memoria" % (r["cpu"].replace("m", " milinúcleos"),
                                                r["memory"].replace("Mi", " MiB"))


def _rasgos(defi):
    e = html.escape
    chips = []
    if defi["base"]:
        chips.append("Con base %s" % cat.MOTORES[defi["base"]["motor"]])
    if defi["volumen"]:
        chips.append("Volumen de %s" % defi["volumen"]["tamano"].replace("Gi", " GiB"))
    if any("generar" in v for v in defi["env"]):
        chips.append("Contraseña generada")
    return "".join('<li>%s</li>' % e(c) for c in chips)


def _insignia(estado):
    clase, texto = ESTADOS.get(estado, ("neutro", "Sin estado"))
    return '<span class="insignia %s">%s</span>' % (clase, html.escape(texto))


def _categoria_de(consulta):
    c = ((consulta or {}).get("categoria") or [""])[0]
    return c if c in dict(cat.CATEGORIAS) else ""


# ------------------------------------------------------------ vistas
def vista_catalogo(perfil, d, consulta):
    e = html.escape
    try:
        defs = cat.leer_definiciones()
    except Exception:
        return '<div class="aviso-error" role="alert"><b>No se pudo leer el catálogo.</b> Intente de nuevo en unos minutos.</div>'
    base = perfil["base"]
    try:
        instaladas = len(_deseadas(perfil))
    except ErrorLectura:
        instaladas = 0
    actual = _categoria_de(consulta)
    q = (((consulta or {}).get("q") or [""])[0] or "").strip()[:60]
    pestanas = '<a href="%s/catalogo"%s>Todas</a>' % (e(base), ' aria-current="page"' if not actual else "")
    pestanas += "".join('<a href="%s/catalogo?categoria=%s"%s>%s</a>'
                        % (e(base), c, ' aria-current="page"' if c == actual else "", e(t))
                        for c, t in cat.CATEGORIAS)
    if not defs:
        cuerpo = ('<div class="tarjeta"><div class="vacio"><b>El catálogo está vacío</b>'
                  'El administrador de la plataforma todavía no cargó aplicaciones.</div></div>')
    else:
        secciones = []
        for c, titulo in cat.CATEGORIAS:
            if actual and c != actual:
                continue
            tarjetas = []
            for defi in defs.values():
                if defi["categoria"] != c:
                    continue
                texto = " ".join([defi["nombre"], defi["descripcion"], titulo]).lower()
                if q and q.lower() not in texto:
                    continue
                tarjetas.append(
                    '<li class="cat-tarjeta" data-texto="%s"><a href="%s/catalogo/%s">'
                    '<span class="cat-icono">%s</span><span class="cat-cuerpo"><b>%s</b>'
                    '<span class="cat-desc">%s</span><ul class="cat-rasgos">%s</ul>'
                    '<span class="cat-recursos">%s</span></span></a></li>'
                    % (e(texto), e(base), e(defi["id"]), _icono(defi), e(defi["nombre"]),
                       e(defi["descripcion"]), _rasgos(defi), e(_recursos(defi))))
            if tarjetas:
                secciones.append('<section class="cat-seccion" data-categoria="%s"><h2>%s</h2>'
                                 '<ul class="cat-rejilla">%s</ul></section>' % (c, e(titulo), "".join(tarjetas)))
        cuerpo = "".join(secciones) or ('<div class="tarjeta"><div class="vacio"><b>Ninguna aplicación coincide</b>'
                                        '<a href="%s/catalogo">Ver todo el catálogo</a></div></div>' % e(base))
        cuerpo += ('<div class="tarjeta cat-sin-resultados" hidden><div class="vacio"><b>Ninguna aplicación '
                   'coincide con la búsqueda</b></div></div>')
    return """<div class="cat">
<div class="cat-barra">
  <form class="cat-buscar" method="get" action="%(base)s/catalogo" role="search">
    <label for="cat-q" class="cat-oculto">Buscar en el catálogo</label>
    <input type="search" id="cat-q" name="q" value="%(q)s" placeholder="Buscar aplicaciones" autocomplete="off">
    %(oculto)s<noscript><button class="btn btn-linea" type="submit">Buscar</button></noscript>
  </form>
  <a class="btn btn-linea" href="%(base)s/apps">Sus aplicaciones (%(n)d)</a>
</div>
<nav class="pestanas cat-pestanas" aria-label="Categorías">%(pestanas)s</nav>
%(cuerpo)s
<p class="cat-nota">Cada aplicación se instala en su propio espacio, con réplica única, y sus recursos se
   descuentan de la cuota de su plan.</p>
</div>""" % {"base": e(base), "q": e(q), "n": instaladas, "pestanas": pestanas, "cuerpo": cuerpo,
             "oculto": ('<input type="hidden" name="categoria" value="%s">' % e(actual)) if actual else ""}


def _detalle_def(defi):
    e = html.escape
    origen = []
    for v in defi["env"]:
        if "valor" in v:
            texto = "<code>%s</code>" % e(v["valor"])
        elif "generar" in v:
            texto = "generada por la plataforma (Secret)"
        else:
            texto = "de su base: %s (Secret)" % e(v["desde_base"])
        origen.append("<dt><code>%s</code></dt><dd>%s</dd>" % (e(v["nombre"]), texto))
    filas = [("Imagen", "<code>%s</code>" % e(defi["imagen"])),
             ("Puerto", str(defi["puerto"])),
             ("Comprobación de salud", "<code>%s</code>" % e(defi["salud"])),
             ("Volumen", ("%s en <code>%s</code>" % (e(defi["volumen"]["tamano"].replace("Gi", " GiB")),
                                                     e(defi["volumen"]["ruta"]))) if defi["volumen"] else "Sin volumen"),
             ("Base de datos", e(cat.MOTORES[defi["base"]["motor"]]) + ", creada junto con la aplicación"
              if defi["base"] else "No necesita"),
             ("Recursos", "pide %s y %s; %s" % (e(defi["recursos"]["requests"]["cpu"]),
                                                e(defi["recursos"]["requests"]["memory"]), e(_recursos(defi))))]
    dl = "".join("<dt>%s</dt><dd>%s</dd>" % (e(k), v) for k, v in filas)
    variables = ('<h3>Variables de entorno</h3><dl class="cat-datos">%s</dl>' % "".join(origen)) if origen else ""
    return '<dl class="cat-datos">%s</dl>%s' % (dl, variables)


def vista_entrada(perfil, d, id_def, errores=None, previo=None):
    """Formulario de una definicion; None si el id no existe."""
    e = html.escape
    if not cat.ID.match(id_def or ""):
        return None
    defi = cat.leer_definiciones().get(id_def)
    if defi is None:
        return None
    previo = previo or {}
    avisos = ""
    if errores:
        avisos = ('<div class="aviso-error" role="alert"><ul>%s</ul></div>'
                  % "".join("<li>%s</li>" % e(x) for x in errores))
    sugerido = previo.get("nombre") or id_def[:22].rstrip("-")
    return """<div class="cat cat-entrada">
<section class="tarjeta cat-cabeza"><span class="cat-icono grande">%(icono)s</span>
  <div><h2>%(nombre)s</h2><p>%(desc)s</p></div></section>
<div class="cat-columnas">
  <section class="tarjeta"><h3>Lo que se instala</h3>%(detalle)s%(notas)s
    <p class="cat-nota">Estos valores salen de la definición del catálogo y no se pueden cambiar aquí.</p></section>
  <form class="tarjeta cat-form" method="post" action="%(accion)s" novalidate>
    <input type="hidden" name="csrf" value="%(csrf)s"><input type="hidden" name="id" value="%(id)s">
    <h3>Instalar</h3>
    %(avisos)s
    <label class="cat-campo"><span>Nombre</span>
      <input type="text" name="nombre" value="%(sugerido)s" maxlength="22" required pattern="[a-z][a-z0-9-]{1,20}[a-z0-9]"
             autocomplete="off" spellcheck="false">
      <small>Minúsculas, números y guiones; de 3 a 22 caracteres.</small></label>
    <label class="cat-campo"><span>Subdominio</span>
      <span class="cat-sufijo"><input type="text" name="subdominio" value="%(sub)s" maxlength="42" required
             autocomplete="off" spellcheck="false" id="cat-sub"><span>.%(dominio)s</span></span>
      <small id="cat-nota-sub">Certificado incluido: disponible en <b>%(sub_vista)s.%(dominio)s</b></small></label>
    <button class="btn btn-primario cat-instalar" type="submit">Instalar %(nombre)s</button>
    <p class="cat-nota">Sus recursos se descuentan de la cuota de su plan. Si no caben, la instalación
       queda rechazada con el motivo.</p>
  </form>
</div>
<p><a href="%(volver)s">Volver al catálogo</a></p>
</div>""" % {"icono": _icono(defi, 40), "nombre": e(defi["nombre"]), "desc": e(defi["descripcion"]),
             "detalle": _detalle_def(defi),
             "notas": ('<p class="cat-nota">%s</p>' % e(defi["notas"])) if defi["notas"] else "",
             "accion": e("%s/catalogo/%s" % (perfil["base"], id_def)), "csrf": e(perfil.get("csrf", "")),
             "id": e(id_def), "avisos": avisos, "sugerido": e(sugerido),
             "sub": e(previo.get("subdominio", "")), "sub_vista": e(previo.get("subdominio") or "su-subdominio"),
             "dominio": e(DOMINIO_BASE), "volver": e(perfil["base"] + "/catalogo")}


def vista_apps(perfil, d, consulta, errores=None):
    e = html.escape
    try:
        filas = listado(perfil)
        ns = _ns(perfil)
    except ErrorLectura as err:
        return '<div class="aviso-error" role="alert">%s</div>' % e(str(err))
    defs = cat.leer_definiciones()
    base = perfil["base"]
    avisos = ""
    if errores:
        avisos = ('<div class="aviso-error" role="alert"><ul>%s</ul></div>'
                  % "".join("<li>%s</li>" % e(x) for x in errores))
    if not filas:
        return ('%s<div class="tarjeta"><div class="vacio"><b>Todavía no instaló aplicaciones del catálogo</b>'
                '<a class="btn btn-primario" href="%s/catalogo">Ver el catálogo</a></div></div>' % (avisos, e(base)))
    pendiente = False
    bloques = []
    for i, f in enumerate(filas):
        defi = defs.get(f["id"]) or {"nombre": f["id"], "icono": ""}
        estado = f.get("estado", "pendiente")
        pendiente = pendiente or estado in ("pendiente", "creando_base", "desplegando", "eliminando")
        nota = f.get("motivo") if estado in ("rechazada", "error") else EXPLICA.get(estado, "")
        host = "%s.%s" % (f["subdominio"], DOMINIO_BASE)
        url = ('<a href="https://%s" target="_blank" rel="noopener">%s</a>' % (e(host), e(host))
               if estado == "activa" else "<code>%s</code>" % e(host))
        cred_html = ""
        if estado == "activa" and not perfil.get("ver_credenciales", True):
            cred_html = '<p class="cat-nota">Su rol no permite ver las credenciales de esta aplicación.</p>'
        elif estado == "activa":
            for j, c in enumerate(credenciales(ns, f["nombre"])):
                ident = "cat-cred-%d-%d" % (i, j)
                cred_html += ('<div class="cat-secreto"><span>%s</span><input type="password" readonly value="%s" '
                              'id="%s" aria-label="%s"><button type="button" class="btn btn-linea btn-chico" '
                              'data-cat-mostrar="%s" aria-pressed="false">Mostrar</button><button type="button" '
                              'class="btn btn-linea btn-chico" data-cat-copiar="%s">Copiar</button></div>'
                              % (e(c["etiqueta"]), e(str(c.get("valor", ""))), ident, e(c["etiqueta"]), ident, ident))
        eliminar = ""
        if estado != "eliminando":
            eliminar = ("""<details class="cat-eliminar"><summary>Eliminar</summary>
<form method="post" action="%(accion)s"><input type="hidden" name="csrf" value="%(csrf)s">
<p>Se borran la aplicación, su volumen, sus secretos%(base)s. No se puede deshacer.</p>
<label class="cat-campo"><span>Escriba <b>%(nombre)s</b> para confirmar</span>
<input type="text" name="confirmar" autocomplete="off" spellcheck="false" required></label>
<button class="btn cat-peligro" type="submit">Eliminar %(nombre)s</button></form></details>"""
                        % {"accion": e("%s/apps/%s/eliminar" % (base, f["nombre"])), "csrf": e(perfil.get("csrf", "")),
                           "nombre": e(f["nombre"]),
                           "base": " y la base de datos que se creó con ella" if f.get("base") or (defs.get(f["id"]) or {}).get("base") else ""})
        bloques.append("""<li class="tarjeta cat-app"><div class="cat-app-cabeza"><span class="cat-icono">%(icono)s</span>
<div class="cat-app-texto"><b>%(nombre)s</b><span>%(def)s · %(url)s</span></div>%(insignia)s</div>
%(nota)s%(cred)s%(eliminar)s</li>""" % {
            "icono": _icono(defi, 28), "nombre": e(f["nombre"]), "def": e(defi["nombre"]), "url": url,
            "insignia": _insignia(estado),
            "nota": ('<p class="cat-estado %s">%s</p>' % ("fallo" if estado in ("rechazada", "error") else "", e(nota)))
                    if nota else "",
            "cred": ('<div class="cat-creds"><h3>Credenciales</h3>%s</div>' % cred_html) if cred_html else "",
            "eliminar": eliminar})
    return """%(avisos)s<div class="cat"%(refresco)s>
<div class="cat-barra"><p class="cat-nota">%(n)d de %(max)d aplicaciones del catálogo.</p>
<a class="btn btn-primario" href="%(base)s/catalogo">Instalar otra</a></div>
<ul class="cat-apps">%(bloques)s</ul></div>""" % {
        "avisos": avisos, "refresco": ' data-cat-pendiente="1"' if pendiente else "", "n": len(filas),
        "max": cat.MAX_APPS, "base": e(base), "bloques": "".join(bloques)}


CSS = r"""
.cat{display:flex;flex-direction:column;gap:16px}
.cat h2{font-size:15px;font-weight:600;margin:0 0 10px;color:var(--suave)}
.cat h3{font-size:16px;font-weight:600;margin:0 0 12px}
.cat-oculto{position:absolute;left:-9999px}
.cat-barra{display:flex;gap:12px;align-items:center;justify-content:space-between;flex-wrap:wrap}
.cat-buscar{flex:1 1 280px;max-width:520px}
.cat-buscar input,.cat-campo input{width:100%;min-height:40px;padding:8px 12px;border:1px solid var(--borde-fuerte);
border-radius:var(--r-campo);font:inherit;background:var(--canvas);color:var(--texto)}
.cat-rejilla{list-style:none;margin:0;padding:0;display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:12px}
.cat-tarjeta a{display:flex;gap:14px;height:100%;padding:16px;border:1px solid var(--borde);border-radius:var(--r-carta);
background:var(--canvas);color:var(--texto);text-decoration:none;transition:border-color .15s}
.cat-tarjeta a:hover{border-color:var(--borde-fuerte);text-decoration:none}
.cat-tarjeta a:focus-visible{outline:2px solid var(--acento);outline-offset:2px}
.cat-icono{display:grid;place-items:center;width:44px;height:44px;flex:none;border:1px solid var(--borde);
border-radius:10px;background:var(--canvas)}
.cat-icono.grande{width:56px;height:56px}
.cat-cuerpo{display:flex;flex-direction:column;gap:4px;min-width:0}
.cat-cuerpo b{font-size:15px}
.cat-desc{font-size:13.5px;color:var(--suave)}
.cat-rasgos{list-style:none;margin:4px 0 0;padding:0;display:flex;flex-wrap:wrap;gap:6px}
.cat-rasgos li{font-size:12px;padding:2px 8px;border:1px solid var(--borde);border-radius:var(--r-tag);
background:var(--papel);color:var(--texto)}
.cat-recursos{font-size:12.5px;color:var(--suave);margin-top:2px}
.cat-nota{font-size:13px;color:var(--suave);margin:0}
.cat-cabeza{display:flex;gap:16px;align-items:center}
.cat-cabeza h2{font-size:22px;color:var(--texto);margin:0 0 4px}
.cat-cabeza p{margin:0;color:var(--suave)}
.cat-columnas{display:grid;grid-template-columns:minmax(0,1.3fr) minmax(0,1fr);gap:16px;align-items:start}
.cat-datos{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:8px 16px;margin:0 0 16px;font-size:14px}
.cat-datos dt{color:var(--suave)}
.cat-datos dd{margin:0;min-width:0;overflow-wrap:anywhere}
.cat-datos code{font-family:var(--mono);font-size:12.5px}
.cat-form{display:flex;flex-direction:column;gap:14px}
.cat-campo{display:flex;flex-direction:column;gap:6px;font-size:14px}
.cat-campo>span:first-child{font-weight:500}
.cat-campo small{font-size:12.5px;color:var(--suave)}
.cat-sufijo{display:flex;align-items:stretch}
.cat-sufijo input{border-radius:var(--r-campo) 0 0 var(--r-campo)}
.cat-sufijo span{display:flex;align-items:center;padding:0 12px;border:1px solid var(--borde-fuerte);border-left:0;
border-radius:0 var(--r-campo) var(--r-campo) 0;background:var(--papel);font-family:var(--mono);font-size:13px;color:var(--suave)}
.cat-instalar{width:100%;min-height:44px}
.cat-apps{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:12px}
.cat-app-cabeza{display:flex;gap:12px;align-items:center}
.cat-app-texto{display:flex;flex-direction:column;flex:1;min-width:0;font-size:13.5px;color:var(--suave)}
.cat-app-texto b{font-size:15px;color:var(--texto)}
.cat-estado{margin:12px 0 0;padding:10px 14px;border-radius:var(--r-carta);background:var(--ambar-fondo);color:var(--ambar);font-size:14px}
.cat-estado.fallo{background:var(--rojo-fondo);color:var(--rojo)}
.cat-creds{margin-top:14px}
.cat-secreto{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:8px;font-size:14px}
.cat-secreto>span{min-width:90px;color:var(--suave)}
.cat-secreto input{flex:1 1 180px;min-height:36px;padding:6px 10px;border:1px solid var(--borde);
border-radius:var(--r-campo);font-family:var(--mono);font-size:13px;background:var(--papel);color:var(--texto)}
.cat-eliminar{margin-top:12px}
.cat-eliminar summary{cursor:pointer;font-size:14px;color:var(--rojo);min-height:32px;display:inline-flex;align-items:center}
.cat-eliminar form{display:flex;flex-direction:column;gap:10px;margin-top:8px;max-width:420px}
.cat-eliminar p{font-size:14px;color:var(--suave);margin:0}
.cat-peligro{background:var(--rojo);color:#fff;border:1px solid var(--rojo);align-self:flex-start}
.cat-peligro:hover{background:#991b1b}
@media (max-width:900px){.cat-columnas{grid-template-columns:1fr}}
@media (max-width:640px){.cat .btn{min-height:44px}.cat-rejilla{grid-template-columns:1fr}}
""" + (getattr(marcas, "CSS", "") if marcas else "")

JS = r"""
(function(){
  // Busqueda en vivo: filtra las tarjetas sin recargar; sin JS, el formulario va al servidor.
  var q=document.getElementById('cat-q');
  if(q){
    q.addEventListener('input',function(){
      var t=q.value.trim().toLowerCase(),total=0;
      document.querySelectorAll('.cat-seccion').forEach(function(s){
        var vis=0;
        s.querySelectorAll('.cat-tarjeta').forEach(function(c){
          var ok=!t||c.getAttribute('data-texto').indexOf(t)>=0;c.hidden=!ok;if(ok)vis++;});
        s.hidden=vis===0;total+=vis;});
      var v=document.querySelector('.cat-sin-resultados');if(v)v.hidden=total>0;
    });
  }
  var sub=document.getElementById('cat-sub'),nota=document.getElementById('cat-nota-sub');
  if(sub&&nota){sub.addEventListener('input',function(){
    var b=nota.querySelector('b'),dom=b.textContent.split('.').slice(1).join('.');
    b.textContent=(sub.value.trim().toLowerCase()||'su-subdominio')+'.'+dom;});}
  document.addEventListener('click',function(ev){
    var m=ev.target.closest('[data-cat-mostrar]'),c=ev.target.closest('[data-cat-copiar]');
    if(m){var i=document.getElementById(m.getAttribute('data-cat-mostrar'));var ver=i.type==='password';
      i.type=ver?'text':'password';m.textContent=ver?'Ocultar':'Mostrar';m.setAttribute('aria-pressed',String(ver));}
    if(c){var j=document.getElementById(c.getAttribute('data-cat-copiar'));
      if(navigator.clipboard){navigator.clipboard.writeText(j.value).then(function(){c.textContent='Copiada';
        setTimeout(function(){c.textContent='Copiar';},1500);},function(){c.textContent='No se pudo copiar';});}}
  });
  // Mientras una aplicacion se instala o se elimina, la pantalla se actualiza sola.
  if(document.querySelector('[data-cat-pendiente]')){setTimeout(function(){location.reload();},5000);}
})();
"""
