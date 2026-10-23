"""
Pantalla de vistas previas de los pull requests (pestaña del proyecto).

El panel solo escribe en la carpeta del cliente de la sesion:
  previas.json            {"activas": bool}       el interruptor de Ajustes
  previas-eliminar.json   {"numeros": [int, ...]} eliminar una vista previa a mano
El watcher (previas.py) las crea y las elimina, y deja el estado real en la
zona del administrador (PREVIAS/<ns>.json), que aqui solo se lee.

El namespace sale siempre del perfil de la sesion; el numero del PR se valida
y debe existir en el estado de ESE namespace antes de pedir nada.
"""

import os
import sys
import re
import json
import html
import stat
import tempfile

PREVIAS = os.environ.get("PAAS_PREVIAS", "/opt/paas/previas")
SEGURO_NS = re.compile(r"^[a-z0-9-]{1,63}$")
NUMERO = re.compile(r"^[0-9]{1,6}$")
ESTADOS = {
    "pendiente": ("curso", "En cola"),
    "construyendo": ("curso", "Construyendo"),
    "desplegando": ("curso", "Desplegando"),
    "activa": ("ok", "Activa"),
    "error": ("fallo", "Falló"),
    "rechazada": ("fallo", "Rechazada"),
    "fork": ("neutro", "Desde un fork"),
    "eliminando": ("neutro", "Eliminando"),
    "descartada": ("neutro", "Eliminada a mano"),
}
AVISO_BASE = ("Las vistas previas no tienen base de datos: no se conectan a la base de producción. "
              "Heredan sus variables de entorno, salvo las que parecen de conexión a una base "
              "(DB_*, DATABASE_*, PG*, MYSQL_*, POSTGRES_*, REDIS_*).")


class ErrorLectura(Exception):
    pass


def _ns(perfil):
    ns = str(perfil.get("namespace", ""))
    if not SEGURO_NS.match(ns):
        raise ErrorLectura("La cuenta no tiene un espacio válido.")
    return ns


def _leer(ruta, maximo=1024 * 1024):
    """Bytes del archivo o None si no existe. Sin seguir enlaces y con tope de tamaño."""
    banderas = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_BINARY", 0))
    try:
        fd = os.open(ruta, banderas)
    except FileNotFoundError:
        return None
    except OSError as err:
        # El cliente ve un mensaje general; el motivo real queda en la bitacora.
        print("[consola_previas] %s: %s" % (ruta, err.strerror or err), file=sys.stderr, flush=True)
        raise ErrorLectura("No se pudo leer el estado de las vistas previas.")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximo:
            raise ErrorLectura("El estado de las vistas previas no es válido.")
        return os.read(fd, maximo + 1)
    finally:
        os.close(fd)


def _json(ruta, maximo=1024 * 1024):
    datos = _leer(ruta, maximo)
    if datos is None:
        return None
    try:
        return json.loads(datos.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ErrorLectura("El estado de las vistas previas no es válido.")


def leer_estado(perfil):
    """Estado del namespace de la sesion; nunca otro."""
    e = _json(os.path.join(PREVIAS, _ns(perfil) + ".json"))
    if e is None:
        return None
    if not isinstance(e, dict) or not isinstance(e.get("previas", {}), dict):
        raise ErrorLectura("El estado de las vistas previas no es válido.")
    return e


def _carpeta(perfil):
    return os.path.dirname(perfil["archivo"])


def _activadas(perfil):
    try:
        datos = _json(os.path.join(_carpeta(perfil), "previas.json"), 4096)
    except ErrorLectura:
        return False
    return isinstance(datos, dict) and datos.get("activas") is True


def _repositorio(perfil):
    """El repositorio conectado (lo escribe el panel), solo para mostrarlo."""
    try:
        datos = _json(os.path.join(_carpeta(perfil), "repositorio.json"), 64 * 1024)
    except ErrorLectura:
        return None
    actual = datos.get("actual") if isinstance(datos, dict) else None
    url = str((actual or {}).get("url") or "")
    return url[len("https://github.com/"):] if re.match(r"^https://github\.com/[A-Za-z0-9-]+/[A-Za-z0-9._-]+$", url) \
        else None


def _escribir(ruta, datos):
    carpeta = os.path.dirname(ruta)
    fd, tmp = tempfile.mkstemp(prefix=".previas-", suffix=".json", dir=carpeta)
    # mkstemp crea el archivo con 600. Con 640 lo leen el watcher y los servicios
    # (paas-admin, miembro de paas-edicion); el grupo lo hereda de la carpeta 2770.
    if hasattr(os, "fchmod"):
        os.fchmod(fd, 0o640)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(datos, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, ruta)
        tmp = None
    finally:
        if tmp:
            try:
                os.remove(tmp)
            except OSError:
                pass


def _uno(form, clave):
    v = form.get(clave, [""]) if isinstance(form, dict) else [""]
    return (v[0] if isinstance(v, list) and v else v if isinstance(v, str) else "") or ""


# ------------------------------------------------------------ acciones
def guardar_interruptor(perfil, form):
    activas = _uno(form, "activas") == "on"
    try:
        _escribir(os.path.join(_carpeta(perfil), "previas.json"), {"activas": activas})
    except OSError as err:
        return ["No se pudo guardar: %s" % err]
    return []


def pedir_eliminar(perfil, numero, form=None):
    """Pide al watcher eliminar la vista previa `numero` del namespace de la sesion."""
    numero = str(numero)
    if not NUMERO.match(numero):
        return ["Ese pull request no existe."]
    try:
        e = leer_estado(perfil)
    except ErrorLectura as err:
        return [str(err)]
    p = (e or {}).get("previas", {}).get(str(int(numero)))
    if not isinstance(p, dict):
        return ["Ese pull request no tiene vista previa."]
    if p.get("estado") in ("eliminando", "descartada", "fork"):
        return ["Esa vista previa ya no está desplegada."]
    ruta = os.path.join(_carpeta(perfil), "previas-eliminar.json")
    try:
        previos = _json(ruta, 4096)
    except ErrorLectura:
        previos = None
    numeros = [n for n in ((previos or {}).get("numeros") or []) if isinstance(n, int)] \
        if isinstance(previos, dict) else []
    if int(numero) not in numeros:
        numeros.append(int(numero))
    try:
        _escribir(ruta, {"numeros": numeros[-20:]})
    except OSError as err:
        return ["No se pudo pedir la eliminación: %s" % err]
    return []


# ------------------------------------------------------------ vistas
def _csrf(perfil):
    return '<input type="hidden" name="csrf" value="%s">' % html.escape(str(perfil.get("csrf", "")))


def ajustes_previas(perfil):
    """Fragmento para Ajustes: el interruptor."""
    e = html.escape
    activas = _activadas(perfil)
    try:
        maximo = int((leer_estado(perfil) or {}).get("maximo") or 3)
    except (ErrorLectura, TypeError, ValueError):
        maximo = 3
    return """<section class="tarjeta prv-ajustes" aria-labelledby="prv-aj-t">
  <h3 id="prv-aj-t">Vistas previas de pull requests</h3>
  <p class="prv-explica">Por cada pull request abierto en su repositorio, la plataforma despliega una copia de su
     aplicación en su propio subdominio. Usan una réplica y recursos mínimos que se descuentan de su cuota,
     hasta %(maximo)d a la vez.</p>
  <form method="post" action="%(accion)s">%(csrf)s
    <label class="interruptor"><input type="checkbox" role="switch" name="activas" %(marcado)s>
      <span>Activar vistas previas</span></label>
    <div><button class="btn btn-linea btn-chico" type="submit">Guardar</button></div>
  </form>
</section>""" % {"accion": e(perfil["base"] + "/previas/ajustes"), "csrf": _csrf(perfil),
                 "marcado": "checked" if activas else "", "maximo": maximo}


def _fila(perfil, p):
    e = html.escape
    numero = int(p.get("numero") or 0)
    clase, texto = ESTADOS.get(p.get("estado"), ("neutro", "Desconocido"))
    sha = str(p.get("sha") or "")[:7]
    abrir = eliminar = ""
    if p.get("estado") == "activa" and p.get("url"):
        abrir = ('<a class="btn btn-linea btn-chico" href="%s" target="_blank" rel="noopener">Abrir</a>'
                 % e(str(p["url"])))
    if p.get("estado") not in ("eliminando", "descartada", "fork"):
        # Confirmacion sin JavaScript: el boton final esta dentro de <details>.
        eliminar = ("""<details class="prv-confirmar"><summary class="btn btn-linea btn-chico">Eliminar</summary>
  <div class="prv-dialogo"><p>¿Eliminar la vista previa del PR #%(n)d? Se borran su release, su subdominio y su
     imagen. Vuelve con el próximo commit de la rama.</p>
  <form method="post" action="%(accion)s">%(csrf)s
    <button class="btn btn-primario btn-chico" type="submit">Eliminar vista previa</button></form></div>
</details>""" % {"n": numero, "csrf": _csrf(perfil),
                 "accion": e("%s/previas/%d/eliminar" % (perfil["base"], numero))})
    motivo = ('<p class="prv-motivo">%s</p>' % e(str(p["motivo"]))) if p.get("motivo") else ""
    url = ('<a href="%s" target="_blank" rel="noopener">%s</a>' % (e(str(p["url"])), e(str(p.get("subdominio") or p["url"])))
           if p.get("url") and p.get("estado") == "activa" else '<span class="prv-tenue">Sin URL todavía</span>')
    return """<li class="prv-fila">
  <div class="prv-principal">
    <div class="prv-l1"><a class="prv-num" href="%(url_pr)s" target="_blank" rel="noopener">#%(n)d</a>
      <b class="prv-titulo">%(titulo)s</b><span class="insignia %(clase)s">%(estado)s</span></div>
    <div class="prv-l2"><span class="prv-dato">%(rama)s</span><span class="prv-dato">por %(autor)s</span>
      <span class="prv-dato">%(url)s</span></div>%(motivo)s
  </div>
  <div class="prv-der"><code class="prv-sha" title="Último commit">%(sha)s</code>%(abrir)s%(eliminar)s</div>
</li>""" % {"n": numero, "titulo": e(str(p.get("titulo") or "")), "clase": clase, "estado": e(texto),
            "rama": e(str(p.get("rama") or "")), "autor": e(str(p.get("autor") or "desconocido")),
            "url_pr": e(str(p.get("url_pr") or "#")), "url": url, "motivo": motivo,
            "sha": e(sha or "sin commit"), "abrir": abrir, "eliminar": eliminar}


def vista_previas(perfil, d, consulta=None):
    e = html.escape
    aviso = '<div class="tarjeta prv-aviso" role="note"><b>Sin base de datos.</b> %s</div>' % e(AVISO_BASE)
    ajustes = '<a href="%s">Ajustes</a>' % e(perfil["base"] + "/ajustes")
    repo = _repositorio(perfil)
    if not repo:
        return aviso + ('<div class="tarjeta vacio"><b>Conecte un repositorio de GitHub</b>'
                        '<p>Las vistas previas se crean a partir de los pull requests de su repositorio. '
                        'Conéctelo en <a href="%s">Origen y desencadenadores</a>.</p></div>'
                        % e(perfil["base"] + "/origen"))
    if not _activadas(perfil):
        return aviso + ('<div class="tarjeta vacio"><b>Las vistas previas están desactivadas</b>'
                        '<p>Actívelas en %s para desplegar cada pull request de <code>%s</code>.</p></div>'
                        % (ajustes, e(repo)))
    try:
        estado = leer_estado(perfil)
    except ErrorLectura as err:
        return aviso + '<div class="aviso-error" role="alert"><b>No se pudo leer el estado</b>%s</div>' % e(str(err))
    if estado is None or estado.get("pulls") is None:
        return aviso + ('<div class="tarjeta vacio" role="status"><b>Consultando sus pull requests</b>'
                        '<p>La plataforma revisa GitHub cada 5 minutos. Recargue en un momento.</p></div>')
    errores = []
    for clave in ("error_github", "error_conexion"):
        if estado.get(clave):
            errores.append('<div class="aviso-error" role="alert">%s</div>' % e(str(estado[clave])))
    previas = [p for p in estado.get("previas", {}).values() if isinstance(p, dict)]
    previas.sort(key=lambda p: -int(p.get("numero") or 0))
    activas = sum(1 for p in previas if p.get("desplegada") or p.get("estado") == "activa")
    cabeza = ('<div class="prv-cabeza"><p>Pull requests abiertos de <code>%s</code>. '
              'Vistas previas desplegadas: %d de %d.</p></div>'
              % (e(repo), activas, int(estado.get("maximo") or 3)))
    if not previas:
        return aviso + "".join(errores) + cabeza + (
            '<div class="tarjeta vacio"><b>No hay pull requests abiertos</b>'
            '<p>Cuando abra uno en GitHub, su vista previa aparecerá aquí.</p></div>')
    return (aviso + "".join(errores) + cabeza + '<ul class="tarjeta prv-lista">%s</ul>'
            % "".join(_fila(perfil, p) for p in previas))


CSS = r"""
.prv-aviso{margin-bottom:16px;background:var(--papel)}
.prv-aviso b{margin-right:4px}
.prv-cabeza p{margin:0 0 12px;color:var(--suave)}
.prv-lista{list-style:none;margin:0;padding:0}
.prv-fila{display:flex;gap:16px;align-items:flex-start;justify-content:space-between;padding:14px 16px;
border-top:1px solid var(--borde)}
.prv-fila:first-child{border-top:0}
.prv-principal{min-width:0;flex:1}
.prv-l1{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.prv-num{font-family:var(--mono);font-size:13px}
.prv-titulo{font-weight:600;overflow-wrap:anywhere}
.prv-l2{display:flex;flex-wrap:wrap;gap:4px 14px;margin-top:4px;font-size:13px;color:var(--suave)}
.prv-l2 a{overflow-wrap:anywhere}
.prv-tenue{color:var(--suave)}
.prv-motivo{margin:6px 0 0;font-size:13px;color:var(--rojo)}
.prv-der{display:flex;align-items:center;gap:8px;flex-wrap:wrap;justify-content:flex-end}
.prv-sha{font-family:var(--mono);font-size:12.5px;color:var(--suave)}
.prv-confirmar{position:relative}
.prv-confirmar summary{list-style:none;cursor:pointer}
.prv-confirmar summary::-webkit-details-marker{display:none}
.prv-dialogo{position:absolute;right:0;top:calc(100% + 6px);z-index:20;width:min(320px,80vw);background:var(--canvas);
border:1px solid var(--borde);border-radius:var(--r-carta);padding:14px;box-shadow:rgba(0,0,0,.1) 0 10px 15px -3px}
.prv-dialogo p{margin:0 0 12px;font-size:13.5px}
.prv-explica{color:var(--suave);margin:4px 0 16px}
@media (max-width:640px){
  .prv-fila{flex-direction:column}
  .prv-der{justify-content:flex-start}
  .prv-der .btn{min-height:44px}
  .prv-dialogo{left:0;right:auto}
}
"""

# Cerrar la confirmacion con Escape o al hacer clic fuera.
JS = r"""
(function(){
document.addEventListener('keydown',function(ev){
  if(ev.key!=='Escape')return;
  document.querySelectorAll('.prv-confirmar[open]').forEach(function(d){d.open=false;d.querySelector('summary').focus();});
});
document.addEventListener('click',function(ev){
  document.querySelectorAll('.prv-confirmar[open]').forEach(function(d){if(!d.contains(ev.target))d.open=false;});
});
})();
"""
