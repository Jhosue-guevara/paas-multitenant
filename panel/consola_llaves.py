"""
Llave de despliegue en la consola (Origen y desencadenadores).

El panel corre como paas-cliente: solo lee la llave publica y el estado que
deja el servicio paas-llaves en /opt/paas/llaves/<ns>/<id>.json, y escribe
las solicitudes en la carpeta del cliente de la sesion. La llave privada
nunca pasa por aqui: vive solo en un Secret del namespace paas-plataforma.
"""

import os
import sys
import re
import json
import stat
import html
import hashlib
import tempfile

LLAVES = os.environ.get("PAAS_LLAVES", "/opt/paas/llaves")
SEGURO_NS = re.compile(r"^[a-z0-9-]{1,63}$")
URL_GITHUB = re.compile(r"^https://github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9._-]{1,100})$")
PUBLICA = re.compile(r"^ssh-ed25519 [A-Za-z0-9+/]+={0,2}( [A-Za-z0-9._-]{1,120})?$")
ESTADOS = {"pendiente": ("curso", "Sin comprobar"), "verificada": ("ok", "Acceso verificado"),
           "sin_acceso": ("fallo", "Sin acceso")}


class ErrorLectura(Exception):
    pass


def normalizar(url):
    """Las mismas reglas que el watcher: https://github.com/dueno/repo, sin .git ni barra."""
    u = str(url or "").strip()
    if u.endswith("/"):
        u = u[:-1]
    if u.endswith(".git"):
        u = u[:-4]
    m = URL_GITHUB.match(u)
    if not m or m.group(2) in (".", "..") or m.group(1).endswith("-"):
        return None
    return u


def _ns(perfil):
    ns = str(perfil.get("namespace", ""))
    if not SEGURO_NS.match(ns):
        raise ErrorLectura("La cuenta no tiene un espacio válido.")
    return ns


def _id(url):
    return hashlib.sha256(url.lower().encode()).hexdigest()[:12]


def _leer_json(ruta, maximo=64 * 1024):
    banderas = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_BINARY", 0))
    try:
        fd = os.open(ruta, banderas)
    except FileNotFoundError:
        return None
    except OSError as err:
        # El cliente ve un mensaje general; el motivo real queda en la bitacora.
        print("[consola_llaves] %s: %s" % (ruta, err.strerror or err), file=sys.stderr, flush=True)
        raise ErrorLectura("No se pudo leer la llave de despliegue.")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximo:
            raise ErrorLectura("La llave de despliegue guardada no es válida.")
        datos = os.read(fd, maximo + 1)
    finally:
        os.close(fd)
    try:
        return json.loads(datos.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ErrorLectura("La llave de despliegue guardada no es válida.")


def estado_llave(perfil, url):
    """Estado de la llave del cliente de la sesion para ese repositorio, o None."""
    u = normalizar(url)
    if not u:
        return None
    datos = _leer_json(os.path.join(LLAVES, _ns(perfil), _id(u) + ".json"))
    if not isinstance(datos, dict) or datos.get("repositorio") != u:
        return None
    if not PUBLICA.match(str(datos.get("publica") or "")):
        return None
    return {k: datos.get(k) for k in ("repositorio", "publica", "huella", "creada", "estado",
                                      "comprobada", "motivo")}


def _carpeta(perfil):
    return os.path.dirname(perfil["archivo"])


def _pendiente(perfil, nombre):
    return os.path.lexists(os.path.join(_carpeta(perfil), nombre))


def _escribir(perfil, nombre, datos):
    carpeta = _carpeta(perfil)
    fd, tmp = tempfile.mkstemp(prefix=".llave-", suffix=".json", dir=carpeta)
    # mkstemp crea el archivo con 600. Con 640 lo leen el watcher y los servicios
    # (paas-admin, miembro de paas-edicion); el grupo lo hereda de la carpeta 2770.
    if hasattr(os, "fchmod"):
        os.fchmod(fd, 0o640)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(datos, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, os.path.join(carpeta, nombre))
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
def pedir_llave(perfil, form):
    u = normalizar(_uno(form, "repositorio"))
    if not u:
        return ["La dirección debe ser un repositorio de github.com, por ejemplo https://github.com/usuario/repositorio."]
    _ns(perfil)
    _escribir(perfil, "llave-solicitud.json", {"repositorio": u})
    return []


def pedir_comprobacion(perfil, form):
    u = normalizar(_uno(form, "repositorio"))
    if not u:
        return ["La dirección debe ser un repositorio de github.com."]
    try:
        actual = estado_llave(perfil, u)
    except ErrorLectura as err:
        return [str(err)]
    if not actual:
        return ["Primero genere la llave de despliegue para este repositorio."]
    _escribir(perfil, "llave-comprobar.json", {"repositorio": u})
    return []


# ------------------------------------------------------------ vista
def _formulario(perfil, accion, url, texto, clase="btn btn-linea"):
    e = html.escape
    return ('<form method="post" action="%s" class="llave-accion">'
            '<input type="hidden" name="csrf" value="%s"><input type="hidden" name="repositorio" value="%s">'
            '<button class="%s" type="submit">%s</button></form>'
            % (e(perfil["base"] + accion), e(perfil.get("csrf", "")), e(url), clase, e(texto)))


def bloque_llave(perfil, url):
    """Bloque de la llave de despliegue para incrustar en Origen."""
    e = html.escape
    u = normalizar(url)
    if not u:
        return ('<div class="aviso-error" role="alert"><b>Dirección no válida.</b>'
                'Use la URL https de un repositorio de github.com.</div>')
    try:
        llave = estado_llave(perfil, u)
    except ErrorLectura as err:
        return '<div class="aviso-error" role="alert"><b>%s</b></div>' % e(str(err))
    generando = _pendiente(perfil, "llave-solicitud.json")
    comprobando = _pendiente(perfil, "llave-comprobar.json")
    nombre = u[len("https://github.com/"):]
    if not llave:
        if generando:
            return ('<section class="tarjeta llave" data-llave-pendiente="1"><h2>Llave de despliegue</h2>'
                    '<p class="llave-espera" role="status">Generando la llave para <code>%s</code>…</p></section>'
                    % e(nombre))
        return ('<section class="tarjeta llave"><h2>Llave de despliegue</h2>'
                '<p class="ayuda">El repositorio <code>%s</code> no es público. La plataforma genera una llave '
                'SSH solo para este repositorio: usted agrega la parte pública en GitHub y la privada queda '
                'guardada en la plataforma, sin salir nunca de ella.</p>%s</section>'
                % (e(nombre), _formulario(perfil, "/origen/llave", u, "Generar llave de despliegue",
                                          "btn btn-primario")))
    clase, texto = ESTADOS.get(llave.get("estado"), ("neutro", "Desconocido"))
    if comprobando:
        clase, texto = "curso", "Comprobando…"
    motivo = ('<p class="llave-motivo" role="alert">%s</p>' % e(str(llave["motivo"]))
              if llave.get("estado") == "sin_acceso" and llave.get("motivo") and not comprobando else "")
    comprobada = ("Última comprobación: %s" % e(str(llave["comprobada"]).replace("T", " "))
                  if llave.get("comprobada") else "Todavía no se comprobó el acceso.")
    return """<section class="tarjeta llave"%(pend)s>
  <div class="llave-cabeza"><h2>Llave de despliegue</h2><span class="insignia %(clase)s">%(texto)s</span></div>
  <p class="ayuda">Llave de solo lectura para <code>%(nombre)s</code>. Huella <code>%(huella)s</code>.</p>
  <div class="llave-publica">
    <label class="etiqueta" for="llave-publica">Llave pública</label>
    <textarea id="llave-publica" readonly rows="3" spellcheck="false">%(publica)s</textarea>
    <button type="button" class="btn btn-linea btn-chico" data-copiar="llave-publica">Copiar</button>
  </div>
  <ol class="llave-pasos">
    <li>En GitHub, abra el repositorio <code>%(nombre)s</code> y vaya a <b>Settings</b> → <b>Deploy keys</b>.</li>
    <li>Pulse <b>Add deploy key</b>, escriba un título (por ejemplo «PaaS») y pegue la llave pública.</li>
    <li>Deje <b>sin marcar</b> «Allow write access»: la plataforma solo necesita leer.</li>
    <li>Guarde y vuelva aquí para comprobar el acceso.</li>
  </ol>
  %(motivo)s
  <div class="llave-pie"><span class="llave-fecha">%(comprobada)s</span>
    <div class="llave-botones">%(regenerar)s%(comprobar)s</div></div>
</section>""" % {
        "pend": ' data-llave-pendiente="1"' if (comprobando or generando) else "",
        "clase": clase, "texto": e(texto), "nombre": e(nombre), "huella": e(str(llave.get("huella") or "")),
        "publica": e(llave["publica"]), "motivo": motivo, "comprobada": comprobada,
        "regenerar": _formulario(perfil, "/origen/llave", u, "Generar otra llave"),
        "comprobar": _formulario(perfil, "/origen/llave/comprobar", u, "Comprobar acceso", "btn btn-primario"),
    }


CSS = r"""
/* Llave de despliegue: la publica a la vista con su copia y los pasos de GitHub. */
.llave h2{margin:0}
.llave-cabeza{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:6px}
.llave-publica{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:8px;align-items:start;margin:12px 0}
.llave-publica .etiqueta{grid-column:1/-1}
.llave-publica textarea{width:100%;font:12.5px/1.5 var(--mono);color:var(--texto);background:var(--papel);
border:1px solid var(--borde);border-radius:var(--r-campo);padding:8px 10px;resize:none;overflow-wrap:anywhere}
.llave-publica button{min-height:36px}
.llave-pasos{margin:4px 0 12px;padding-left:20px;display:flex;flex-direction:column;gap:6px;color:var(--texto)}
.llave-motivo{color:var(--rojo);background:var(--rojo-fondo);border:1px solid #fecaca;border-radius:var(--r-carta);
padding:10px 12px;margin:0 0 12px}
.llave-pie{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;
border-top:1px solid var(--borde);padding-top:12px}
.llave-fecha{font-size:13px;color:var(--suave)}
.llave-botones{display:flex;gap:8px;flex-wrap:wrap}
.llave-accion{margin:0}
.llave-espera{margin:8px 0 0;color:var(--suave)}
@media (max-width:640px){
  .llave-publica{grid-template-columns:1fr}
  .llave-botones,.llave-botones form,.llave-botones .btn{width:100%}
  .llave-botones .btn,.llave-publica button{min-height:44px}
}
"""

JS = r"""
(function(){
  document.addEventListener('click',function(ev){
    var b=ev.target.closest('[data-copiar]');if(!b)return;
    var t=document.getElementById(b.getAttribute('data-copiar'));if(!t)return;
    var fin=function(ok){var txt=b.textContent;b.textContent=ok?'Copiada':'Seleccione y copie';
      setTimeout(function(){b.textContent=txt;},1600);};
    if(navigator.clipboard&&navigator.clipboard.writeText){
      navigator.clipboard.writeText(t.value).then(function(){fin(true);},function(){t.select();fin(false);});
    }else{t.select();try{fin(document.execCommand('copy'));}catch(e){fin(false);}}
  });
  // Mientras el servicio genera o comprueba la llave, la pagina se refresca sola.
  if(document.querySelector('[data-llave-pendiente]'))setTimeout(function(){location.reload();},5000);
})();
"""
