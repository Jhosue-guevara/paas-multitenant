"""
Alertas en la consola del cliente.

El panel (paas-cliente) solo escribe la configuracion en la carpeta del
cliente de la sesion (alertas.json, prueba.json) y lee lo que deja el
servicio de alertas en la zona del administrador (PAAS_ALERTAS/<ns>/). El
namespace y la carpeta salen siempre de perfil, nunca de la peticion.

Interfaz:
    CSS, JS
    ajustes_alertas(perfil, errores=None, guardado=False) -> str
    guardar(perfil, form) -> list[str]
    pedir_prueba(perfil, form) -> list[str]
    vista_alertas(perfil, consulta) -> str
"""

import os
import re
import json
import html
import stat
import secrets
import datetime
import ipaddress
import urllib.parse

ALERTAS = os.environ.get("PAAS_ALERTAS", "/opt/paas/alertas")
PERMITIR_HTTP = os.environ.get("PAAS_ALERTAS_HTTP", "") == "1"
SMTP_HOST = os.environ.get("PAAS_SMTP_HOST", "")
SEGURO_NS = re.compile(r"^[a-z0-9-]{1,63}$")
CORREO = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
SECRETO = re.compile(r"^[0-9a-f]{64}$")
NOMBRES_INTERNOS = ("localhost", ".localhost", ".local", ".internal", ".svc", ".cluster.local",
                    ".home.arpa", ".lan")
EVENTOS = [
    ("despliegue_fallido", "Despliegue fallido", "El último despliegue terminó con error."),
    ("caida", "Aplicación caída", "Ninguna réplica responde a la comprobación de salud durante dos minutos."),
    ("consumo", "Consumo alto", "Peticiones, CPU o memoria por encima del 80 % de su plan."),
    ("certificado", "Certificado por vencer", "Un certificado TLS vence en menos de 14 días."),
]
NOMBRE_EVENTO = dict((c, t) for c, t, _ in EVENTOS)
NOMBRE_EVENTO["prueba"] = "Prueba"
MAX_LEIDO = 2 * 1024 * 1024


# ------------------------------------------------------------ lectura y escritura seguras
def _leer(ruta, maximo=MAX_LEIDO):
    """Bytes de un archivo regular, sin seguir enlaces; None si no existe o no es valido."""
    banderas = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(ruta, banderas)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError("no es un archivo regular")
        if info.st_size > maximo:
            # El historial puede crecer: se lee solo el final.
            os.lseek(fd, info.st_size - maximo, os.SEEK_SET)
        partes, total = [], 0
        while total < maximo:
            b = os.read(fd, 65536)
            if not b:
                break
            partes.append(b)
            total += len(b)
        return b"".join(partes)
    finally:
        os.close(fd)


def _escribir(ruta, datos):
    tmp = "%s.%s.tmp" % (ruta, secrets.token_hex(4))
    banderas = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp, banderas, 0o664)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(datos, fh, indent=2, ensure_ascii=False)
        os.replace(tmp, ruta)
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def _carpeta_cliente(perfil):
    return os.path.dirname(perfil["archivo"])


def _carpeta_alertas(perfil):
    ns = str(perfil.get("namespace") or "")
    if not SEGURO_NS.match(ns):
        raise ValueError("namespace no valido")
    return os.path.join(ALERTAS, ns)


def leer_config(perfil):
    conf = {"webhook": "", "correo": "", "eventos": [c for c, _, _ in EVENTOS], "secreto": ""}
    try:
        datos = json.loads((_leer(os.path.join(_carpeta_cliente(perfil), "alertas.json"), 64 * 1024)
                            or b"{}").decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        datos = {}
    if not isinstance(datos, dict):
        return conf
    for clave in ("webhook", "correo"):
        if isinstance(datos.get(clave), str):
            conf[clave] = datos[clave][:500]
    if isinstance(datos.get("eventos"), list):
        conf["eventos"] = [c for c, _, _ in EVENTOS if c in datos["eventos"]]
    if isinstance(datos.get("secreto"), str) and SECRETO.match(datos["secreto"]):
        conf["secreto"] = datos["secreto"]
    return conf


# ------------------------------------------------------------ validacion
def revisar_url(url):
    """Las mismas reglas sin resolucion que aplica el servicio. Devuelve el error o None."""
    if len(url) > 500 or any(c in url for c in " \t\r\n"):
        return "La dirección del webhook no es válida."
    p = urllib.parse.urlsplit(url)
    esquema = p.scheme.lower()
    if esquema not in ("https", "http") or (esquema == "http" and not PERMITIR_HTTP):
        return "El webhook debe ser una dirección https://."
    if p.username is not None or p.password is not None or "@" in p.netloc:
        return "La dirección del webhook no puede llevar usuario ni contraseña."
    if p.fragment:
        return "La dirección del webhook no puede llevar fragmento (#)."
    try:
        puerto = p.port
    except ValueError:
        return "El puerto del webhook no es válido."
    esperado = 443 if esquema == "https" else 80
    if puerto not in (None, esperado):
        return "El webhook solo puede usar el puerto %d." % esperado
    host = (p.hostname or "").rstrip(".").lower()
    if not host:
        return "Falta el servidor en la dirección del webhook."
    if host == "localhost" or host.endswith(NOMBRES_INTERNOS):
        return "El webhook no puede apuntar a una dirección interna."
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if not ip.is_global or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
        return "El webhook no puede apuntar a una dirección interna."
    return None


def guardar(perfil, form):
    """Valida y guarda alertas.json en la carpeta del cliente de la sesion."""
    valor = lambda c: (form.get(c, [""])[0] or "").strip()
    errores = []
    webhook, correo = valor("webhook"), valor("correo")
    if webhook:
        e = revisar_url(webhook)
        if e:
            errores.append(e)
    if correo and not CORREO.match(correo):
        errores.append("El correo no tiene un formato válido.")
    eventos = [c for c, _, _ in EVENTOS if c in form.get("eventos", [])]
    if errores:
        return errores
    previa = leer_config(perfil)
    secreto = previa["secreto"]
    if not secreto or valor("regenerar") == "1":
        secreto = secrets.token_hex(32)
    _escribir(os.path.join(_carpeta_cliente(perfil), "alertas.json"),
              {"webhook": webhook, "correo": correo, "eventos": eventos, "secreto": secreto,
               "actualizado": datetime.datetime.now().isoformat(timespec="seconds")})
    return []


def pedir_prueba(perfil, form):
    conf = leer_config(perfil)
    if not conf["webhook"] and not (conf["correo"] and SMTP_HOST):
        return ["Configure un webhook antes de enviar una prueba."]
    _escribir(os.path.join(_carpeta_cliente(perfil), "prueba.json"),
              {"solicitado": datetime.datetime.now().isoformat(timespec="seconds")})
    return []


# ------------------------------------------------------------ vistas
def _avisos(errores, guardado, texto_ok):
    partes = []
    if guardado:
        partes.append('<div class="alr-ok" role="status">%s</div>' % html.escape(texto_ok))
    if errores:
        partes.append('<div class="aviso-error" role="alert"><b>Revise estos datos</b><ul>%s</ul></div>'
                      % "".join("<li>%s</li>" % html.escape(x) for x in errores))
    return "".join(partes)


def ajustes_alertas(perfil, errores=None, guardado=False, form=None):
    e = html.escape
    conf = leer_config(perfil)
    if form:                                           # tras un error se muestra lo que escribio
        conf["webhook"] = (form.get("webhook", [""])[0] or "")[:500]
        conf["correo"] = (form.get("correo", [""])[0] or "")[:254]
        conf["eventos"] = [c for c, _, _ in EVENTOS if c in form.get("eventos", [])]
    base, csrf = e(perfil.get("base", "")), e(perfil.get("csrf", ""))
    casillas = "".join(
        '<label class="alr-evento"><input type="checkbox" name="eventos" value="%s"%s>'
        '<span><b>%s</b><em>%s</em></span></label>'
        % (c, " checked" if c in conf["eventos"] else "", e(t), e(x)) for c, t, x in EVENTOS)
    if SMTP_HOST:
        nota_correo = '<span class="pista">Se envía desde el servidor de correo de la plataforma.</span>'
        attr_correo = ""
    else:
        nota_correo = ('<span class="pista alr-desactivado">El envío por correo está preparado pero '
                       'desactivado: este servidor no tiene un servidor de correo configurado. Puede dejar la '
                       'dirección guardada; se usará cuando el administrador lo active.</span>')
        attr_correo = ""
    secreto = conf["secreto"]
    bloque_secreto = (
        '<div class="alr-secreto"><span class="etiqueta">Secreto de firma</span>'
        '<div class="alr-secreto-fila"><code id="alr-secreto" data-valor="%s">%s</code>'
        '<button type="button" class="btn btn-linea btn-chico" data-alr="mostrar" aria-controls="alr-secreto" '
        'aria-pressed="false">Mostrar</button>'
        '<button type="button" class="btn btn-linea btn-chico" data-alr="copiar">Copiar</button></div>'
        '<span class="pista">Cada aviso lleva la cabecera <code>X-PaaS-Firma: sha256=&lt;HMAC-SHA256 del cuerpo&gt;</code>. '
        'Calcúlela con este secreto para comprobar que el aviso viene de la plataforma.</span>'
        '<label class="alr-regenerar"><input type="checkbox" name="regenerar" value="1"> Generar un secreto nuevo al guardar</label></div>'
        % (e(secreto), "•" * 24)) if secreto and perfil.get("ver_credenciales", True) else (
        '<p class="pista">Su rol no permite ver el secreto de firma.</p>') if secreto else (
        '<p class="pista">El secreto de firma se genera al guardar por primera vez.</p>')
    prueba_deshabilitada = "" if (conf["webhook"] or (conf["correo"] and SMTP_HOST)) else " disabled"
    return """<section class="tarjeta alr-ajustes" id="alertas" aria-labelledby="alr-titulo">
  <h3 id="alr-titulo">Alertas</h3>
  <p class="alr-explica">A dónde avisarle cuando algo necesita su atención. Un aviso no se repite mientras el
     problema siga activo; cuando se resuelve le llega un aviso de resolución.</p>
  %(avisos)s
  <form method="post" action="%(base)s/alertas/ajustes" class="alr-form" novalidate>
    <input type="hidden" name="csrf" value="%(csrf)s">
    <div class="alr-campos">
      <label class="campo"><span class="etiqueta">Webhook</span>
        <input type="text" name="webhook" value="%(webhook)s" placeholder="https://hooks.ejemplo.com/paas"
               inputmode="url" autocomplete="off" autocapitalize="off" spellcheck="false" data-regla="webhook">
        <span class="pista">Recibe un POST con JSON. Solo direcciones https públicas en el puerto 443.</span></label>
      <label class="campo"><span class="etiqueta">Correo</span>
        <input type="text" name="correo" value="%(correo)s" placeholder="equipo@ejemplo.com" inputmode="email"
               autocomplete="off" autocapitalize="off" spellcheck="false"%(attr_correo)s>
        %(nota_correo)s</label>
    </div>
    <fieldset class="alr-eventos"><legend class="etiqueta">Eventos</legend>%(casillas)s</fieldset>
    %(secreto)s
    <div class="alr-acciones"><button class="btn btn-primario" type="submit">Guardar alertas</button></div>
  </form>
  <form method="post" action="%(base)s/alertas/prueba" class="alr-prueba">
    <input type="hidden" name="csrf" value="%(csrf)s">
    <button class="btn btn-linea" type="submit"%(prueba)s>Enviar prueba</button>
    <span class="pista">%(nota_prueba)s</span>
  </form>
</section>""" % {
        "avisos": _avisos(errores or [], guardado, "Alertas guardadas."), "base": base, "csrf": csrf,
        "webhook": e(conf["webhook"]), "correo": e(conf["correo"]), "attr_correo": attr_correo,
        "nota_correo": nota_correo, "casillas": casillas, "secreto": bloque_secreto,
        "prueba": prueba_deshabilitada,
        "nota_prueba": ("Llega en el próximo minuto y queda en el historial de alertas." if not prueba_deshabilitada
                        else "Guarde un webhook para poder enviar una prueba."),
    }


def _leer_historial(perfil):
    datos = _leer(os.path.join(_carpeta_alertas(perfil), "historial.jsonl"))
    if datos is None:
        return []
    filas = []
    for linea in datos.decode("utf-8", "replace").splitlines():
        try:
            x = json.loads(linea)
        except ValueError:
            continue
        if isinstance(x, dict):
            filas.append(x)
    return list(reversed(filas))


def _leer_activas(perfil):
    datos = _leer(os.path.join(_carpeta_alertas(perfil), "estado.json"), 256 * 1024)
    try:
        estado = json.loads(datos.decode("utf-8")) if datos else {}
    except (ValueError, UnicodeDecodeError):
        return []
    claves = estado.get("claves") if isinstance(estado, dict) else None
    if not isinstance(claves, dict):
        return []
    return [v for v in claves.values() if isinstance(v, dict) and v.get("estado") == "activa"]


def _fecha(texto):
    try:
        return datetime.datetime.fromisoformat(str(texto)).strftime("%d/%m/%Y %H:%M")
    except ValueError:
        return "sin fecha"


def _canales(canales):
    e = html.escape
    if not isinstance(canales, dict) or not canales:
        return '<span class="alr-canal neutro">Sin canales configurados</span>'
    partes = []
    for nombre in ("webhook", "correo"):
        c = canales.get(nombre)
        if not isinstance(c, dict):
            continue
        clase = "ok" if c.get("ok") else ("neutro" if "desactivado" in str(c.get("detalle")) else "fallo")
        partes.append('<span class="alr-canal %s" title="%s">%s: %s</span>'
                      % (clase, e(str(c.get("detalle") or "")[:200]), e(nombre.capitalize()),
                         "entregado" if c.get("ok") else e(str(c.get("detalle") or "error")[:80])))
    return "".join(partes)


def vista_alertas(perfil, consulta):
    e = html.escape
    base = e(perfil.get("base", ""))
    filtro = (consulta.get("evento") or [""])[0]
    if filtro not in NOMBRE_EVENTO:
        filtro = ""
    filtros = '<a href="%s/alertas"%s>Todas</a>' % (base, ' aria-current="page"' if not filtro else "")
    filtros += "".join('<a href="%s/alertas?evento=%s"%s>%s</a>'
                       % (base, c, ' aria-current="page"' if c == filtro else "", e(t))
                       for c, t in NOMBRE_EVENTO.items())
    try:
        historial = _leer_historial(perfil)
        activas = _leer_activas(perfil)
    except (OSError, ValueError):
        return ('<div class="aviso-error" role="alert"><b>No se pudo leer el historial de alertas.</b>'
                'Vuelva a intentarlo en unos minutos.</div>')
    if activas:
        bloque_activas = ('<section class="tarjeta alr-activas" aria-labelledby="alr-act"><h3 id="alr-act">Activas ahora</h3><ul>%s</ul></section>'
                          % "".join('<li><span class="insignia fallo">%s</span><span>%s</span><time>desde %s</time></li>'
                                    % (e(NOMBRE_EVENTO.get(a.get("evento"), "Alerta")), e(str(a.get("mensaje") or "")[:300]),
                                       e(_fecha(a.get("desde")))) for a in activas))
    else:
        bloque_activas = ('<section class="tarjeta alr-activas"><h3>Activas ahora</h3>'
                          '<p class="alr-nada">No hay ningún problema activo.</p></section>')
    if filtro:
        historial = [x for x in historial if x.get("evento") == filtro]
    if historial:
        filas = "".join(
            '<li class="alr-fila"><div class="alr-l1"><span class="insignia %s">%s</span><b>%s</b>'
            '<time>%s</time></div><p>%s</p><div class="alr-l3">%s</div></li>'
            % ("ok" if x.get("estado") == "resuelta" else "neutro" if x.get("estado") == "prueba" else "fallo",
               "Resuelta" if x.get("estado") == "resuelta" else "Prueba" if x.get("estado") == "prueba" else "Alerta",
               e(NOMBRE_EVENTO.get(x.get("evento"), "Alerta")), e(_fecha(x.get("fecha"))),
               e(str(x.get("mensaje") or "")[:400]), _canales(x.get("canales")))
            for x in historial[:200])
        lista = '<ul class="alr-lista">%s</ul>' % filas
    elif filtro:
        lista = '<div class="vacio"><b>No hay alertas de este tipo.</b><a href="%s/alertas">Ver todas</a></div>' % base
    else:
        lista = ('<div class="vacio"><b>Todavía no se envió ninguna alerta.</b>'
                 'Configure a dónde avisarle en <a href="%s/ajustes#alertas">Ajustes</a>.</div>' % base)
    return """<div class="alr">
  %(activas)s
  <div class="alr-cabeza"><h3>Alertas enviadas</h3><a class="btn btn-linea btn-chico" href="%(base)s/ajustes#alertas">Configurar</a></div>
  <nav class="alr-filtros" aria-label="Filtrar por evento">%(filtros)s</nav>
  %(lista)s
</div>""" % {"activas": bloque_activas, "base": base, "filtros": filtros, "lista": lista}


CSS = r"""
.alr-ajustes h3,.alr-activas h3,.alr-cabeza h3{font-size:16px;font-weight:600;margin:0 0 4px}
.alr-explica{color:var(--suave);margin:0 0 16px;max-width:70ch}
.alr-campos{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:16px;margin-bottom:16px}
.alr-desactivado{color:var(--ambar)}
.alr-eventos{border:0;padding:0;margin:0 0 16px;display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:8px}
.alr-eventos legend{margin-bottom:8px}
.alr-evento{display:flex;gap:10px;align-items:flex-start;border:1px solid var(--borde);border-radius:var(--r-boton);
padding:12px;min-height:44px;cursor:pointer}
.alr-evento:has(input:checked){border-color:var(--texto)}
.alr-evento input{width:16px;height:16px;margin:2px 0 0;accent-color:var(--accion);flex:none}
.alr-evento b{display:block;font-weight:600;font-size:14px}
.alr-evento em{display:block;font-style:normal;font-size:13px;color:var(--suave)}
.alr-secreto{margin-bottom:16px}
.alr-secreto-fila{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:4px 0 6px}
.alr-secreto code{font-family:var(--mono);font-size:12.5px;background:var(--papel);border:1px solid var(--borde);
border-radius:var(--r-campo);padding:6px 10px;overflow-wrap:anywhere;max-width:100%}
.alr-regenerar{display:flex;gap:8px;align-items:center;font-size:13px;color:var(--suave);margin-top:8px;min-height:44px}
.alr-acciones{display:flex;justify-content:flex-end}
.alr-prueba{display:flex;gap:12px;align-items:center;flex-wrap:wrap;border-top:1px solid var(--borde);
margin-top:16px;padding-top:16px}
.alr-ok{border:1px solid #bbf7d0;background:var(--verde-fondo);color:var(--verde);border-radius:var(--r-carta);
padding:10px 12px;margin-bottom:16px}
.alr{display:flex;flex-direction:column;gap:16px}
.alr-activas ul{list-style:none;margin:8px 0 0;padding:0;display:flex;flex-direction:column;gap:8px}
.alr-activas li{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
.alr-activas time{color:var(--suave);font-size:13px}
.alr-nada{color:var(--suave);margin:4px 0 0}
.alr-cabeza{display:flex;align-items:center;justify-content:space-between;gap:12px}
.alr-filtros{display:flex;gap:4px;flex-wrap:wrap}
.alr-filtros a{display:inline-flex;align-items:center;min-height:36px;padding:0 12px;border-radius:var(--r-tag);
color:var(--suave);font-weight:500;font-size:14px}
.alr-filtros a:hover{background:var(--papel);color:var(--texto);text-decoration:none}
.alr-filtros a[aria-current=page]{background:var(--texto);color:#fff}
.alr-lista{list-style:none;margin:0;padding:0;border:1px solid var(--borde);border-radius:var(--r-carta);background:var(--canvas)}
.alr-fila{padding:14px 16px;border-top:1px solid var(--borde)}
.alr-fila:first-child{border-top:0}
.alr-l1{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.alr-l1 time{margin-left:auto;color:var(--suave);font-size:13px;font-variant-numeric:tabular-nums}
.alr-fila p{margin:6px 0;overflow-wrap:anywhere}
.alr-l3{display:flex;gap:8px;flex-wrap:wrap}
.alr-canal{font-size:12.5px;border:1px solid var(--borde);border-radius:var(--r-tag);padding:2px 10px;color:var(--suave)}
.alr-canal.ok{color:var(--verde);background:var(--verde-fondo);border-color:#bbf7d0}
.alr-canal.fallo{color:var(--rojo);background:var(--rojo-fondo);border-color:#fecaca}
@media (max-width:640px){
  .alr-filtros a{min-height:44px}
  .alr-l1 time{margin-left:0;width:100%}
  .alr-acciones .btn,.alr-prueba .btn{min-height:44px;width:100%}
}
"""

JS = r"""
(function(){
'use strict';
var s=document.getElementById('alr-secreto');
document.addEventListener('click',function(ev){
  var b=ev.target.closest&&ev.target.closest('[data-alr]');if(!b||!s)return;
  var v=s.getAttribute('data-valor')||'';
  if(b.getAttribute('data-alr')==='mostrar'){
    var ver=b.getAttribute('aria-pressed')!=='true';
    s.textContent=ver?v:'•'.repeat(24);b.setAttribute('aria-pressed',String(ver));
    b.textContent=ver?'Ocultar':'Mostrar';
  }else{
    var hecho=function(){var t=b.textContent;b.textContent='Copiado';setTimeout(function(){b.textContent=t;},1500);};
    if(navigator.clipboard)navigator.clipboard.writeText(v).then(hecho,function(){});
  }
});
var w=document.querySelector('input[data-regla=webhook]');
if(w){
  var revisar=function(){
    var v=w.value.trim(),m='';
    if(v){
      if(!/^https:\/\//i.test(v))m='Use una dirección https://.';
      else if(/^https:\/\/[^\/]*@/i.test(v))m='Sin usuario ni contraseña en la dirección.';
      else if(/^https:\/\/(localhost|127\.|10\.|192\.168\.|169\.254\.|\[)/i.test(v))m='No puede apuntar a una dirección interna.';
    }
    if(typeof pintar==='function')pintar(w,m);
  };
  w.addEventListener('blur',revisar);w.addEventListener('input',function(){if(w.getAttribute('aria-invalid'))revisar();});
}
})();
"""
