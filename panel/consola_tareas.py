"""
Pantalla de tareas programadas (pestaña del proyecto).

El panel solo escribe el estado DESEADO en la carpeta del cliente de la
sesion: tareas.json (nombre, cron, comando, imagen) y ejecutar.json para
"ejecutar ahora". El servicio paas-tareas crea los CronJob y deja el estado
REAL y la salida de la ultima ejecucion en la zona del administrador
(TAREAS/<ns>/), que aqui solo se lee.

El namespace sale siempre del perfil de la sesion y el nombre de la tarea se
valida antes de construir cualquier ruta: ni "../" ni el nombre de una tarea
de otro inquilino llegan a leer un archivo ajeno.
"""

import os
import sys
import re
import json
import html
import stat
import datetime
import tempfile

import tareas as t

SEGURO_NS = re.compile(r"^[a-z0-9-]{1,63}$")
ESTADOS = {
    "activa": ("ok", "Programada"),
    "pendiente": ("curso", "En cola"),
    "rechazada": ("fallo", "Rechazada"),
    "error": ("fallo", "Error"),
}
RESULTADOS = {
    "ok": ("ok", "Terminó bien"),
    "fallo": ("fallo", "Falló"),
    "en_curso": ("curso", "En ejecución"),
    "pendiente": ("curso", "Esperando"),
    "rechazada": ("fallo", "Cancelada"),
}


class ErrorLectura(Exception):
    pass


def _ns(perfil):
    ns = str(perfil.get("namespace", ""))
    if not SEGURO_NS.match(ns):
        raise ErrorLectura("La cuenta no tiene un espacio válido.")
    return ns


def _leer(ruta, maximo):
    """Bytes del archivo o None si no existe. Sin seguir enlaces y con tope de tamaño."""
    banderas = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_BINARY", 0))
    try:
        fd = os.open(ruta, banderas)
    except FileNotFoundError:
        return None
    except OSError as err:
        # El cliente ve un mensaje general; el motivo real queda en la bitacora.
        print("[consola_tareas] %s: %s" % (ruta, err.strerror or err), file=sys.stderr, flush=True)
        raise ErrorLectura("No se pudo leer el estado de las tareas.")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximo:
            raise ErrorLectura("El estado de las tareas no es válido.")
        return os.read(fd, maximo + 1)
    finally:
        os.close(fd)


def _json(ruta, maximo=256 * 1024):
    datos = _leer(ruta, maximo)
    if datos is None:
        return None
    try:
        return json.loads(datos.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ErrorLectura("El estado de las tareas no es válido.")


def _carpeta(perfil):
    return os.path.dirname(perfil["archivo"])


def deseadas(perfil):
    datos = _json(os.path.join(_carpeta(perfil), "tareas.json"), 128 * 1024)
    lista = datos.get("tareas") if isinstance(datos, dict) else None
    return [x for x in (lista or []) if isinstance(x, dict) and t.NOMBRE_TAREA.match(str(x.get("nombre", "")))]


def estado_real(perfil):
    datos = _json(os.path.join(t.TAREAS, _ns(perfil), "estado.json"))
    return datos if isinstance(datos, dict) else {}


def _escribir(perfil, nombre, datos):
    """Escritura atomica en la carpeta del cliente de la sesion."""
    carpeta = _carpeta(perfil)
    fd, tmp = tempfile.mkstemp(prefix=".tareas-", suffix=".json", dir=carpeta)
    # mkstemp crea el archivo con 600. Con 640 lo leen el watcher y los servicios
    # (paas-admin, miembro de paas-edicion); el grupo lo hereda de la carpeta 2770.
    if hasattr(os, "fchmod"):
        os.fchmod(fd, 0o640)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(datos, fh, indent=2, ensure_ascii=False)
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


def _tope(perfil):
    return int((perfil.get("plan") or {}).get("maxTareas", t.MAX_TAREAS))


def _campo(form, clave):
    return (form.get(clave, [""])[0] or "")


# ============================================================ acciones
def crear(perfil, d, form):
    ns = _ns(perfil)
    tarea, errores = t.validar_tarea({
        "nombre": _campo(form, "nombre").strip(),
        "cron": _campo(form, "cron"),
        "comando": _campo(form, "comando"),
        "imagen_propia": _campo(form, "imagen_propia") == "on",
        "imagen": _campo(form, "imagen"),
    }, ns)
    if errores:
        return errores
    lista = deseadas(perfil)
    if any(x.get("nombre") == tarea["nombre"] for x in lista):
        return ["Ya existe una tarea llamada %s." % tarea["nombre"]]
    if len(lista) >= _tope(perfil):
        return ["Su plan admite %d tareas programadas. Elimine una antes de crear otra." % _tope(perfil)]
    lista.append(dict(tarea, creada=datetime.datetime.now().isoformat(timespec="seconds")))
    _escribir(perfil, "tareas.json", {"tareas": lista})
    return []


def eliminar(perfil, nombre, form):
    if not t.NOMBRE_TAREA.match(str(nombre)):
        return ["La tarea no existe."]
    lista = deseadas(perfil)
    if not any(x.get("nombre") == nombre for x in lista):
        return ["La tarea no existe."]
    if _campo(form, "confirmar") != nombre:
        return ["Confirme la eliminación de %s." % nombre]
    _escribir(perfil, "tareas.json", {"tareas": [x for x in lista if x.get("nombre") != nombre]})
    return []


def ejecutar(perfil, nombre, form):
    if not t.NOMBRE_TAREA.match(str(nombre)) or not any(x.get("nombre") == nombre for x in deseadas(perfil)):
        return ["La tarea no existe."]
    _escribir(perfil, "ejecutar.json", {"nombre": nombre,
                                        "solicitado": datetime.datetime.now().isoformat(timespec="seconds")})
    return []


# ============================================================ vistas
def _insignia(par):
    clase, texto = par
    return '<span class="insignia %s">%s</span>' % (clase, html.escape(texto))


def _fecha(iso):
    try:
        f = datetime.datetime.fromisoformat(iso).astimezone(t.zona())
    except (TypeError, ValueError):
        return "Sin dato"
    return f.strftime("%d/%m %H:%M")


def _duracion(s):
    if not isinstance(s, int):
        return "Sin dato"
    return "%d s" % s if s < 60 else "%d min %d s" % (s // 60, s % 60)


def _fila(perfil, nombre, deseo, real):
    e = html.escape
    base = perfil["base"]
    cron = deseo.get("cron", "")
    try:
        cuando = t.describir(cron)
        proxima = t.siguientes(cron)
        proxima = _fecha(proxima[0].isoformat()) if proxima else "Nunca"
    except t.CronInvalido:
        cuando, proxima = "Expresión no válida", "Sin dato"
    estado = (real or {}).get("estado", "pendiente")
    ultima = (real or {}).get("ultima") or {}
    motivo = (real or {}).get("motivo") or ""
    if not real:
        motivo = "La plataforma la creará en menos de un minuto."
    if ultima:
        ultima_txt = "%s %s" % (_fecha(ultima.get("inicio", "")), _insignia(RESULTADOS.get(
            ultima.get("resultado"), ("neutro", "Sin dato"))))
        if ultima.get("manual"):
            ultima_txt += ' <span class="tar-nota">a mano</span>'
    else:
        ultima_txt = '<span class="tar-nota">Todavía no corrió</span>'
    csrf = e(perfil.get("csrf", ""))
    acciones = []
    if ultima:
        acciones.append('<a class="btn btn-linea btn-chico" href="%s/tareas/%s/salida">Ver salida</a>' % (e(base), e(nombre)))
    if estado == "activa":
        acciones.append('<form method="post" action="%s/tareas/%s/ejecutar"><input type="hidden" name="csrf" value="%s">'
                        '<button class="btn btn-linea btn-chico" type="submit">Ejecutar ahora</button></form>'
                        % (e(base), e(nombre), csrf))
    acciones.append('<details class="tar-borrar"><summary class="btn btn-linea btn-chico">Eliminar</summary>'
                    '<form method="post" action="%s/tareas/%s/eliminar"><input type="hidden" name="csrf" value="%s">'
                    '<input type="hidden" name="confirmar" value="%s"><p>Se borra la tarea y su historial.</p>'
                    '<button class="btn btn-peligro btn-chico" type="submit">Eliminar %s</button></form></details>'
                    % (e(base), e(nombre), csrf, e(nombre), e(nombre)))
    return ('<tr><td data-t="Tarea"><b class="tar-nombre">%s</b><code class="tar-cmd">%s</code>%s</td>'
            '<td data-t="Cuándo corre">%s<br><code>%s</code></td>'
            '<td data-t="Próxima">%s</td>'
            '<td data-t="Última">%s</td>'
            '<td data-t="Duración">%s</td>'
            '<td data-t="Estado">%s%s</td>'
            '<td class="tar-acciones">%s</td></tr>'
            % (e(nombre), e(deseo.get("comando", "")[:80]),
               ' <span class="tar-nota">imagen %s</span>' % e(deseo.get("imagen")) if not deseo.get("imagen_propia", True) else "",
               e(cuando[:1].upper() + cuando[1:]), e(cron), e(proxima), ultima_txt,
               e(_duracion(ultima.get("duracion"))) if ultima else "Sin dato",
               _insignia(ESTADOS.get(estado, ("neutro", estado))),
               '<div class="tar-motivo">%s</div>' % e(motivo) if motivo and estado != "activa" else "",
               "".join(acciones)))


def _formulario(perfil, errores, previo):
    e = html.escape
    previo = previo or {}
    propia = previo.get("imagen_propia", "on") == "on"
    avisos = ('<div class="aviso-error" role="alert"><b>Revise la tarea</b><ul>%s</ul></div>'
              % "".join("<li>%s</li>" % e(x) for x in errores)) if errores else ""
    return """<section class="tarjeta tar-nueva" aria-labelledby="tar-nueva-t">
  <h3 id="tar-nueva-t">Nueva tarea</h3>
  %(avisos)s
  <form method="post" action="%(base)s/tareas" class="tar-form" novalidate>
    <input type="hidden" name="csrf" value="%(csrf)s">
    <label class="campo"><span class="etiqueta">Nombre</span>
      <input type="text" name="nombre" value="%(nombre)s" required maxlength="32" pattern="[a-z][a-z0-9-]{1,30}[a-z0-9]"
             autocomplete="off" spellcheck="false" placeholder="limpiar-sesiones">
      <span class="pista">Minúsculas, números y guion; de 3 a 32 caracteres.</span></label>
    <label class="campo"><span class="etiqueta">Expresión cron</span>
      <input type="text" name="cron" id="tar-cron" value="%(cron)s" required maxlength="100"
             autocomplete="off" spellcheck="false" placeholder="0 3 * * *">
      <span class="pista" id="tar-describe" aria-live="polite">Minuto, hora, día del mes, mes y día de la semana. Hora de %(zona)s.</span></label>
    <label class="campo tar-ancho"><span class="etiqueta">Comando</span>
      <textarea name="comando" rows="3" maxlength="%(maxcmd)d" required spellcheck="false"
                placeholder="python manage.py limpiar_sesiones">%(comando)s</textarea>
      <span class="pista">Se ejecuta con /bin/sh -c, con las mismas variables de entorno y bases de datos que su aplicación.</span></label>
    <fieldset class="tar-ancho tar-imagen"><legend class="etiqueta">Imagen</legend>
      <label class="opcion"><input type="radio" name="imagen_propia" value="on" %(m_propia)s>
        La misma imagen que su aplicación</label>
      <label class="opcion"><input type="radio" name="imagen_propia" value="off" %(m_otra)s>
        Otra imagen pública</label>
      <input type="text" name="imagen" value="%(imagen)s" maxlength="160" placeholder="python:3.12-slim"
             aria-label="Imagen pública" autocomplete="off" spellcheck="false">
    </fieldset>
    <p class="tar-nota tar-ancho">Cada ejecución usa 1 pod con 50m de CPU y 64 MiB reservados, hasta 15 minutos.
      Se descuenta de la cuota de su plan: si no cabe, la tarea queda rechazada con el motivo.</p>
    <div class="tar-ancho"><button class="btn btn-primario" type="submit">Crear tarea</button></div>
  </form>
</section>""" % {"avisos": avisos, "base": e(perfil["base"]), "csrf": e(perfil.get("csrf", "")),
                 "nombre": e(previo.get("nombre", "")), "cron": e(previo.get("cron", "")),
                 "comando": e(previo.get("comando", "")), "imagen": e(previo.get("imagen", "")),
                 "m_propia": "checked" if propia else "", "m_otra": "" if propia else "checked",
                 "maxcmd": t.MAX_COMANDO, "zona": e(t.ZONA)}


def vista_tareas(perfil, d, consulta, errores=None, previo=None):
    e = html.escape
    try:
        lista = deseadas(perfil)
        real = estado_real(perfil)
    except ErrorLectura as err:
        return '<div class="aviso-error" role="alert"><b>No se pudieron leer las tareas</b>%s</div>' % e(str(err))
    tareas_reales = real.get("tareas") if isinstance(real.get("tareas"), dict) else {}
    avisos = []
    manual = real.get("manual") if isinstance(real.get("manual"), dict) else {}
    if manual.get("estado") == "rechazada" and manual.get("motivo"):
        avisos.append('<div class="aviso-error" role="status"><b>No se ejecutó %s</b>%s</div>'
                      % (e(str(manual.get("nombre", ""))), e(manual["motivo"])))
    if (consulta.get("ejecutar") or [""])[0] == "1":
        avisos.append('<div class="exito" role="status">Ejecución solicitada. Aparecerá en la tabla en menos de un minuto.</div>')
    if lista:
        filas = "".join(_fila(perfil, x["nombre"], x, tareas_reales.get(x["nombre"])) for x in lista)
        tabla = ('<div class="tarjeta tar-lista"><table class="tar-tabla"><thead><tr><th scope="col">Tarea</th>'
                 '<th scope="col">Cuándo corre</th><th scope="col">Próxima</th><th scope="col">Última</th>'
                 '<th scope="col">Duración</th><th scope="col">Estado</th><th scope="col"><span class="tar-oculto">Acciones</span></th>'
                 '</tr></thead><tbody>%s</tbody></table></div>' % filas)
    else:
        tabla = ('<div class="tarjeta vacio"><b>Todavía no tiene tareas programadas</b>'
                 '<p>Use una tarea para lo que su aplicación debe hacer cada cierto tiempo: limpiar sesiones, '
                 'enviar un resumen o generar un respaldo.</p></div>')
    tope = _tope(perfil)
    cabeza = ('<p class="tar-cupo">%d de %d tareas de su plan · como máximo %d en ejecución a la vez</p>'
              % (len(lista), tope, int((perfil.get("plan") or {}).get("maxTareasSimultaneas", t.MAX_SIMULTANEAS))))
    formulario = (_formulario(perfil, errores or [], previo) if len(lista) < tope else
                  '<div class="tarjeta vacio"><b>Llegó al máximo de tareas de su plan</b>'
                  '<p>Elimine una tarea para crear otra.</p></div>')
    return '<div class="tar">%s%s%s%s</div>' % ("".join(avisos), cabeza, tabla, formulario)


def vista_salida(perfil, nombre):
    """Salida de la ultima ejecucion; None si la tarea no es del cliente de la sesion."""
    e = html.escape
    if not t.NOMBRE_TAREA.match(str(nombre)):
        return None
    try:
        if not any(x.get("nombre") == nombre for x in deseadas(perfil)):
            return None
        real = (estado_real(perfil).get("tareas") or {}).get(nombre) or {}
        datos = _leer(os.path.join(t.TAREAS, _ns(perfil), "salidas", nombre + ".log"), t.MAX_SALIDA)
    except ErrorLectura as err:
        return '<div class="aviso-error" role="alert"><b>No se pudo leer la salida</b>%s</div>' % e(str(err))
    ultima = real.get("ultima") or {}
    cabeza = ('<p class="tar-cupo">%s · %s · %s</p>' % (
        e(_fecha(ultima.get("inicio", ""))), _insignia(RESULTADOS.get(ultima.get("resultado"), ("neutro", "Sin dato"))),
        e(_duracion(ultima.get("duracion"))))) if ultima else ""
    if datos is None or not datos.strip():
        cuerpo = ('<div class="tarjeta vacio"><b>Sin salida todavía</b><p>La salida aparece cuando la tarea '
                  'corre al menos una vez y escribe algo.</p></div>')
    else:
        cuerpo = '<pre class="tar-salida" tabindex="0">%s</pre>' % e(datos.decode("utf-8", "replace"))
    return ('<div class="tar">%s%s<p><a href="%s/tareas">Volver a las tareas</a></p></div>'
            % (cabeza, cuerpo, e(perfil["base"])))


CSS = r"""
.tar{display:flex;flex-direction:column;gap:16px}
.tar-cupo{margin:0;color:var(--suave);font-size:13.5px}
.tar-lista{padding:0;overflow-x:auto}
.tar-tabla{width:100%;border-collapse:collapse;font-size:14px}
.tar-tabla th{text-align:left;font-weight:500;color:var(--suave);font-size:13px;padding:10px 14px;border-bottom:1px solid var(--borde);background:var(--papel)}
.tar-tabla td{padding:12px 14px;border-bottom:1px solid var(--borde);vertical-align:top}
.tar-tabla tr:last-child td{border-bottom:0}
.tar-nombre{display:block}
.tar-cmd{display:inline-block;max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12px;margin-top:4px}
.tar-nota{color:var(--suave);font-size:12.5px}
.tar-motivo{color:var(--rojo);font-size:12.5px;margin-top:4px;max-width:260px}
.tar-acciones{display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end}
.tar-acciones form{margin:0}
.tar-borrar{position:relative}
.tar-borrar summary{list-style:none;cursor:pointer}
.tar-borrar summary::-webkit-details-marker{display:none}
.tar-borrar[open] form{position:absolute;right:0;top:calc(100% + 6px);z-index:5;width:240px;background:var(--canvas);
border:1px solid var(--borde);border-radius:var(--r-carta);padding:12px;box-shadow:rgba(0,0,0,.08) 0 8px 24px}
.tar-borrar p{margin:0 0 10px;font-size:13px;color:var(--suave)}
.btn-peligro{background:var(--rojo);color:#fff;border:1px solid var(--rojo)}
.tar-oculto{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
.tar-nueva h3{margin:0 0 12px;font-size:16px}
.tar-form{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:16px}
.tar-ancho{grid-column:1/-1}
.tar-form textarea{width:100%;font-family:var(--mono);font-size:13px;border:1px solid var(--borde-fuerte);
border-radius:var(--r-campo);padding:10px 12px;resize:vertical}
.tar-imagen{border:0;padding:0;margin:0;display:flex;flex-wrap:wrap;gap:8px 16px;align-items:center}
.tar-imagen .opcion{display:inline-flex;align-items:center;gap:8px;min-height:44px}
.tar-imagen input[type=text]{flex:1 1 220px}
.tar-salida{margin:0;background:#fafafa;border:1px solid var(--borde);border-radius:var(--r-carta);padding:14px 16px;
font-family:var(--mono);font-size:12.5px;line-height:1.6;max-height:70vh;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere}
@media (max-width:760px){
  .tar-form{grid-template-columns:1fr}
  .tar-tabla thead{display:none}
  .tar-tabla tr{display:block;border-bottom:1px solid var(--borde);padding:8px 0}
  .tar-tabla td{display:flex;justify-content:space-between;gap:12px;border:0;padding:6px 14px}
  .tar-tabla td[data-t]::before{content:attr(data-t);color:var(--suave);font-size:12.5px;flex:none}
  .tar-acciones{justify-content:flex-start}
  .tar-acciones .btn{min-height:44px}
}
"""

# Vista previa en vivo de "cuando corre". Es una version reducida del
# algoritmo de tareas.describir: la que vale es la del servidor al guardar.
JS = r"""
(function(){
'use strict';
var c=document.getElementById('tar-cron'),s=document.getElementById('tar-describe');
if(!c||!s)return;
var base=s.textContent,D=['domingo','lunes','martes','miércoles','jueves','viernes','sábado'];
var MAC={'@hourly':'0 * * * *','@daily':'0 0 * * *','@midnight':'0 0 * * *','@weekly':'0 0 * * 0','@monthly':'0 0 1 * *'};
function dos(n){return (n<10?'0':'')+n;}
function lista(a){return a.length<2?a.join(''):a.slice(0,-1).join(', ')+' y '+a[a.length-1];}
function desc(e){
  e=(MAC[e.trim().toLowerCase()]||e).trim().split(/\s+/);
  if(e.length!==5)return 'Faltan campos: son 5 (minuto, hora, día del mes, mes y día de la semana).';
  if(!e.every(function(p){return /^[0-9a-zA-Z*,\/-]+$/.test(p);}))return 'Hay caracteres no válidos.';
  var m=e[0],h=e[1],dm=e[2],me=e[3],dw=e[4],t,d;
  if(/^\*\/\d+$/.test(m)&&h==='*')t='cada '+m.slice(2)+' minutos';
  else if(/^\d+$/.test(m)&&h==='*')t='cada hora, en el minuto '+m;
  else if(/^\d+$/.test(m)&&/^[\d,]+$/.test(h))t='a las '+lista(h.split(',').map(function(x){return dos(+x)+':'+dos(+m);}));
  else return 'Expresión cron. Se describe al guardar.';
  if(dm==='*'&&dw==='*')d='todos los días';
  else if(dm==='*'&&dw==='1-5')d='de lunes a viernes';
  else if(dm==='*'&&/^[0-6]$/.test(dw))d='los '+D[+dw]+(D[+dw].slice(-1)==='s'?'':'s');
  else if(dw==='*'&&/^\d+$/.test(dm))d='el día '+dm+' de cada mes';
  else return 'Expresión cron. Se describe al guardar.';
  if(me!=='*')return 'Expresión cron. Se describe al guardar.';
  if(t.indexOf('a las')===0)return (d+' '+t).replace(/^./,function(x){return x.toUpperCase();});
  return (d==='todos los días'?t:t+', '+d).replace(/^./,function(x){return x.toUpperCase();});
}
c.addEventListener('input',function(){s.textContent=c.value.trim()?desc(c.value)+'.':base;});
})();
"""
