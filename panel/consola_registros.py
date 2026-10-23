"""
Pantalla de registros de la consola del cliente.

El panel no tiene credenciales del cluster: todo pasa por el servicio de
registros (registros.py), que corre como otro usuario y escucha en un socket
Unix. El namespace y la aplicacion salen siempre de la sesion (perfil y d);
de la peticion del navegador solo se toma la fuente (terminal o servidor) y
el pod, y el servicio comprueba que ese pod sea de esta aplicacion.
"""

import os
import sys
import re
import json
import html
import socket
import threading
from urllib.parse import urlencode

SOCKET = os.environ.get("PAAS_REGISTROS_SOCKET", "/run/paas-registros/registros.sock")
LINEAS_INICIALES = 300
MAX_FLUJOS = 2                     # seguimientos abiertos a la vez por namespace
PING = 15                          # segundos sin lineas antes de un comentario de vida

_flujos = {}
_candado = threading.Lock()

# El codigo de estado HTTP en un registro de acceso: justo despues de la
# peticion entre comillas ("GET / HTTP/1.1" 200 ...).
CODIGO_HTTP = re.compile(r'(" )([1-5]\d\d)(?= )')


class ErrorLectura(Exception):
    """El servicio de registros no esta disponible o rechazo la peticion."""


def conectar(peticion):
    """
    Envia la peticion al servicio de registros y devuelve un iterador de
    lineas (texto, sin salto final). Produce None cuando pasan PING segundos
    sin datos, para que el flujo pueda mandar un comentario de vida.
    """
    if not hasattr(socket, "AF_UNIX"):
        raise ErrorLectura("El servicio de registros solo funciona en el servidor Linux.")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        s.connect(SOCKET)
        s.sendall((json.dumps(peticion) + "\n").encode("utf-8"))
    except OSError as err:
        s.close()
        print("[registros] no se pudo conectar a %s: %s" % (SOCKET, err.strerror or err), file=sys.stderr, flush=True)
        raise ErrorLectura("El servicio de registros no está disponible en este momento.")
    s.settimeout(PING if peticion.get("seguir") else 30)

    def lineas():
        resto = b""
        try:
            while True:
                try:
                    bloque = s.recv(65536)
                except socket.timeout:
                    if not peticion.get("seguir"):
                        return
                    yield None
                    continue
                if not bloque:
                    break
                resto += bloque
                *completas, resto = resto.split(b"\n")
                for linea in completas:
                    yield linea.decode("utf-8", "replace")
            if resto:
                yield resto.decode("utf-8", "replace")
        finally:
            s.close()
    return lineas()


def _pedir(peticion):
    """(cabecera, iterador de lineas del registro). Lanza ErrorLectura."""
    it = conectar(peticion)
    for crudo in it:
        if crudo is None:
            continue
        try:
            cabecera = json.loads(crudo)
        except ValueError:
            break
        if not isinstance(cabecera, dict):
            break
        if not cabecera.get("ok"):
            _cerrar(it)
            raise ErrorLectura(_traducir(cabecera.get("error")))
        return cabecera, it
    raise ErrorLectura("El servicio de registros respondió algo que no se entiende.")


def _cerrar(it):
    cerrar = getattr(it, "close", None)
    if cerrar:
        cerrar()


def _traducir(error):
    mensajes = {
        "el pod no pertenece a esta aplicacion": "Ese pod no pertenece a su aplicación.",
        "namespace no permitido": "Su espacio no está habilitado en el servicio de registros.",
        "no se pudo consultar el cluster": "No se pudo consultar el clúster.",
        "el cluster no respondio": "El clúster no respondió a tiempo.",
        "no se pudieron leer los registros": "No se pudieron leer los registros.",
    }
    return mensajes.get(str(error), "El servicio de registros rechazó la consulta (%s)." % str(error)[:120])


def _lineas(it):
    for crudo in it:
        if crudo is None:
            continue
        try:
            valor = json.loads(crudo)
        except ValueError:
            continue
        if isinstance(valor, str):
            yield valor


def pods(perfil, d):
    """(lista, None) o (None, mensaje de error)."""
    try:
        cabecera, it = _pedir({"op": "pods", "namespace": perfil["namespace"], "app": str(d["appName"])})
        _cerrar(it)
    except ErrorLectura as err:
        return None, str(err)
    lista = cabecera.get("pods")
    return (lista if isinstance(lista, list) else []), None


# ------------------------------------------------------------ vista
def _resaltar(linea):
    """Escapa la linea y marca el codigo HTTP; el texto nunca se inserta sin escapar."""
    e = html.escape
    m = CODIGO_HTTP.search(linea)
    if not m:
        return e(linea)
    clase = {"2": "ok", "3": "neutro", "4": "c4", "5": "fallo"}[m.group(2)[0]]
    return "%s<b class=\"reg-c %s\">%s</b>%s" % (e(linea[:m.start(2)]), clase, m.group(2),
                                               e(linea[m.end(2):]))


ICONOS = {
    "terminal": '<rect x="3" y="4.5" width="18" height="15" rx="2"/><path d="m7 9.5 3 2.5-3 2.5M12.5 15h4"/>',
    "servidor": '<rect x="3.5" y="4" width="17" height="7" rx="1.5"/><rect x="3.5" y="13" width="17" height="7" rx="1.5"/>'
                '<path d="M7 7.5h.01M7 16.5h.01"/>',
    "copiar": '<rect x="8.5" y="8.5" width="11" height="11" rx="2"/><path d="M15.5 8.5V6a1.5 1.5 0 0 0-1.5-1.5H6A1.5 1.5 0 0 0 4.5 6v8A1.5 1.5 0 0 0 6 15.5h2.5"/>',
    "descargar": '<path d="M12 4v11"/><path d="m7 10.5 5 5 5-5"/><path d="M4.5 19.5h15"/>',
    "limpiar": '<path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 5v6h-6"/>',
    "buscar": '<circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2"/>',
}


def _icono(nombre, tam=16):
    return ('<svg viewBox="0 0 24 24" width="%d" height="%d" fill="none" stroke="currentColor" '
            'stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">%s</svg>'
            % (tam, tam, ICONOS[nombre]))


def _url(base, **param):
    limpios = {k: v for k, v in param.items() if v}
    return "%s/registros%s" % (base, ("?" + urlencode(limpios)) if limpios else "")


def vista_registros(perfil, d, consulta):
    e = html.escape
    base = perfil.get("base", "")
    ns, app = perfil["namespace"], str(d["appName"])
    fuente = "servidor" if (consulta.get("fuente") or [""])[0] == "servidor" else "terminal"
    pedido = (consulta.get("pod") or [""])[0]

    lista, error = pods(perfil, d)
    pod = ""
    if lista:
        nombres = [p.get("nombre", "") for p in lista]
        listos = [p["nombre"] for p in lista if p.get("listo")]
        pod = pedido if pedido in nombres else (listos or nombres)[0]

    lineas, aviso, flujo = [], "", ""
    if error:
        aviso = error
    elif fuente == "terminal" and not lista:
        aviso = ""
    else:
        peticion = {"namespace": ns, "app": app, "lineas": LINEAS_INICIALES, "seguir": False}
        if fuente == "terminal":
            peticion.update(op="registros", pod=pod)
        else:
            peticion["op"] = "ingress"
        try:
            _, it = _pedir(peticion)
            lineas = list(_lineas(it))
            flujo = "%s/registros/flujo?fuente=%s%s" % (base, fuente, ("&pod=" + pod) if fuente == "terminal" else "")
        except ErrorLectura as err:
            aviso = str(err)

    solapas = "".join(
        '<a class="reg-solapa" href="%s"%s>%s<span>%s</span></a>'
        % (e(_url(base, fuente=f, pod=pod if f == "terminal" else "")),
           ' aria-current="page"' if f == fuente else "", _icono(f), t)
        for f, t in (("terminal", "Terminal"), ("servidor", "Servidor")))

    if fuente == "terminal" and lista:
        opciones = "".join('<option value="%s"%s>%s%s</option>'
                           % (e(p["nombre"]), " selected" if p["nombre"] == pod else "", e(p["nombre"]),
                              "" if p.get("listo") else " (%s)" % e(p.get("fase") or "sin iniciar"))
                           for p in lista)
        selector = ('<form class="reg-pod" method="get" action="%s/registros">'
                    '<input type="hidden" name="fuente" value="terminal">'
                    '<label class="reg-oculto" for="reg-pod">Pod</label>'
                    '<select id="reg-pod" name="pod">%s</select>'
                    '<noscript><button class="btn btn-linea btn-chico" type="submit">Ver</button></noscript></form>'
                    % (e(base), opciones))
    elif fuente == "servidor":
        selector = ('<span class="reg-origen" title="Solo las peticiones dirigidas a su servicio">'
                    'Ingress · %s</span>' % e(app))
    else:
        selector = ""

    if aviso:
        estado = '<div class="reg-estado error" role="alert">%s</div>' % e(aviso)
    elif fuente == "terminal" and not lista:
        estado = ('<div class="reg-estado" role="status">Su aplicación no tiene pods en ejecución. '
                  'Revise el último despliegue en <a href="%s/despliegues">Despliegues</a>.</div>' % e(base))
    elif not lineas:
        estado = ('<div class="reg-estado" role="status" data-vacio>%s</div>'
                  % ("Todavía no hay líneas. Las nuevas aparecerán aquí en cuanto su aplicación escriba algo."
                     if fuente == "terminal" else
                     "Todavía no hay peticiones a su servicio. Abra su dirección en el navegador y aparecerán aquí."))
    else:
        estado = '<div class="reg-estado" role="status" hidden></div>'

    salida = "".join('<span class="reg-l">%s\n</span>' % _resaltar(x) for x in lineas)
    nombre = "registros-%s" % (pod if fuente == "terminal" else "ingress-" + app)
    return """<div class="reg" id="reg"%(flujo)s data-nombre="%(nombre)s">
  <div class="reg-cabeza">
    <nav class="reg-solapas" aria-label="Fuente de los registros">%(solapas)s</nav>
    <div class="reg-acciones">
      <button class="reg-accion" type="button" data-accion="copiar">%(i_copiar)s<span>Copiar</span></button>
      <button class="reg-accion" type="button" data-accion="descargar">%(i_descargar)s<span>Descargar</span></button>
      <button class="reg-accion" type="button" data-accion="limpiar">%(i_limpiar)s<span>Limpiar</span></button>
    </div>
  </div>
  <div class="reg-caja">
    <div class="reg-controles">
      %(selector)s
      <label class="reg-buscar">%(i_buscar)s<span class="reg-oculto">Buscar en los registros</span>
        <input type="search" id="reg-filtro" placeholder="Buscar en los registros" autocomplete="off" spellcheck="false"></label>
      <span class="reg-contador" aria-live="polite"><i class="reg-punto%(punto)s" aria-hidden="true"></i><span id="reg-cuenta">%(cuenta)s</span></span>
      <button class="btn btn-linea btn-chico reg-detener" type="button" aria-pressed="false"%(sin_flujo)s>Detener</button>
    </div>
    %(estado)s
    <pre class="reg-salida" id="reg-salida" tabindex="0" aria-label="Registros">%(salida)s</pre>
  </div>
</div>""" % {
        "flujo": (' data-flujo="%s"' % e(flujo)) if flujo else "",
        "nombre": e(nombre), "solapas": solapas, "selector": selector, "estado": estado,
        "salida": salida, "cuenta": _cuenta(len(lineas)), "punto": " error" if aviso else "",
        "sin_flujo": "" if flujo else " hidden",
        "i_copiar": _icono("copiar"), "i_descargar": _icono("descargar"),
        "i_limpiar": _icono("limpiar"), "i_buscar": _icono("buscar"),
    }


def _cuenta(n):
    return "1 línea" if n == 1 else "%d líneas" % n


# ------------------------------------------------------------ flujo en vivo (SSE)
def _sse(manejador, texto):
    manejador.wfile.write(texto.encode("utf-8"))
    manejador.wfile.flush()


def servir_flujo(manejador, perfil, d, consulta):
    ns, app = perfil["namespace"], str(d["appName"])
    fuente = "servidor" if (consulta.get("fuente") or [""])[0] == "servidor" else "terminal"
    peticion = {"op": "ingress" if fuente == "servidor" else "registros",
                "namespace": ns, "app": app, "lineas": 0, "seguir": True}
    if fuente == "terminal":
        peticion["pod"] = (consulta.get("pod") or [""])[0][:253]

    manejador.send_response(200)
    manejador.send_header("Content-Type", "text/event-stream; charset=utf-8")
    manejador.send_header("Cache-Control", "no-cache")
    manejador.send_header("X-Accel-Buffering", "no")
    manejador.end_headers()

    def evento(nombre, datos):
        _sse(manejador, "event: %s\ndata: %s\n\n" % (nombre, json.dumps(datos, ensure_ascii=False)))

    with _candado:
        if _flujos.get(ns, 0) >= MAX_FLUJOS:
            ocupado = True
        else:
            ocupado = False
            _flujos[ns] = _flujos.get(ns, 0) + 1
    if ocupado:
        try:
            evento("error", {"mensaje": "Ya hay %d seguimientos abiertos para su aplicación. "
                                        "Cierre otra pestaña de registros y pulse Reanudar." % MAX_FLUJOS})
        except OSError:
            pass
        return

    it = None
    try:
        try:
            _, it = _pedir(peticion)
        except ErrorLectura as err:
            evento("error", {"mensaje": str(err)})
            return
        _sse(manejador, ": conectado\n\n")
        for crudo in it:
            if crudo is None:
                _sse(manejador, ": ping\n\n")
                continue
            try:
                valor = json.loads(crudo)
            except ValueError:
                continue
            if isinstance(valor, str):
                _sse(manejador, "data: %s\n\n" % json.dumps(valor, ensure_ascii=False))
        evento("fin", {"mensaje": "Seguimiento detenido."})
    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
        pass                        # el navegador se fue: se cierra el socket y el servicio corta kubectl
    finally:
        if it is not None:
            _cerrar(it)
        with _candado:
            _flujos[ns] = max(_flujos.get(ns, 1) - 1, 0)


# ------------------------------------------------------------ estilos y comportamiento
CSS = r"""
.reg{display:flex;flex-direction:column;gap:12px;min-width:0}
.reg-oculto{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.reg-cabeza{display:flex;align-items:flex-end;justify-content:space-between;gap:12px;flex-wrap:wrap;
border-bottom:1px solid var(--borde)}
.reg-solapas{display:flex;gap:4px}
.reg-solapa{position:relative;display:inline-flex;align-items:center;gap:8px;padding:10px 12px;font-size:14px;
color:var(--suave);text-decoration:none;border-radius:var(--r-campo) var(--r-campo) 0 0}
.reg-solapa:hover{color:var(--texto);background:var(--papel);text-decoration:none}
.reg-solapa[aria-current=page]{color:var(--texto);font-weight:500}
.reg-solapa[aria-current=page]::after{content:"";position:absolute;left:8px;right:8px;bottom:-1px;height:2px;
background:var(--texto);border-radius:2px}
.reg-acciones{display:flex;gap:4px;padding-bottom:6px}
.reg-accion{display:inline-flex;align-items:center;gap:6px;height:32px;padding:0 10px;border:0;background:none;
border-radius:var(--r-boton);font:inherit;font-size:13px;color:var(--suave);cursor:pointer}
.reg-accion:hover{background:var(--papel);color:var(--texto)}
.reg-caja{border:1px solid var(--borde);border-radius:var(--r-carta);background:var(--canvas);overflow:hidden;min-width:0}
.reg-controles{display:flex;align-items:center;gap:8px;padding:10px;flex-wrap:wrap;border-bottom:1px solid var(--borde)}
.reg-pod{display:flex;gap:6px;margin:0}
.reg-pod select{height:34px;max-width:280px;padding:0 10px;border:1px solid var(--borde-fuerte);border-radius:var(--r-campo);
background:var(--canvas);color:var(--texto);font-family:var(--mono);font-size:12.5px}
.reg-origen{display:inline-flex;align-items:center;height:34px;padding:0 12px;border:1px solid var(--borde);
border-radius:var(--r-campo);font-family:var(--mono);font-size:12.5px;color:var(--suave);background:var(--papel)}
.reg-buscar{flex:1;min-width:180px;display:flex;align-items:center;gap:8px;height:34px;padding:0 10px;
border:1px solid var(--borde-fuerte);border-radius:var(--r-campo);color:var(--tenue)}
.reg-buscar:focus-within{border-color:var(--texto);box-shadow:0 0 0 3px rgba(37,99,235,.18)}
.reg-buscar input{flex:1;min-width:0;height:100%;border:0;outline:0;background:none;font:inherit;font-size:13.5px;color:var(--texto);padding:0}
.reg-contador{display:inline-flex;align-items:center;gap:6px;font-family:var(--mono);font-size:12.5px;color:var(--suave);
font-variant-numeric:tabular-nums;white-space:nowrap}
.reg-punto{width:8px;height:8px;border-radius:50%;background:var(--borde-fuerte)}
.reg-punto.vivo{background:var(--verde)}
.reg-punto.error{background:var(--rojo)}
.reg-detener[aria-pressed=true]{color:var(--texto);border-color:var(--texto)}
.reg-estado{padding:10px 14px;font-size:13.5px;color:var(--suave);background:var(--papel);border-bottom:1px solid var(--borde)}
.reg-estado.error{color:var(--rojo);background:var(--rojo-fondo)}
.reg-estado button{margin-left:8px}
.reg-salida{margin:0;border:0;border-radius:0;background:#fafafa;color:var(--texto);
font-family:var(--mono);font-size:12.5px;line-height:1.6;padding:14px 16px;height:min(62vh,640px);
overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere}
.reg-salida:focus-visible{outline:2px solid var(--acento);outline-offset:-2px}
.reg-l[hidden]{display:none}
.reg-c{font-weight:500}
/* Fondo claro como el resto de la consola: los codigos usan los tonos oscuros de estado (AA sobre #fafafa). */
.reg-c{font-weight:600}.reg-c.ok{color:var(--verde)}.reg-c.c4{color:var(--ambar)}.reg-c.fallo{color:var(--rojo)}.reg-c.neutro{color:var(--texto)}
.reg-salida mark{background:#fef08a;color:var(--texto);border-radius:2px}
@media (max-width:640px){
  .reg-accion span{display:none}
  .reg-accion,.reg-solapa{min-height:44px}
  .reg-pod,.reg-pod select{width:100%;max-width:none}
  .reg-pod select,.reg-buscar,.reg-origen{height:44px}
  .reg-buscar{flex-basis:100%}
  .reg-detener{min-height:44px;margin-left:auto}
  .reg-salida{height:60vh;font-size:12px}
}
"""

JS = r"""
(function(){
'use strict';
var raiz=document.getElementById('reg');if(!raiz)return;
var salida=document.getElementById('reg-salida'),filtro=document.getElementById('reg-filtro'),
    cuenta=document.getElementById('reg-cuenta'),punto=raiz.querySelector('.reg-punto'),
    detener=raiz.querySelector('.reg-detener'),estado=raiz.querySelector('.reg-estado'),
    pod=document.getElementById('reg-pod');
var MAX=5000,pegado=true,pausado=false,pendientes=[],fuente=null,url=raiz.dataset.flujo||'';
var CODIGO=/(" )([1-5]\d\d)(?= )/;

function lineas(){return Array.prototype.slice.call(salida.querySelectorAll('.reg-l'));}
function visibles(){return lineas().filter(function(l){return !l.hidden;});}
function contar(){
  var t=lineas().length,v=visibles().length;
  var n=function(x){return x===1?'1 línea':x+' líneas';};
  cuenta.textContent=filtro.value.trim()?v+' de '+n(t):n(t);
}
function aplicarFiltro(l,q){l.hidden=!!q&&l.textContent.toLowerCase().indexOf(q)<0;}
function crear(texto){
  var s=document.createElement('span');s.className='reg-l';
  var m=CODIGO.exec(texto);
  if(m){
    var b=document.createElement('b'),c=m[2].charAt(0);
    b.className='reg-c '+(c==='2'?'ok':c==='4'?'c4':c==='5'?'fallo':'neutro');
    b.textContent=m[2];
    s.appendChild(document.createTextNode(texto.slice(0,m.index+2)));
    s.appendChild(b);
    s.appendChild(document.createTextNode(texto.slice(m.index+2+m[2].length)+'\n'));
  }else s.textContent=texto+'\n';
  return s;
}
function agregar(lista){
  if(!lista.length)return;
  var q=filtro.value.trim().toLowerCase(),f=document.createDocumentFragment();
  lista.forEach(function(t){var s=crear(t);aplicarFiltro(s,q);f.appendChild(s);});
  salida.appendChild(f);
  var sobra=lineas().length-MAX;
  for(var i=0;i<sobra;i++)salida.removeChild(salida.firstChild);
  if(estado&&estado.hasAttribute('data-vacio'))estado.hidden=true;
  if(pegado)salida.scrollTop=salida.scrollHeight;
  contar();
}
function marcar(clase){punto.className='reg-punto'+(clase?' '+clase:'');}
function avisar(texto,error,reanudar){
  if(!estado)return;
  estado.hidden=false;estado.removeAttribute('data-vacio');
  estado.className='reg-estado'+(error?' error':'');
  estado.textContent=texto;
  if(reanudar){
    var b=document.createElement('button');b.type='button';b.className='btn btn-linea btn-chico';
    b.textContent='Reanudar';b.addEventListener('click',abrir);estado.appendChild(b);
  }
}
function cerrar(){if(fuente){fuente.close();fuente=null;}}
function abrir(){
  if(!url)return;
  cerrar();marcar('');avisar('Conectando…',false,false);
  fuente=new EventSource(url);
  fuente.onopen=function(){estado.hidden=true;marcar(pausado?'':'vivo');};
  fuente.onmessage=function(e){
    var t;try{t=JSON.parse(e.data);}catch(x){return;}
    if(typeof t!=='string')return;
    if(pausado)pendientes.push(t);else agregar([t]);
  };
  fuente.addEventListener('fin',function(){
    cerrar();marcar('');avisar('Seguimiento detenido. Las líneas que ve siguen aquí.',false,true);
  });
  fuente.addEventListener('error',function(e){
    if(e.data){
      var m='No se pudo seguir los registros.';try{m=JSON.parse(e.data).mensaje||m;}catch(x){}
      cerrar();marcar('error');avisar(m,true,true);return;
    }
    if(fuente&&fuente.readyState===2){cerrar();marcar('error');avisar('Se perdió la conexión con los registros.',true,true);}
    else{marcar('');avisar('Reconectando…',false,false);}
  });
}
salida.addEventListener('scroll',function(){
  pegado=salida.scrollTop+salida.clientHeight>=salida.scrollHeight-24;
});
filtro.addEventListener('input',function(){
  var q=filtro.value.trim().toLowerCase();lineas().forEach(function(l){aplicarFiltro(l,q);});contar();
});
detener.addEventListener('click',function(){
  pausado=!pausado;
  detener.setAttribute('aria-pressed',String(pausado));
  detener.textContent=pausado?'Reanudar':'Detener';
  if(pausado){marcar('');}
  else{marcar(fuente?'vivo':'');var p=pendientes;pendientes=[];agregar(p);}
});
if(pod&&pod.form)pod.addEventListener('change',function(){pod.form.submit();});
function texto(){return visibles().map(function(l){return l.textContent;}).join('');}
raiz.querySelector('.reg-acciones').addEventListener('click',function(e){
  var b=e.target.closest('[data-accion]');if(!b)return;
  var etq=b.querySelector('span'),a=b.dataset.accion;
  function confirmar(t){var o=etq.textContent;etq.textContent=t;setTimeout(function(){etq.textContent=o;},1600);}
  if(a==='copiar'){
    if(navigator.clipboard&&navigator.clipboard.writeText)
      navigator.clipboard.writeText(texto()).then(function(){confirmar('Copiado');},function(){confirmar('No se pudo copiar');});
    else confirmar('No se pudo copiar');
  }else if(a==='descargar'){
    var d=new Date(),z=function(n){return (n<10?'0':'')+n;};
    var nombre=raiz.dataset.nombre+'-'+d.getFullYear()+z(d.getMonth()+1)+z(d.getDate())+'-'+z(d.getHours())+z(d.getMinutes())+'.log';
    var enlace=document.createElement('a');
    enlace.href=URL.createObjectURL(new Blob([texto()],{type:'text/plain;charset=utf-8'}));
    enlace.download=nombre;document.body.appendChild(enlace);enlace.click();
    setTimeout(function(){URL.revokeObjectURL(enlace.href);enlace.remove();},0);
  }else if(a==='limpiar'){
    salida.textContent='';pendientes=[];contar();
    if(estado&&!estado.classList.contains('error')){estado.hidden=false;estado.className='reg-estado';
      estado.setAttribute('data-vacio','');estado.textContent='Vista limpia. Las líneas nuevas aparecerán aquí.';}
  }
});
salida.scrollTop=salida.scrollHeight;contar();
window.addEventListener('pagehide',cerrar);
abrir();
})();
"""
