"""
Monitorizacion del cliente en la consola.

Consulta Prometheus desde el panel y dibuja los graficos en la propia pagina
(SVG generado en el servidor, sin Grafana ni bibliotecas). El cliente no
elige que se consulta: las consultas son plantillas fijas y el namespace sale
de la sesion (perfil["namespace"]), validado antes de entrar en PromQL. Ningun
dato de la peticion HTTP llega a una consulta.

Interfaz para panel.py: CSS, JS, vista_monitorizacion(perfil, d) y el gancho
consultar(ruta_api, parametros) que las pruebas reemplazan.
"""

import os
import re
import json
import html
import math
import time
import datetime
import urllib.parse
import urllib.request

PROMETHEUS = os.environ.get("PAAS_PROMETHEUS", "http://127.0.0.1:9090")
SEGURO_NS = re.compile(r"^[a-z0-9-]{1,63}$")
VENTANA = 3600          # ultimos 60 minutos
PASO = 60               # un punto por minuto

FILTRO = 'namespace="%s",container!="",container!="POD"'
CONSULTAS_SERIE = {
    "rpm": 'sum(rate(nginx_ingress_controller_requests{exported_namespace="%s"}[2m])) * 60',
    "cpu": "sum(rate(container_cpu_usage_seconds_total{" + FILTRO + "}[2m]))",
    "memoria": "sum(container_memory_working_set_bytes{" + FILTRO + "})",
}
CONSULTA_REPLICAS = 'sum(kube_deployment_status_replicas_available{namespace="%s"})'
CONSULTA_CUOTA = ('sum by (resource, type) (kube_resourcequota{namespace="%s",'
                  'resource=~"limits.cpu|limits.memory"})')


def consultar(ruta_api, parametros):
    """GET a la API de Prometheus. Lanza una excepcion si no responde o responde mal."""
    url = "%s%s?%s" % (PROMETHEUS.rstrip("/"), ruta_api, urllib.parse.urlencode(parametros))
    with urllib.request.urlopen(url, timeout=5) as r:
        return json.loads(r.read().decode("utf-8"))


# ------------------------------------------------------------ lectura de Prometheus
def _numero(texto):
    try:
        v = float(texto)
    except (TypeError, ValueError):
        return None
    return v if math.isfinite(v) else None


def _resultado(respuesta):
    if not isinstance(respuesta, dict) or respuesta.get("status") != "success":
        raise ValueError("respuesta no valida de Prometheus")
    return (respuesta.get("data") or {}).get("result") or []


def serie(ns, clave, ahora):
    """Lista de (marca de tiempo, valor) de los ultimos 60 minutos, o lanza si fallo."""
    resultado = _resultado(consultar("/api/v1/query_range", {
        "query": CONSULTAS_SERIE[clave] % ns, "start": int(ahora - VENTANA),
        "end": int(ahora), "step": PASO}))
    puntos = {}
    for item in resultado:
        for par in item.get("values") or []:
            v = _numero(par[1]) if isinstance(par, list) and len(par) == 2 else None
            if v is not None:
                puntos[int(float(par[0]))] = puntos.get(int(float(par[0])), 0.0) + v
    return sorted(puntos.items())


def instantanea(consulta):
    return [(item.get("metric") or {}, _numero((item.get("value") or [None, None])[1]))
            for item in _resultado(consultar("/api/v1/query", {"query": consulta}))]


# ------------------------------------------------------------ formato
def fmt_cpu(v):
    # "m" a secas se confunde con minutos: se escribe la unidad completa.
    return "%d milinúcleos" % round(v * 1000) if v < 1 else "%.2f núcleos" % v


def fmt_memoria(v):
    mib = v / (1024 * 1024)
    return "%.2f GiB" % (mib / 1024) if mib >= 1024 else "%.0f MiB" % mib


def fmt_rpm(v):
    return ("%.1f" % v if 0 < v < 10 else "%.0f" % v) + " pet/min"


SERIES = [
    # clave, titulo, formato, texto si no hay datos
    ("rpm", "Peticiones por minuto", fmt_rpm,
     "Sin datos en los últimos 60 minutos. El tráfico se mide en el controlador Ingress: "
     "si su aplicación recibe visitas y aquí no aparecen, el administrador debe activar "
     "las métricas del controlador."),
    ("cpu", "CPU", fmt_cpu, "Sin datos en los últimos 60 minutos."),
    ("memoria", "Memoria", fmt_memoria, "Sin datos en los últimos 60 minutos."),
]


def _hora(ts):
    return datetime.datetime.fromtimestamp(ts).strftime("%H:%M")


def _tope_limpio(maximo):
    """Un tope de eje redondo por encima del maximo: 1, 2, 2.5, 5 o 10 por potencia de 10."""
    if maximo <= 0:
        return 1.0
    base = 10 ** math.floor(math.log10(maximo * 1.1))
    for paso in (1, 2, 2.5, 5, 10):
        if base * paso >= maximo * 1.1:
            return base * paso
    return base * 10


# ------------------------------------------------------------ graficos
def grafico(clave, titulo, formato, vacio, puntos, error, t0, t1):
    e = html.escape
    cabeza = '<div class="met-cabeza"><h3>%s</h3><span>Últimos 60 minutos</span></div>' % e(titulo)
    if error:
        return ('<section class="tarjeta met-grafico-caja" aria-label="%s">%s<div class="aviso-error">'
                'No se pudo consultar esta métrica. Se volverá a intentar al actualizar.</div></section>'
                % (e(titulo), cabeza))
    if not puntos:
        return ('<section class="tarjeta met-grafico-caja" aria-label="%s">%s<div class="vacio">%s</div>'
                '</section>' % (e(titulo), cabeza, e(vacio)))

    maximo = max(v for _, v in puntos)
    tope = _tope_limpio(maximo)

    def x(ts):
        return (ts - t0) * 1000.0 / (t1 - t0)

    def y(v):
        return 100 - v * 100.0 / tope

    # Tramos continuos: un hueco de mas de dos pasos corta la linea.
    tramos, actual = [], [puntos[0]]
    for anterior, p in zip(puntos, puntos[1:]):
        if p[0] - anterior[0] > 2 * PASO:
            tramos.append(actual)
            actual = []
        actual.append(p)
    tramos.append(actual)
    linea, area = [], []
    for tramo in tramos:
        coords = " L".join("%.1f %.2f" % (x(ts), y(v)) for ts, v in tramo)
        linea.append("M%s" % coords)
        area.append("M%.1f 100 L%s L%.1f 100 Z" % (x(tramo[0][0]), coords, x(tramo[-1][0])))

    rejilla = "".join('<line x1="0" x2="1000" y1="%d" y2="%d"/>' % (h, h) for h in (0, 50))
    marcas_y = "".join('<span style="top:%d%%">%s</span>' % (h, e(formato(tope * (100 - h) / 100.0)
                                                                    if h < 100 else "0"))
                       for h in (0, 50, 100))
    cuartos = [t for t in range(int(t0 // 900 + 1) * 900, int(t1) + 1, 900)]
    marcas_x = "".join('<span style="left:%.2f%%">%s</span>' % (x(t) / 10.0, _hora(t)) for t in cuartos)
    ultimo_ts, ultimo = puntos[-1]
    datos = json.dumps([[ts, round(v, 6), _hora(ts), formato(v)] for ts, v in puntos],
                       separators=(",", ":"))
    filas = "".join("<tr><td>%s</td><td>%s</td></tr>" % (_hora(ts), e(formato(v)))
                    for ts, v in reversed(puntos))
    resumen = ("%s en los últimos 60 minutos. Valor actual %s, máximo %s. Use las flechas para "
               "recorrer los puntos." % (titulo, formato(ultimo), formato(maximo)))
    return """<section class="tarjeta met-grafico-caja met-%(clave)s" aria-label="%(titulo)s">%(cabeza)s
<figure class="met-grafico" tabindex="0" data-puntos='%(datos)s' data-t0="%(t0)d" data-t1="%(t1)d"
        data-tope="%(tope)s" aria-label="%(resumen)s">
  <div class="met-lienzo">
    <div class="met-eje-y" aria-hidden="true">%(marcas_y)s</div>
    <div class="met-plot">
      <svg viewBox="0 0 1000 100" preserveAspectRatio="none" aria-hidden="true" focusable="false">
        <g class="met-rejilla">%(rejilla)s<line class="met-base" x1="0" x2="1000" y1="100" y2="100"/></g>
        <path class="met-area" d="%(area)s"/>
        <path class="met-linea" d="%(linea)s"/>
      </svg>
      <span class="met-fin" style="left:%(fx).2f%%;top:%(fy).2f%%" aria-hidden="true"></span>
      <span class="met-cruz" hidden></span><span class="met-punto" hidden></span>
      <span class="met-tip" hidden></span>
    </div>
  </div>
  <div class="met-eje-x" aria-hidden="true">%(marcas_x)s</div>
</figure>
<details class="met-datos"><summary>Ver datos</summary>
  <div class="met-tabla"><table><thead><tr><th scope="col">Hora</th><th scope="col">%(titulo)s</th></tr></thead>
  <tbody>%(filas)s</tbody></table></div></details>
</section>""" % {
        "clave": clave, "titulo": e(titulo), "cabeza": cabeza, "datos": e(datos, quote=True),
        "t0": t0, "t1": t1, "tope": tope, "resumen": e(resumen), "marcas_y": marcas_y,
        "rejilla": rejilla, "area": " ".join(area), "linea": " ".join(linea),
        "fx": x(ultimo_ts) / 10.0, "fy": y(ultimo), "marcas_x": marcas_x, "filas": filas,
    }


def cifra(titulo, formato, puntos, error):
    e = html.escape
    if error:
        valor, nota = "Sin datos", "No se pudo consultar"
    elif not puntos:
        valor, nota = "Sin datos", "Nada medido en 60 minutos"
    else:
        valor = formato(puntos[-1][1])
        nota = "Máximo en 60 min: %s" % formato(max(v for _, v in puntos))
    return ('<div class="tarjeta met-cifra"><div class="met-rotulo">%s</div>'
            '<div class="met-valor">%s</div><div class="met-nota">%s</div></div>'
            % (e(titulo), e(valor), e(nota)))


# ------------------------------------------------------------ consumo del plan
def barra(rotulo, usado, tope, fmt=lambda v: "%g" % v, nota=""):
    e = html.escape
    if usado is None or not tope:
        return ('<div class="met-cuota"><div class="met-fila"><span>%s</span><span>Sin datos</span></div>'
                '%s</div>' % (e(rotulo), '<p class="met-explica">%s</p>' % e(nota) if nota else ""))
    pct = usado * 100.0 / tope
    ancho = max(0.0, min(pct, 100.0))
    clase, estado = "", ""
    if pct >= 100:
        clase, estado = " tope", " · en el tope"
    elif pct >= 80:
        clase, estado = " alto", " · cerca del tope"
    return ('<div class="met-cuota"><div class="met-fila"><span>%s</span><span>%s de %s · %d %%%s</span></div>'
            '<div class="met-barra%s" role="progressbar" aria-label="%s" aria-valuemin="0" '
            'aria-valuemax="100" aria-valuenow="%d"><i style="width:%.1f%%"></i></div>%s</div>'
            % (e(rotulo), e(fmt(usado)), e(fmt(tope)), round(pct), estado, clase, e(rotulo),
               round(min(pct, 100)), ancho,
               '<p class="met-explica">%s</p>' % e(nota) if nota else ""))


def consumo(ns, perfil, d, rpm_actual, rpm_error):
    plan = perfil.get("plan") or {}
    partes = []
    try:
        replicas = sum(v for _, v in instantanea(CONSULTA_REPLICAS % ns) if v is not None)
        hay_replicas = True
    except Exception:
        replicas, hay_replicas = None, False
    partes.append(barra("Réplicas disponibles", replicas if hay_replicas else None,
                        plan.get("maxReplicas"), lambda v: "%d" % v))
    partes.append(barra("Peticiones por minuto", None if rpm_error else rpm_actual,
                        plan.get("maxRpm"), lambda v: "%.0f" % v,
                        "" if rpm_actual is not None or rpm_error else
                        "El controlador Ingress aún no reporta tráfico de su aplicación."))
    partes.append('<div class="met-cuota"><div class="met-fila"><span>Conexiones simultáneas</span>'
                  '<span>límite %d de %d del plan</span></div><p class="met-explica">El controlador Ingress '
                  'cuenta las conexiones de toda la plataforma, no por cliente, así que no hay un uso '
                  'medido para su aplicación. Este es el límite que usted configuró.</p></div>'
                  % (int(d.get("conexiones") or 0), int(plan.get("maxConexiones") or 0)))
    try:
        cuota = {}
        for metrica, v in instantanea(CONSULTA_CUOTA % ns):
            if v is not None:
                cuota[(metrica.get("resource"), metrica.get("type"))] = v
    except Exception:
        cuota = None
    nota = "" if cuota else ("No se pudo consultar la cuota." if cuota is None
                             else "Su espacio no tiene una cuota de CPU y memoria publicada.")
    for recurso, rotulo, fmt in (("limits.cpu", "CPU reservada por sus pods", fmt_cpu),
                                 ("limits.memory", "Memoria reservada por sus pods", fmt_memoria)):
        usado = (cuota or {}).get((recurso, "used"))
        tope = (cuota or {}).get((recurso, "hard"))
        partes.append(barra(rotulo, usado, tope, fmt, nota if usado is None else
                            "Suma de los límites de sus pods frente a la cuota contratada."))
    return "".join(partes)


# ------------------------------------------------------------ vista
def vista_monitorizacion(perfil, d):
    e = html.escape
    ns = str(perfil.get("namespace", ""))
    if not SEGURO_NS.match(ns):
        return ('<div class="aviso-error" role="alert">No se pueden mostrar métricas para esta cuenta. '
                'Avise al administrador de la plataforma.</div>')
    ahora = int(time.time()) // PASO * PASO
    t0, t1 = ahora - VENTANA, ahora
    datos, errores = {}, {}
    for clave, _, _, _ in SERIES:
        try:
            datos[clave], errores[clave] = serie(ns, clave, ahora), False
        except Exception:
            datos[clave], errores[clave] = [], True

    hora = datetime.datetime.fromtimestamp(time.time()).strftime("%H:%M:%S")
    barra_estado = ('<div class="met-barra-sup"><p class="met-estado" aria-live="polite">Actualizado a las '
                    '<time>%s</time>. Se actualiza cada minuto.</p><button type="button" class="btn btn-linea '
                    'btn-chico" id="met-actualizar">Actualizar</button></div>' % hora)
    if all(errores.values()):
        cuerpo = ('<div class="aviso-error" role="alert"><b>No se pudo consultar el servicio de métricas.</b> '
                  'Las métricas aparecerán cuando vuelva a responder; no hace falta recargar la página.</div>')
        return '<div id="met-contenido">%s%s</div>' % (barra_estado, cuerpo)

    rpm = datos["rpm"]
    cifras = "".join(cifra(t, f, datos[c], errores[c]) for c, t, f, _ in SERIES)
    graficos = [grafico(c, t, f, v, datos[c], errores[c], t0, t1) for c, t, f, v in SERIES]
    return """<div id="met-contenido">%(barra)s
<div class="met-cifras">%(cifras)s</div>
<div class="met-graficos">%(rpm)s<div class="met-par">%(cpu)s%(mem)s</div></div>
<section class="tarjeta met-plan" aria-labelledby="met-plan-t">
  <h3 id="met-plan-t">Consumo frente a su plan</h3>
  <p class="met-explica">Lo que su aplicación usa ahora frente a los topes de su plan, en <code>%(ns)s</code>.</p>
  %(consumo)s
</section></div>""" % {
        "barra": barra_estado, "cifras": cifras, "rpm": graficos[0], "cpu": graficos[1],
        "mem": graficos[2], "ns": e(ns),
        "consumo": consumo(ns, perfil, d, rpm[-1][1] if rpm else None, errores["rpm"]),
    }


CSS = r"""
.met-barra-sup{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:0 0 16px}
.met-estado{margin:0;font-size:13px;color:var(--suave)}
.met-cifras{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:16px}
.met-rotulo{font-size:13px;color:var(--suave)}
.met-valor{font-size:24px;line-height:1.3;font-weight:600;letter-spacing:-.01em;margin-top:4px;
font-variant-numeric:tabular-nums}
.met-nota{font-size:12px;color:var(--suave);margin-top:2px}
.met-graficos{display:flex;flex-direction:column;gap:12px;margin-bottom:16px}
.met-par{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
.met-cabeza{display:flex;align-items:baseline;justify-content:space-between;gap:8px;margin-bottom:12px}
.met-cabeza h3{font-size:15px;font-weight:600;margin:0}
.met-cabeza span{font-size:12px;color:var(--suave)}
.met-grafico{margin:0;outline-offset:4px;border-radius:var(--r-campo)}
.met-grafico:focus-visible{outline:2px solid var(--acento)}
.met-lienzo{display:grid;grid-template-columns:auto minmax(0,1fr);gap:8px}
.met-eje-y{position:relative;width:64px;height:160px;font-size:11px;color:var(--suave);
font-variant-numeric:tabular-nums}
.met-eje-y span{position:absolute;right:0;transform:translateY(-50%);white-space:nowrap}
.met-plot{position:relative;height:160px;touch-action:pan-y;cursor:crosshair}
.met-plot svg{display:block;width:100%;height:100%;overflow:visible}
.met-rejilla line{stroke:var(--borde);stroke-width:1;vector-effect:non-scaling-stroke}
.met-rejilla .met-base{stroke:var(--borde-fuerte)}
.met-area{fill:var(--acento);fill-opacity:.1;stroke:none}
.met-linea{fill:none;stroke:var(--acento);stroke-width:2;stroke-linejoin:round;stroke-linecap:round;
vector-effect:non-scaling-stroke}
.met-fin,.met-punto{position:absolute;width:10px;height:10px;margin:-5px 0 0 -5px;border-radius:50%;
background:var(--acento);box-shadow:0 0 0 2px var(--canvas);pointer-events:none}
.met-cruz{position:absolute;top:0;bottom:0;width:1px;background:var(--borde-fuerte);pointer-events:none}
.met-tip{position:absolute;top:-6px;transform:translate(-50%,-100%);background:var(--accion);color:#fff;
font-size:12px;line-height:1.4;padding:4px 8px;border-radius:var(--r-campo);white-space:nowrap;
pointer-events:none;font-variant-numeric:tabular-nums;z-index:2}
.met-tip b{font-weight:600}
.met-eje-x{position:relative;height:18px;margin:6px 0 0 72px;font-size:11px;color:var(--suave)}
.met-eje-x span{position:absolute;transform:translateX(-50%);white-space:nowrap}
.met-datos{margin-top:12px;font-size:13px}
.met-datos summary{cursor:pointer;color:var(--suave);min-height:24px}
.met-datos summary:focus-visible{outline:2px solid var(--acento);outline-offset:2px}
.met-tabla{max-height:240px;overflow:auto;margin-top:8px;border:1px solid var(--borde);border-radius:var(--r-campo)}
.met-tabla table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}
.met-tabla th,.met-tabla td{text-align:left;padding:6px 12px;border-bottom:1px solid var(--borde)}
.met-tabla th{position:sticky;top:0;background:var(--papel);font-weight:500;color:var(--suave)}
.met-plan h3{font-size:15px;font-weight:600;margin:0 0 4px}
.met-explica{font-size:13px;color:var(--suave);margin:6px 0 0}
.met-plan>.met-explica{margin:0 0 16px}
.met-cuota{padding:12px 0;border-top:1px solid var(--borde)}
.met-fila{display:flex;justify-content:space-between;gap:12px;font-size:14px;flex-wrap:wrap}
.met-fila span:last-child{color:var(--suave);font-size:13px;font-variant-numeric:tabular-nums}
.met-barra{height:8px;margin-top:8px;background:var(--acento-fondo);border-radius:var(--r-tag);overflow:hidden}
.met-barra i{display:block;height:100%;background:var(--acento);border-radius:0 4px 4px 0}
.met-barra.alto{background:var(--ambar-fondo)}.met-barra.alto i{background:var(--ambar)}
.met-barra.tope{background:var(--rojo-fondo)}.met-barra.tope i{background:var(--rojo)}
@media (max-width:720px){
  .met-par{grid-template-columns:1fr}
  .met-eje-y{width:52px}.met-eje-x{margin-left:60px}
  .met-barra-sup{flex-wrap:wrap}.met-barra-sup .btn{min-height:44px}
}
"""

JS = r"""
(function(){
'use strict';
function puntos(fig){try{return JSON.parse(fig.dataset.puntos||'[]');}catch(e){return [];}}
function mostrar(fig,i){
  var p=puntos(fig);if(!p.length)return;
  i=Math.max(0,Math.min(p.length-1,i));fig.dataset.indice=i;
  var t0=+fig.dataset.t0,t1=+fig.dataset.t1,tope=+fig.dataset.tope||1,pt=p[i];
  var x=(pt[0]-t0)*100/(t1-t0),y=100-pt[1]*100/tope;
  var cruz=fig.querySelector('.met-cruz'),dot=fig.querySelector('.met-punto'),tip=fig.querySelector('.met-tip');
  cruz.style.left=x+'%';dot.style.left=x+'%';dot.style.top=y+'%';
  tip.style.left=Math.max(12,Math.min(88,x))+'%';
  tip.innerHTML='';var b=document.createElement('b');b.textContent=pt[3];
  tip.appendChild(b);tip.appendChild(document.createTextNode(' a las '+pt[2]));
  cruz.hidden=dot.hidden=tip.hidden=false;
}
function ocultar(fig){fig.querySelectorAll('.met-cruz,.met-punto,.met-tip').forEach(function(n){n.hidden=true;});}
function cercano(fig,clientX){
  var plot=fig.querySelector('.met-plot'),r=plot.getBoundingClientRect(),p=puntos(fig);
  if(!p.length||!r.width)return -1;
  var t=+fig.dataset.t0+(clientX-r.left)/r.width*(+fig.dataset.t1-(+fig.dataset.t0)),m=0;
  for(var i=1;i<p.length;i++)if(Math.abs(p[i][0]-t)<Math.abs(p[m][0]-t))m=i;
  return m;
}
document.addEventListener('pointermove',function(e){
  var plot=e.target.closest&&e.target.closest('.met-plot');if(!plot)return;
  var fig=plot.closest('.met-grafico'),i=cercano(fig,e.clientX);if(i>=0)mostrar(fig,i);
});
document.addEventListener('pointerout',function(e){
  var plot=e.target.closest&&e.target.closest('.met-plot');
  if(plot&&!plot.contains(e.relatedTarget))ocultar(plot.closest('.met-grafico'));
});
document.addEventListener('keydown',function(e){
  var fig=e.target.closest&&e.target.closest('.met-grafico');if(!fig)return;
  var n=puntos(fig).length,i=fig.dataset.indice===undefined?n-1:+fig.dataset.indice;
  if(e.key==='ArrowLeft'){mostrar(fig,i-1);e.preventDefault();}
  else if(e.key==='ArrowRight'){mostrar(fig,i+1);e.preventDefault();}
  else if(e.key==='Home'){mostrar(fig,0);e.preventDefault();}
  else if(e.key==='End'){mostrar(fig,n-1);e.preventDefault();}
  else if(e.key==='Escape'){ocultar(fig);}
});
document.addEventListener('focusin',function(e){
  var fig=e.target.closest&&e.target.closest('.met-grafico');
  if(fig&&fig===e.target)mostrar(fig,puntos(fig).length-1);
});
document.addEventListener('focusout',function(e){
  var fig=e.target.closest&&e.target.closest('.met-grafico');if(fig&&fig===e.target)ocultar(fig);
});
// Actualizar sin recargar la pagina: se pide la misma URL y se reemplaza el contenido.
var ocupado=false;
function actualizar(){
  var c=document.getElementById('met-contenido');if(!c||ocupado)return;
  ocupado=true;var b=document.getElementById('met-actualizar');
  if(b){b.disabled=true;b.textContent='Actualizando…';}
  fetch(location.href,{credentials:'same-origin',headers:{'Accept':'text/html'}})
    .then(function(r){if(!r.ok)throw new Error(r.status);return r.text();})
    .then(function(t){
      var nuevo=new DOMParser().parseFromString(t,'text/html').getElementById('met-contenido');
      if(!nuevo)throw new Error('sin contenido');
      var abiertos=[].map.call(c.querySelectorAll('details[open]'),function(d){
        var s=d.closest('section');return s?s.className:'';});
      c.replaceWith(nuevo);
      nuevo.querySelectorAll('details').forEach(function(d){
        var s=d.closest('section');if(s&&abiertos.indexOf(s.className)>=0)d.open=true;});
    })
    .catch(function(){
      var s=document.querySelector('.met-estado');
      if(s)s.textContent='No se pudo actualizar. Se muestran los últimos datos obtenidos.';
      var b2=document.getElementById('met-actualizar');if(b2){b2.disabled=false;b2.textContent='Reintentar';}
    })
    .then(function(){ocupado=false;});
}
document.addEventListener('click',function(e){if(e.target.closest&&e.target.closest('#met-actualizar'))actualizar();});
setInterval(function(){if(!document.hidden)actualizar();},60000);
})();
"""
