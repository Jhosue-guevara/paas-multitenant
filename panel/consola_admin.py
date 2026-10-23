"""
Vista del administrador de la plataforma, de solo lectura.

La sesion del administrador no esta ligada a ningun namespace: ve a todos
los inquilinos que le pasa el panel (lista de dicts con usuario, nombre,
namespace y plan). Muestra:
  - lo facturado y lo estimado de cada inquilino, leido de los registros de
    uso y de las facturas cerradas (nunca de Prometheus);
  - el consumo en vivo de CPU y memoria de cada inquilino frente a la
    capacidad asignable del cluster, con consultas fijas a Prometheus;
  - las facturas emitidas, con su detalle.
No hay formularios ni botones que cambien nada.
"""

import re
import json
import html
import urllib.parse
import urllib.request
from decimal import Decimal

import facturacion as fx
import consola_facturacion as cf

SEGURO_NS = re.compile(r"^[a-z0-9-]{1,63}$")
PERIODO = re.compile(r"^\d{4}-\d{2}$")
PROMETHEUS = fx.PROMETHEUS

FILTRO = 'namespace="%s",container!="",container!="POD"'
CONSULTA_CPU = 'sum(rate(container_cpu_usage_seconds_total{%s}[5m]))' % FILTRO
CONSULTA_MEMORIA = 'sum(container_memory_working_set_bytes{%s})' % FILTRO
CAPACIDAD = {
    "cpu": 'sum(kube_node_status_allocatable{resource="cpu"})',
    "memoria": 'sum(kube_node_status_allocatable{resource="memory"})',
}


def consultar(ruta_api, parametros):
    """Gancho de pruebas: GET a Prometheus con timeout de 5 s."""
    url = PROMETHEUS.rstrip("/") + ruta_api + "?" + urllib.parse.urlencode(parametros)
    with urllib.request.urlopen(url, timeout=5) as r:
        return json.loads(r.read(2 * 1024 * 1024).decode("utf-8"))


def _instantanea(consulta):
    """El valor, None si no hay serie; lanza si Prometheus no responde."""
    r = consultar("/api/v1/query", {"query": consulta})
    if not isinstance(r, dict) or r.get("status") != "success":
        raise ValueError("Prometheus respondio con error")
    res = (r.get("data") or {}).get("result") or []
    if not res:
        return None
    v = float(res[0]["value"][1])
    return v if v == v and v >= 0 else None


def validos(inquilinos):
    """Solo los inquilinos con un namespace seguro: nada mas llega a una consulta o a una ruta."""
    return [i for i in inquilinos if isinstance(i, dict) and SEGURO_NS.match(str(i.get("namespace", "")))]


def uso_en_vivo(inquilinos):
    """(capacidad, {namespace: {cpu, memoria}}, error). Ningun numero se inventa."""
    try:
        capacidad = {k: _instantanea(q) for k, q in CAPACIDAD.items()}
        uso = {}
        for i in inquilinos:
            ns = i["namespace"]
            uso[ns] = {"cpu": _instantanea(CONSULTA_CPU % ns), "memoria": _instantanea(CONSULTA_MEMORIA % ns)}
        return capacidad, uso, None
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        return None, None, "Prometheus no responde: no se puede mostrar el consumo en vivo."


def _fmt_cpu(v):
    return "Sin datos" if v is None else ("%.2f núcleos" % v if v >= 1 else "%d milinúcleos" % round(v * 1000))


def _fmt_mem(v):
    return "Sin datos" if v is None else ("%.1f GiB" % (v / 2 ** 30) if v >= 2 ** 30 else "%d MiB" % round(v / 2 ** 20))


def _barra(rotulo, usado, tope, fmt):
    e = html.escape
    if usado is None or not tope:
        return ('<div class="adm-barra"><div class="adm-fila"><span>%s</span><span>%s</span></div>'
                '<div class="adm-pista"></div></div>' % (e(rotulo), "Sin datos" if usado is None else e(fmt(usado))))
    pct = max(0.0, min(usado * 100.0 / tope, 100.0))
    return ('<div class="adm-barra"><div class="adm-fila"><span>%s</span><span>%s de %s, %.1f %%</span></div>'
            '<div class="adm-pista" role="progressbar" aria-label="%s" aria-valuenow="%d" aria-valuemin="0" '
            'aria-valuemax="100"><i style="width:%.2f%%"></i></div></div>'
            % (e(rotulo), e(fmt(usado)), e(fmt(tope)), pct, e(rotulo), round(pct), pct))


def vista_admin(inquilinos, consulta=None, ahora=None):
    e = html.escape
    lista = validos(inquilinos or [])
    if not lista:
        return '<div class="vacio"><b>No hay inquilinos registrados</b></div>'

    # ---- totales: registros de uso y facturas cerradas
    filas, suma_est, suma_fac, errores, monedas = [], Decimal("0"), Decimal("0"), [], set()
    facturas_por_ns = {}
    for i in lista:
        ns = i["namespace"]
        try:
            est = cf.estimacion(ns, ahora)
            facturas = cf.listar_facturas(ns)
        except cf.ErrorLectura as err:
            errores.append("%s: %s" % (i.get("nombre", ns), err))
            filas.append('<tr><td>%s</td><td colspan="3">No se pudo leer</td></tr>' % e(str(i.get("nombre", ns))))
            continue
        facturas_por_ns[ns] = facturas
        facturado = sum((Decimal(str(f.get("total", "0"))) for f in facturas), Decimal("0"))
        suma_est += Decimal(est["total"])
        suma_fac += facturado
        monedas.add(est.get("moneda", "USD"))
        filas.append('<tr><td>%s <span class="adm-ns">%s</span></td><td class="fac-num">%s</td>'
                     '<td class="fac-num">%d h</td><td class="fac-num">%s</td></tr>'
                     % (e(str(i.get("nombre", ns))), e(ns), e(cf.dinero(est["total"], est.get("moneda", "USD"))),
                        est["horas_registradas"], e(cf.dinero(str(facturado.quantize(Decimal("0.01"))),
                                                               est.get("moneda", "USD")))))
    moneda = monedas.pop() if len(monedas) == 1 else "USD"
    totales = ('<div class="fac-tabla-envoltura"><table class="fac-tabla"><thead><tr><th>Inquilino</th>'
               '<th class="fac-num">Estimado del mes</th><th class="fac-num">Horas registradas</th>'
               '<th class="fac-num">Facturado (cerradas)</th></tr></thead><tbody>%s</tbody>'
               '<tfoot><tr><th>Todos</th><th class="fac-num">%s</th><th></th><th class="fac-num">%s</th></tr>'
               '</tfoot></table></div>%s'
               % ("".join(filas), e(cf.dinero(str(suma_est), moneda)),
                  e(cf.dinero(str(suma_fac.quantize(Decimal("0.01"))), moneda)),
                  "".join(cf._error(x) for x in errores)))

    # ---- capacidad del cluster, en vivo
    capacidad, uso, error = uso_en_vivo(lista)
    if error:
        vivo = cf._error(error)
    else:
        partes = []
        for i in lista:
            u = uso[i["namespace"]]
            partes.append('<div class="adm-inquilino"><h4>%s</h4>%s%s</div>'
                          % (e(str(i.get("nombre", i["namespace"]))),
                             _barra("CPU", u["cpu"], capacidad["cpu"], _fmt_cpu),
                             _barra("Memoria", u["memoria"], capacidad["memoria"], _fmt_mem)))
        cpu_total = sum(v["cpu"] for v in uso.values() if v["cpu"] is not None) if any(
            v["cpu"] is not None for v in uso.values()) else None
        mem_total = sum(v["memoria"] for v in uso.values() if v["memoria"] is not None) if any(
            v["memoria"] is not None for v in uso.values()) else None
        partes.append('<div class="adm-inquilino adm-suma"><h4>Todos los inquilinos</h4>%s%s</div>'
                      % (_barra("CPU", cpu_total, capacidad["cpu"], _fmt_cpu),
                         _barra("Memoria", mem_total, capacidad["memoria"], _fmt_mem)))
        vivo = ('<p class="fac-nota">Uso actual frente a la capacidad asignable de los nodos '
                '(kube_node_status_allocatable).</p>' + "".join(partes))

    # ---- facturas emitidas
    bloques = []
    for i in lista:
        ns = i["namespace"]
        facturas = facturas_por_ns.get(ns)
        if facturas is None:
            continue
        if facturas:
            cuerpo = "".join('<tr><td><a href="/admin/facturas/%s/%s">%s</a></td><td class="fac-num">%s</td>'
                             '<td><span class="insignia neutro">Cerrada</span></td></tr>'
                             % (e(ns), e(f["periodo"]), e(cf.nombre_periodo(f["periodo"]).capitalize()),
                                e(cf.dinero(f.get("total", "0.00"), f.get("moneda", "USD"))))
                             for f in facturas)
            tabla = ('<div class="fac-tabla-envoltura"><table class="fac-tabla"><thead><tr><th>Período</th>'
                     '<th class="fac-num">Total</th><th>Estado</th></tr></thead><tbody>%s</tbody></table></div>'
                     % cuerpo)
        else:
            tabla = '<p class="fac-nota">Sin facturas cerradas todavía.</p>'
        bloques.append('<div class="adm-facturas"><h4>%s</h4>%s</div>' % (e(str(i.get("nombre", ns))), tabla))

    return ('<section class="tarjeta fac-bloque"><h3>Facturación de todos los inquilinos</h3>%s</section>'
            '<section class="tarjeta fac-bloque"><h3>Consumo frente a la capacidad del clúster</h3>%s</section>'
            '<section class="tarjeta fac-bloque"><h3>Facturas emitidas</h3>%s</section>'
            % (totales, vivo, "".join(bloques) or '<p class="fac-nota">Sin datos.</p>'))


def vista_admin_factura(inquilino, periodo):
    """Detalle de una factura de un inquilino de la lista; None si no corresponde."""
    if not isinstance(inquilino, dict) or not validos([inquilino]) or not PERIODO.match(str(periodo or "")):
        return None
    ns = inquilino["namespace"]
    try:
        f = cf.leer_factura(ns, periodo)
    except cf.ErrorLectura as err:
        return cf._error(str(err))
    if f is None or f.get("inquilino") not in (None, ns):
        return None
    return cf.detalle_html(f, "/admin")


CSS = cf.CSS + r"""
.adm-ns{font-family:var(--mono);font-size:12px;color:var(--suave)}
.adm-inquilino{padding:12px 0;border-bottom:1px solid var(--borde)}
.adm-inquilino:last-child{border-bottom:0}
.adm-inquilino h4,.adm-facturas h4{font-size:14px;font-weight:600;margin:0 0 8px}
.adm-suma h4{color:var(--texto)}
.adm-barra{margin-bottom:10px}
.adm-fila{display:flex;justify-content:space-between;gap:12px;font-size:13px;margin-bottom:4px;flex-wrap:wrap}
.adm-fila span:last-child{color:var(--suave);font-variant-numeric:tabular-nums}
.adm-pista{height:8px;background:var(--papel);border-radius:var(--r-tag);overflow:hidden}
.adm-pista i{display:block;height:100%;background:var(--acento);border-radius:var(--r-tag)}
.adm-facturas{margin-bottom:16px}
"""

JS = cf.JS
