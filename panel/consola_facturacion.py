"""
Pantalla de facturacion del cliente (pestaña del proyecto).

Solo lee lo que deja el proceso horario facturacion.py en la zona del
administrador: los registros de uso del mes en curso y las facturas
cerradas. Nunca consulta Prometheus: una factura emitida se muestra tal como
se cerro, con la tarifa que tenia guardada.

El namespace sale solo del perfil de la sesion y el periodo se valida con
^\\d{4}-\\d{2}$ antes de construir cualquier ruta.
"""

import os
import sys
import re
import json
import html
import time
import datetime

import facturacion as fx

SEGURO_NS = re.compile(r"^[a-z0-9-]{1,63}$")
PERIODO = re.compile(r"^\d{4}-\d{2}$")
MESES = ["enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto",
         "septiembre", "octubre", "noviembre", "diciembre"]


class ErrorLectura(Exception):
    pass


def nombre_periodo(periodo):
    return "%s de %s" % (MESES[int(periodo[5:]) - 1], periodo[:4])


def dinero(valor, moneda="USD"):
    return "%s %s" % (valor, moneda)


def _ns(perfil):
    ns = str(perfil.get("namespace", ""))
    if not SEGURO_NS.match(ns):
        raise ErrorLectura("La cuenta no tiene un espacio de facturación válido.")
    return ns


def leer_factura(ns, periodo):
    """La factura cerrada, None si no existe; ErrorLectura si no se puede leer."""
    if not SEGURO_NS.match(ns) or not PERIODO.match(periodo or ""):
        return None
    try:
        texto = fx.leer_texto(os.path.join(fx.RAIZ, "facturas", ns, periodo + ".json"), 512 * 1024)
    except (OSError, ValueError):
        raise ErrorLectura("No se pudo leer la factura de %s." % nombre_periodo(periodo))
    if texto is None:
        return None
    try:
        factura = json.loads(texto)
    except ValueError:
        raise ErrorLectura("La factura de %s está dañada." % nombre_periodo(periodo))
    if not isinstance(factura, dict) or factura.get("periodo") != periodo:
        raise ErrorLectura("La factura de %s está dañada." % nombre_periodo(periodo))
    return factura


def listar_facturas(ns):
    carpeta = os.path.join(fx.RAIZ, "facturas", ns)
    try:
        nombres = os.listdir(carpeta)
    except FileNotFoundError:
        return []
    except OSError as err:
        # El cliente ve un mensaje general; el motivo real queda en la bitacora.
        print("[consola_facturacion] %s: %s" % (carpeta, err.strerror or err), file=sys.stderr, flush=True)
        raise ErrorLectura("No se pudieron leer las facturas.")
    facturas = []
    for nombre in sorted(nombres, reverse=True):
        periodo = nombre[:-5] if nombre.endswith(".json") else ""
        if PERIODO.match(periodo):
            f = leer_factura(ns, periodo)
            if f:
                facturas.append(f)
    return facturas


def estimacion(ns, ahora=None):
    """El periodo en curso con los registros del mes y la tarifa vigente. No es una factura."""
    ahora = time.time() if ahora is None else ahora
    periodo = fx.hora_iso(ahora)[:7]
    try:
        registros = fx.leer_registros(ns, periodo)
        tarifa = fx.leer_tarifa()
    except (OSError, ValueError):
        raise ErrorLectura("No se pudieron leer los registros de uso.")
    inicio = datetime.datetime(int(periodo[:4]), int(periodo[5:]), 1, tzinfo=datetime.timezone.utc)
    transcurridas = max(int((int(ahora // 3600) * 3600 - inicio.timestamp()) // 3600), 0)
    e = fx.consolidar(registros, tarifa, transcurridas)
    e.update(periodo=periodo, tarifa=tarifa, estado="estimacion")
    return e


# ------------------------------------------------------------ piezas HTML
def _tabla_lineas(f):
    e = html.escape
    filas = "".join(
        "<tr><td>%s</td><td class=\"fac-num\">%s %s</td><td class=\"fac-num\">%s</td>"
        "<td class=\"fac-num\">%s</td></tr>"
        % (e(l["concepto"]), e(l["cantidad"]), e(l["unidad"]), e(l["precio_unitario"]), e(l["importe"]))
        for l in f.get("lineas", []))
    return ('<div class="fac-tabla-envoltura"><table class="fac-tabla">'
            '<thead><tr><th>Concepto</th><th class="fac-num">Cantidad</th>'
            '<th class="fac-num">Precio unitario</th><th class="fac-num">Importe</th></tr></thead>'
            '<tbody>%s</tbody><tfoot><tr><th colspan="3">Total</th><th class="fac-num">%s</th></tr></tfoot>'
            '</table></div>' % (filas, e(dinero(f.get("total", "0.00"), f.get("moneda", "USD")))))


def _horas(f):
    sin = int(f.get("horas_sin_datos") or 0)
    texto = "%d de %d horas con registro de uso" % (int(f.get("horas_registradas") or 0),
                                                     int(f.get("horas_del_periodo") or 0))
    if sin:
        texto += "; %d sin datos, que no se cobran" % sin
    return texto


def _tarifa(t):
    e = html.escape
    return ('<dl class="fac-tarifa"><dt>Tarifa aplicada</dt><dd>versión %s, vigente desde %s</dd>'
            '<dt>CPU</dt><dd>%s %s por núcleo-hora</dd><dt>Memoria</dt><dd>%s %s por GB-hora</dd>'
            '<dt>Disco</dt><dd>%s %s por GB-hora</dd></dl>'
            % (e(str(t.get("version"))), e(str(t.get("vigente_desde"))),
               e(str(t.get("cpu_nucleo_hora"))), e(str(t.get("moneda"))),
               e(str(t.get("ram_gb_hora"))), e(str(t.get("moneda"))),
               e(str(t.get("disco_gb_hora"))), e(str(t.get("moneda")))))


def _datos_descarga(f):
    """JSON de la factura dentro de la pagina, para descargarla sin otra ruta."""
    return json.dumps(f, ensure_ascii=False).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def _error(texto):
    return '<div class="aviso-error" role="alert">%s</div>' % html.escape(texto)


# ------------------------------------------------------------ vistas
def vista_facturacion(perfil, consulta=None, ahora=None):
    e = html.escape
    base = perfil.get("base", "")
    try:
        ns = _ns(perfil)
    except ErrorLectura as err:
        return _error(str(err))

    try:
        en_curso = estimacion(ns, ahora)
        if en_curso["horas_registradas"]:
            curso = ('<p class="fac-nota">Estimación con los registros de uso de este mes y la tarifa '
                     'vigente. El importe definitivo se fija al cerrar el mes.</p>%s'
                     '<p class="fac-horas">%s</p>'
                     % (_tabla_lineas(en_curso), e(_horas(en_curso))))
        else:
            curso = ('<div class="vacio"><b>Todavía no hay registros de uso este mes</b>'
                     '<p>El uso se registra cada hora. La estimación aparece después de la primera '
                     'hora completa.</p></div>')
        titulo_curso = "Período en curso: %s" % nombre_periodo(en_curso["periodo"])
    except ErrorLectura as err:
        curso, titulo_curso = _error(str(err)), "Período en curso"

    try:
        facturas = listar_facturas(ns)
        if facturas:
            filas = "".join(
                '<tr><td><a href="%s/facturacion/%s">%s</a></td><td class="fac-num">%s</td>'
                '<td><span class="insignia neutro">Cerrada</span></td><td>%s</td></tr>'
                % (e(base), e(f["periodo"]), e(nombre_periodo(f["periodo"]).capitalize()),
                   e(dinero(f.get("total", "0.00"), f.get("moneda", "USD"))),
                   e(str(f.get("horas_sin_datos", 0)) + " h sin datos" if f.get("horas_sin_datos") else "Completa"))
                for f in facturas)
            cerradas = ('<div class="fac-tabla-envoltura"><table class="fac-tabla"><thead><tr>'
                        '<th>Período</th><th class="fac-num">Total</th><th>Estado</th><th>Registros</th>'
                        '</tr></thead><tbody>%s</tbody></table></div>' % filas)
        else:
            cerradas = ('<div class="vacio"><b>Aún no hay facturas cerradas</b>'
                        '<p>Cada mes se cierra al comenzar el siguiente.</p></div>')
    except ErrorLectura as err:
        cerradas = _error(str(err))

    return ('<section class="tarjeta fac-bloque"><h3>%s</h3>%s</section>'
            '<section class="tarjeta fac-bloque"><h3>Facturas cerradas</h3>%s</section>'
            % (e(titulo_curso), curso, cerradas))


def vista_factura(perfil, periodo):
    """Detalle de una factura cerrada del cliente de la sesion; None si no existe."""
    e = html.escape
    if not PERIODO.match(str(periodo or "")):
        return None
    try:
        ns = _ns(perfil)
        f = leer_factura(ns, periodo)
    except ErrorLectura as err:
        return _error(str(err))
    if f is None or f.get("inquilino") not in (None, ns):
        return None
    return detalle_html(f, perfil.get("base", "") + "/facturacion")


def detalle_html(f, volver):
    e = html.escape
    nombre = "factura-%s-%s" % (f.get("inquilino", ""), f["periodo"])
    return ('<section class="tarjeta fac-bloque">'
            '<div class="fac-cabeza"><div><h3>Factura de %s</h3>'
            '<p class="fac-nota">Cerrada el %s. No cambia aunque cambien las tarifas.</p></div>'
            '<div class="fac-acciones" data-nombre="%s">'
            '<button type="button" class="btn btn-linea btn-chico" data-descargar="json">Descargar JSON</button>'
            '<button type="button" class="btn btn-linea btn-chico" data-descargar="csv">Descargar CSV</button>'
            '</div></div>%s<p class="fac-horas">%s</p>%s<p class="fac-nota">%s</p>'
            '<script type="application/json" id="fac-datos">%s</script>'
            '<p><a href="%s">Volver a facturación</a></p></section>'
            % (e(nombre_periodo(f["periodo"])), e(str(f.get("cerrada", ""))[:10]), e(nombre),
               _tabla_lineas(f), e(_horas(f)), _tarifa(f.get("tarifa") or {}),
               e(str(f.get("redondeo", ""))), _datos_descarga(f), e(volver)))


CSS = r"""
.fac-bloque{margin-bottom:16px}
.fac-bloque h3{font-size:16px;font-weight:600;margin:0 0 8px}
.fac-nota{font-size:13px;color:var(--suave);margin:0 0 12px}
.fac-horas{font-size:13px;color:var(--suave);margin:12px 0 0}
.fac-cabeza{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap;margin-bottom:12px}
.fac-acciones{display:flex;gap:8px;flex-wrap:wrap}
.fac-tabla-envoltura{overflow-x:auto;border:1px solid var(--borde);border-radius:var(--r-carta)}
.fac-tabla{width:100%;border-collapse:collapse;font-size:14px;min-width:480px}
.fac-tabla th{text-align:left;font-size:13px;font-weight:500;color:var(--suave);background:var(--papel);
padding:10px 14px;border-bottom:1px solid var(--borde)}
.fac-tabla td{padding:10px 14px;border-bottom:1px solid var(--borde)}
.fac-tabla tbody tr:last-child td{border-bottom:0}
.fac-tabla tfoot th{background:var(--canvas);color:var(--texto);font-weight:600;border-top:1px solid var(--borde);border-bottom:0}
.fac-num{text-align:right;font-variant-numeric:tabular-nums;font-family:var(--mono);font-size:13px}
.fac-tarifa{display:grid;grid-template-columns:auto 1fr;gap:4px 16px;margin:16px 0 0;padding:12px 14px;
background:var(--papel);border-radius:var(--r-campo);font-size:13px}
.fac-tarifa dt{color:var(--suave)}.fac-tarifa dd{margin:0}
.fac-tabla a{color:var(--acento)}
@media (max-width:640px){.fac-acciones .btn{min-height:44px}}
"""

JS = r"""
(function(){
'use strict';
var datos=document.getElementById('fac-datos');
if(!datos)return;
function bajar(nombre,tipo,texto){
  var a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([texto],{type:tipo}));
  a.download=nombre;document.body.appendChild(a);a.click();
  setTimeout(function(){URL.revokeObjectURL(a.href);a.remove();},0);
}
function celda(v){v=String(v==null?'':v);return /[",;\n]/.test(v)?'"'+v.replace(/"/g,'""')+'"':v;}
document.addEventListener('click',function(e){
  var b=e.target.closest('[data-descargar]');if(!b)return;
  var f=JSON.parse(datos.textContent),nombre=b.closest('.fac-acciones').dataset.nombre;
  if(b.dataset.descargar==='json'){bajar(nombre+'.json','application/json',JSON.stringify(f,null,2));return;}
  var filas=[['periodo','concepto','cantidad','unidad','precio_unitario','importe','moneda']];
  (f.lineas||[]).forEach(function(l){filas.push([f.periodo,l.concepto,l.cantidad,l.unidad,l.precio_unitario,l.importe,f.moneda]);});
  filas.push([f.periodo,'Total','','','',f.total,f.moneda]);
  bajar(nombre+'.csv','text/csv;charset=utf-8','﻿'+filas.map(function(r){return r.map(celda).join(',');}).join('\r\n'));
});
})();
"""
