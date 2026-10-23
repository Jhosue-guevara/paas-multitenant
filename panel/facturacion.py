#!/usr/bin/env python3
"""
Registro de uso y cierre de facturas del PaaS.

Corre como paas-admin cada hora (systemd/paas-facturacion.timer). Hace dos
cosas, en este orden:

1. Registra el uso de cada inquilino por hora cerrada (HH:00 a HH+1:00, en
   UTC), consultando Prometheus con time = fin de la hora. Cada hora queda
   como una linea en uso/<namespace>/<YYYY-MM>.jsonl. Rellena las horas que
   falten dentro de las ultimas 48, por si el servidor estuvo apagado, siempre
   que Prometheus aun las tenga. Una hora que ya esta registrada no se repite
   y una hora sin datos no se inventa: se omite, y la factura la cuenta como
   hora sin datos.

2. Cierra los meses anteriores al actual: consolida sus registros en
   facturas/<namespace>/<YYYY-MM>.json con la tarifa vigente en ese momento,
   copiada dentro de la factura. Una factura cerrada se crea una sola vez y no
   se vuelve a escribir: si cambian las tarifas o se pierden los registros,
   la factura sigue igual.

La pantalla de facturacion del panel lee estos archivos; nunca consulta
Prometheus.

Uso:  python3 facturacion.py
"""

import os
import re
import sys
import json
import time
import calendar
import datetime
import tempfile
import urllib.parse
import urllib.request
from decimal import Decimal, ROUND_HALF_UP

RAIZ = os.environ.get("PAAS_FACTURACION", "/opt/paas/facturacion")
PROMETHEUS = os.environ.get("PAAS_PROMETHEUS", "http://127.0.0.1:9090")
HORAS_DE_RELLENO = 48
SEGURO_NS = re.compile(r"^[a-z0-9-]{1,63}$")
PERIODO = re.compile(r"^\d{4}-\d{2}$")

try:                                    # la misma tabla de inquilinos que el watcher
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from watcher import CLIENTES
except Exception:                       # pragma: no cover - copia por si falta watcher.py
    CLIENTES = {
        "super-selectos": {"namespace": "super-selectos", "release": "tienda-selectos"},
        "almacenes-siman": {"namespace": "almacenes-siman", "release": "tienda-siman"},
    }

# Las tarifas que documenta el README. tarifas.json en RAIZ las reemplaza.
TARIFA_POR_DEFECTO = {
    "version": "predeterminada",
    "vigente_desde": "2026-01-01",
    "moneda": "USD",
    "cpu_nucleo_hora": "0.05",
    "ram_gb_hora": "0.01",
    "disco_gb_hora": "0.002",
}

FILTRO = 'namespace="%s",container!="",container!="POD"'
CONSULTAS = {
    "cpu_nucleo_horas": 'sum(rate(container_cpu_usage_seconds_total{%s}[1h]))' % FILTRO,
    "ram_gb_horas": ('avg_over_time(sum(container_memory_working_set_bytes{%s})[1h:5m]) / 1073741824'
                     % FILTRO),
    "disco_gb_horas": ('sum(kube_persistentvolumeclaim_resource_requests_storage_bytes{namespace="%s"})'
                       ' / 1073741824'),
}
# (concepto, campo del registro, unidad, campo de la tarifa)
CONCEPTOS = [
    ("CPU", "cpu_nucleo_horas", "núcleo-hora", "cpu_nucleo_hora"),
    ("Memoria", "ram_gb_horas", "GB-hora", "ram_gb_hora"),
    ("Disco", "disco_gb_horas", "GB-hora", "disco_gb_hora"),
]
REDONDEO = ("Cada importe es cantidad por precio unitario, redondeado a centavos con medio "
            "hacia arriba; el total es la suma de los importes ya redondeados.")
CENTAVO = Decimal("0.01")


def registrar(mensaje):
    print("[%s] %s" % (datetime.datetime.now().strftime("%d/%m/%Y %H:%M:%S"), mensaje), flush=True)


# ------------------------------------------------------------ archivos
def _carpeta(*partes):
    ruta = os.path.join(RAIZ, *partes)
    os.makedirs(ruta, mode=0o755, exist_ok=True)
    return ruta


def leer_texto(ruta, maximo=8 * 1024 * 1024):
    """Lectura sin seguir enlaces y con tope. None si no existe."""
    banderas = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(ruta, banderas)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        if info.st_size > maximo:
            raise ValueError("%s supera el tamano permitido" % os.path.basename(ruta))
        partes = []
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            partes.append(b)
        return b"".join(partes).decode("utf-8")
    finally:
        os.close(fd)


def leer_registros(ns, periodo):
    """Registros de uso de un mes, uno por hora (el primero gana si se repitiera)."""
    texto = leer_texto(os.path.join(RAIZ, "uso", ns, periodo + ".jsonl"))
    horas = {}
    for linea in (texto or "").splitlines():
        try:
            r = json.loads(linea)
        except ValueError:
            continue                    # una linea cortada por un apagon no invalida el resto
        if isinstance(r, dict) and isinstance(r.get("hora"), str):
            horas.setdefault(r["hora"], r)
    return horas


def anexar_registro(ns, periodo, registro):
    """Append con fsync: una linea completa por hora, sin reescribir el archivo."""
    ruta = os.path.join(_carpeta("uso", ns), periodo + ".jsonl")
    banderas = (os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_BINARY", 0))
    fd = os.open(ruta, banderas, 0o644)
    try:
        os.write(fd, (json.dumps(registro, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


def crear_una_vez(ruta, datos):
    """
    Escribe el archivo solo si no existe. Se escribe a un temporal y se enlaza
    con os.link, que falla si el destino ya existe: nunca hay una factura a
    medio escribir ni se pisa una cerrada. Devuelve True si la creo.
    """
    carpeta = os.path.dirname(ruta)
    fd, tmp = tempfile.mkstemp(prefix=".factura-", suffix=".json", dir=carpeta)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(datos, fh, indent=2, ensure_ascii=False)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.link(tmp, ruta)
            return True
        except FileExistsError:
            return False
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


# ------------------------------------------------------------ tarifas
def leer_tarifa():
    """tarifas.json del administrador, validado; si falta o no es valido, la de por defecto."""
    tarifa = dict(TARIFA_POR_DEFECTO)
    try:
        datos = json.loads(leer_texto(os.path.join(RAIZ, "tarifas.json"), 64 * 1024) or "null")
    except (ValueError, OSError) as err:
        registrar("AVISO  tarifas.json no se pudo leer (%s); se usa la tarifa por defecto" % err)
        return tarifa
    if datos is None:
        return tarifa
    try:
        nueva = {"version": str(datos["version"])[:40], "vigente_desde": str(datos["vigente_desde"])[:10],
                 "moneda": str(datos.get("moneda", "USD"))[:3]}
        for campo in ("cpu_nucleo_hora", "ram_gb_hora", "disco_gb_hora"):
            valor = Decimal(str(datos[campo]))
            if not valor.is_finite() or valor < 0:
                raise ValueError(campo)
            nueva[campo] = str(valor)
        return nueva
    except (KeyError, TypeError, ValueError, ArithmeticError) as err:
        registrar("AVISO  tarifas.json no es valido (%s); se usa la tarifa por defecto" % err)
        return tarifa


# ------------------------------------------------------------ calculo
def _periodo_de(hora_iso):
    return hora_iso[:7]


def horas_del_mes(periodo):
    anio, mes = int(periodo[:4]), int(periodo[5:])
    return calendar.monthrange(anio, mes)[1] * 24


def consolidar(registros, tarifa, horas_del_periodo):
    """Lineas, subtotal y total de un conjunto de registros con una tarifa."""
    lineas, total = [], Decimal("0")
    for concepto, campo, unidad, precio_campo in CONCEPTOS:
        cantidad = sum((Decimal(str(r.get(campo) or 0)) for r in registros.values()), Decimal("0"))
        precio = Decimal(str(tarifa[precio_campo]))
        importe = (cantidad * precio).quantize(CENTAVO, rounding=ROUND_HALF_UP)
        total += importe
        lineas.append({"concepto": concepto, "cantidad": str(cantidad.quantize(Decimal("0.0001"))),
                       "unidad": unidad, "precio_unitario": str(precio), "importe": str(importe)})
    return {
        "lineas": lineas,
        "subtotal": str(total),
        "total": str(total),
        "moneda": tarifa.get("moneda", "USD"),
        "horas_del_periodo": horas_del_periodo,
        "horas_registradas": len(registros),
        "horas_sin_datos": max(horas_del_periodo - len(registros), 0),
        "redondeo": REDONDEO,
    }


# ------------------------------------------------------------ Prometheus
def consultar(parametros):
    """Gancho de pruebas: GET /api/v1/query. Devuelve el JSON o lanza OSError/ValueError."""
    url = PROMETHEUS.rstrip("/") + "/api/v1/query?" + urllib.parse.urlencode(parametros)
    with urllib.request.urlopen(url, timeout=10) as r:
        return json.loads(r.read(4 * 1024 * 1024).decode("utf-8"))


def _valor(respuesta):
    """None si la serie no existe (sin datos); el numero si existe."""
    if not isinstance(respuesta, dict) or respuesta.get("status") != "success":
        raise ValueError("Prometheus respondio con error")
    resultado = (respuesta.get("data") or {}).get("result") or []
    if not resultado:
        return None
    v = Decimal(str(resultado[0]["value"][1]))
    return v if v.is_finite() and v >= 0 else None


def medir_hora(ns, fin):
    """
    Uso de una hora que termina en `fin` (epoch). Devuelve el registro, o None
    si Prometheus no tiene datos de esa hora. Si Prometheus no responde, lanza
    para reintentar en la proxima corrida.
    """
    valores = {campo: _valor(consultar({"query": consulta % ns, "time": str(fin)}))
               for campo, consulta in CONSULTAS.items()}
    # Sin series de CPU ni de memoria no hay forma de saber el uso: no se
    # inventa. El disco contratado sin PVC es legitimamente cero.
    if valores["cpu_nucleo_horas"] is None and valores["ram_gb_horas"] is None:
        return None
    return {campo: float((v or Decimal("0")).quantize(Decimal("0.000001")))
            for campo, v in valores.items()}


def hora_iso(epoch):
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:00:00Z")


def registrar_uso(ns, ahora=None):
    """Registra las horas cerradas de las ultimas 48 que falten. Devuelve cuantas agrego."""
    ahora = time.time() if ahora is None else ahora
    ultima_cerrada = int(ahora // 3600) * 3600          # fin de la ultima hora completa
    agregadas, cache = 0, {}
    for k in range(HORAS_DE_RELLENO, 0, -1):
        fin = ultima_cerrada - (k - 1) * 3600
        inicio = fin - 3600
        hora = hora_iso(inicio)
        periodo = _periodo_de(hora)
        if periodo not in cache:
            cache[periodo] = leer_registros(ns, periodo)
        if hora in cache[periodo]:
            continue
        medido = medir_hora(ns, fin)
        if medido is None:
            continue
        registro = dict(medido, hora=hora, registrado=datetime.datetime.now(datetime.timezone.utc)
                        .isoformat(timespec="seconds"), fuente="prometheus")
        anexar_registro(ns, periodo, registro)
        cache[periodo][hora] = registro
        agregadas += 1
    return agregadas


def cerrar_meses(ns, ahora=None, tarifa=None):
    """Cierra cada mes anterior al actual que tenga registros y aun no tenga factura."""
    ahora = time.time() if ahora is None else ahora
    actual = hora_iso(ahora)[:7]
    carpeta_uso = os.path.join(RAIZ, "uso", ns)
    if not os.path.isdir(carpeta_uso):
        return []
    cerradas = []
    for nombre in sorted(os.listdir(carpeta_uso)):
        periodo = nombre[:-len(".jsonl")] if nombre.endswith(".jsonl") else ""
        if not PERIODO.match(periodo) or periodo >= actual:
            continue
        destino = os.path.join(_carpeta("facturas", ns), periodo + ".json")
        if os.path.lexists(destino):
            continue                    # cerrada: no se recalcula nunca
        tarifa_aplicada = dict(tarifa or leer_tarifa())
        factura = {"periodo": periodo, "inquilino": ns, "estado": "cerrada",
                   "cerrada": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                   "tarifa": tarifa_aplicada}
        factura.update(consolidar(leer_registros(ns, periodo), tarifa_aplicada, horas_del_mes(periodo)))
        if crear_una_vez(destino, factura):
            cerradas.append(periodo)
            registrar("FACTURA  %s %s cerrada: %s %s (%d horas sin datos)"
                      % (ns, periodo, factura["total"], factura["moneda"], factura["horas_sin_datos"]))
    return cerradas


def main():
    tarifa = leer_tarifa()
    fallas = 0
    for conf in CLIENTES.values():
        ns = conf["namespace"]
        if not SEGURO_NS.match(ns):
            continue
        try:
            n = registrar_uso(ns)
            registrar("USO  %s: %d hora(s) registradas" % (ns, n))
        except (OSError, ValueError) as err:
            fallas += 1
            registrar("ERROR  %s: no se pudo registrar el uso: %s" % (ns, err))
        try:
            cerrar_meses(ns, tarifa=tarifa)
        except (OSError, ValueError) as err:
            fallas += 1
            registrar("ERROR  %s: no se pudo cerrar el mes: %s" % (ns, err))
    return 1 if fallas else 0


if __name__ == "__main__":
    sys.exit(main())
