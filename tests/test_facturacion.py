"""
Pruebas de la facturacion: registro horario de uso, cierre mensual inmutable
y pantallas de solo lectura del cliente y del administrador.

    python -m unittest tests.test_facturacion -v
"""

import calendar
import datetime
import json
import os
import shutil
import sys
import tempfile
import unittest

RAIZ_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ_REPO, "panel"))
import facturacion as fx            # noqa: E402
import consola_facturacion as cf    # noqa: E402
import consola_admin as ca          # noqa: E402

SIMAN, SELECTOS = "almacenes-siman", "super-selectos"


def epoch(texto):
    return calendar.timegm(datetime.datetime.strptime(texto, "%Y-%m-%dT%H:%M").timetuple())


class Prometheus:
    """Prometheus simulado: valores por hora y namespace; horas sin datos a voluntad."""

    def __init__(self):
        self.consultas = []
        self.sin_datos = set()          # epoch de fin de hora sin datos
        self.caido = False
        self.cpu, self.ram, self.disco = 0.5, 2.0, 10.0

    def __call__(self, parametros):
        self.consultas.append(parametros)
        if self.caido:
            raise OSError("conexion rechazada")
        fin = int(float(parametros["time"]))
        q = parametros["query"]
        if fin in self.sin_datos:
            return {"status": "success", "data": {"result": []}}
        valor = self.cpu if "cpu" in q else self.ram if "memory" in q else self.disco
        return {"status": "success", "data": {"result": [{"metric": {}, "value": [fin, str(valor)]}]}}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="paas-fact-")
        self.raiz_original = fx.RAIZ
        fx.RAIZ = self.tmp
        self.prom = Prometheus()
        self.consultar_original = fx.consultar
        fx.consultar = self.prom

    def tearDown(self):
        fx.RAIZ = self.raiz_original
        fx.consultar = self.consultar_original
        shutil.rmtree(self.tmp, ignore_errors=True)

    def tarifas(self, **campos):
        datos = dict(fx.TARIFA_POR_DEFECTO, **campos)
        with open(os.path.join(self.tmp, "tarifas.json"), "w", encoding="utf-8") as fh:
            json.dump(datos, fh)

    def registros(self, ns, periodo):
        return fx.leer_registros(ns, periodo)

    def llenar_mes(self, ns, periodo, sin=()):
        """Registra todas las horas de un mes (con horas sin datos opcionales)."""
        anio, mes = int(periodo[:4]), int(periodo[5:])
        ultimo = calendar.monthrange(anio, mes)[1]
        lineas = []
        for dia in range(1, ultimo + 1):
            for hora in range(24):
                inicio = epoch("%04d-%02d-%02dT%02d:00" % (anio, mes, dia, hora))
                if inicio in sin:
                    continue
                lineas.append(json.dumps({"hora": fx.hora_iso(inicio), "cpu_nucleo_horas": 0.5,
                                          "ram_gb_horas": 2.0, "disco_gb_horas": 10.0,
                                          "registrado": "x", "fuente": "prometheus"}))
        carpeta = os.path.join(self.tmp, "uso", ns)
        os.makedirs(carpeta, exist_ok=True)
        with open(os.path.join(carpeta, periodo + ".jsonl"), "a", encoding="utf-8") as fh:
            fh.write("\n".join(lineas) + "\n")


# ============================================================ registro horario
class RegistroHorario(Base):

    def test_registra_las_ultimas_48_horas_cerradas_una_sola_vez(self):
        ahora = epoch("2026-10-22T15:30")
        self.assertEqual(fx.registrar_uso(SIMAN, ahora), 48)
        consultas = len(self.prom.consultas)
        self.assertEqual(fx.registrar_uso(SIMAN, ahora), 0, "una hora registrada no se repite")
        self.assertEqual(len(self.prom.consultas), consultas, "ni siquiera se vuelve a consultar")
        horas = self.registros(SIMAN, "2026-10")
        self.assertEqual(len(horas), 48)
        self.assertIn("2026-10-22T14:00:00Z", horas, "la ultima hora cerrada es 14:00 a 15:00")
        self.assertNotIn("2026-10-22T15:00:00Z", horas, "la hora en curso no se registra")

    def test_la_hora_se_consulta_al_final_del_intervalo(self):
        ahora = epoch("2026-10-22T15:30")
        fx.registrar_uso(SIMAN, ahora)
        ultima = [c for c in self.prom.consultas if c["time"] == str(epoch("2026-10-22T15:00"))]
        self.assertEqual(len(ultima), 3)
        for c in ultima:
            self.assertIn('namespace="almacenes-siman"', c["query"])

    def test_rellena_las_horas_que_faltan(self):
        ahora = epoch("2026-10-22T15:30")
        self.prom.caido = True
        with self.assertRaises(OSError):
            fx.registrar_uso(SIMAN, ahora)
        self.prom.caido = False
        self.assertEqual(fx.registrar_uso(SIMAN, ahora + 5 * 3600), 48)
        self.assertIn("2026-10-21T00:00:00Z", self.registros(SIMAN, "2026-10"))

    def test_hora_sin_datos_no_se_inventa(self):
        ahora = epoch("2026-10-22T15:30")
        self.prom.sin_datos = {epoch("2026-10-22T10:00"), epoch("2026-10-22T11:00")}
        fx.registrar_uso(SIMAN, ahora)
        horas = self.registros(SIMAN, "2026-10")
        self.assertEqual(len(horas), 46)
        self.assertNotIn("2026-10-22T09:00:00Z", horas)
        self.assertNotIn("2026-10-22T10:00:00Z", horas)

    def test_los_registros_cruzan_el_mes(self):
        fx.registrar_uso(SIMAN, epoch("2026-11-01T05:10"))
        self.assertEqual(len(self.registros(SIMAN, "2026-11")), 5)
        self.assertEqual(len(self.registros(SIMAN, "2026-10")), 43)

    def test_una_linea_cortada_no_invalida_el_resto(self):
        fx.registrar_uso(SIMAN, epoch("2026-10-22T15:30"))
        with open(os.path.join(self.tmp, "uso", SIMAN, "2026-10.jsonl"), "a", encoding="utf-8") as fh:
            fh.write('{"hora": "2026-10-22T15:00:00Z", "cpu_nucl')
        self.assertEqual(len(self.registros(SIMAN, "2026-10")), 48)


# ============================================================ cierre
class CierreDelMes(Base):

    def test_cierra_el_mes_anterior_con_total_y_desglose(self):
        self.llenar_mes(SIMAN, "2026-09")
        cerradas = fx.cerrar_meses(SIMAN, epoch("2026-10-01T00:30"))
        self.assertEqual(cerradas, ["2026-09"])
        with open(os.path.join(self.tmp, "facturas", SIMAN, "2026-09.json"), encoding="utf-8") as fh:
            f = json.load(fh)
        horas = 30 * 24
        self.assertEqual(f["estado"], "cerrada")
        self.assertEqual(f["horas_del_periodo"], horas)
        self.assertEqual(f["horas_registradas"], horas)
        self.assertEqual(f["horas_sin_datos"], 0)
        lineas = {l["concepto"]: l for l in f["lineas"]}
        # 720 h x 0.5 nucleos x 0.05 = 18.00 ; 720 x 2 GB x 0.01 = 14.40 ; 720 x 10 GB x 0.002 = 14.40
        self.assertEqual(lineas["CPU"]["importe"], "18.00")
        self.assertEqual(lineas["Memoria"]["importe"], "14.40")
        self.assertEqual(lineas["Disco"]["importe"], "14.40")
        self.assertEqual(f["total"], "46.80")
        self.assertEqual(f["tarifa"], fx.TARIFA_POR_DEFECTO, "la tarifa aplicada queda en la factura")

    def test_el_mes_en_curso_no_se_cierra(self):
        self.llenar_mes(SIMAN, "2026-10")
        self.assertEqual(fx.cerrar_meses(SIMAN, epoch("2026-10-31T23:59")), [])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "facturas", SIMAN, "2026-10.json")))

    def test_horas_sin_datos_quedan_en_la_factura(self):
        sin = {epoch("2026-09-10T%02d:00" % h) for h in range(5)}
        self.llenar_mes(SIMAN, "2026-09", sin=sin)
        fx.cerrar_meses(SIMAN, epoch("2026-10-01T01:00"))
        with open(os.path.join(self.tmp, "facturas", SIMAN, "2026-09.json"), encoding="utf-8") as fh:
            f = json.load(fh)
        self.assertEqual(f["horas_sin_datos"], 5)

    def test_una_factura_cerrada_no_cambia(self):
        self.llenar_mes(SIMAN, "2026-09")
        fx.cerrar_meses(SIMAN, epoch("2026-10-01T00:30"))
        ruta = os.path.join(self.tmp, "facturas", SIMAN, "2026-09.json")
        with open(ruta, "rb") as fh:
            antes = fh.read()
        # Cambian las tarifas, se pierden los registros y se vuelve a correr el cierre.
        self.tarifas(version="2026-11", vigente_desde="2026-11-01", cpu_nucleo_hora="9.99")
        os.remove(os.path.join(self.tmp, "uso", SIMAN, "2026-09.jsonl"))
        self.llenar_mes(SIMAN, "2026-09", sin={epoch("2026-09-01T00:00")})
        fx.cerrar_meses(SIMAN, epoch("2026-10-15T00:00"))
        fx.cerrar_meses(SIMAN, epoch("2026-12-01T00:00"))
        with open(ruta, "rb") as fh:
            self.assertEqual(fh.read(), antes, "la factura cerrada se reescribio")

    def test_las_tarifas_nuevas_solo_al_periodo_abierto(self):
        self.llenar_mes(SIMAN, "2026-09")
        fx.cerrar_meses(SIMAN, epoch("2026-10-01T00:30"))
        self.tarifas(version="2026-10b", vigente_desde="2026-10-15", cpu_nucleo_hora="0.10")
        fx.registrar_uso(SIMAN, epoch("2026-10-22T15:30"))
        est = cf.estimacion(SIMAN, epoch("2026-10-22T15:30"))
        self.assertEqual(est["tarifa"]["version"], "2026-10b")
        self.assertEqual({l["concepto"]: l for l in est["lineas"]}["CPU"]["precio_unitario"], "0.10")
        with open(os.path.join(self.tmp, "facturas", SIMAN, "2026-09.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["tarifa"]["cpu_nucleo_hora"], "0.05")

    def test_tarifas_invalidas_usan_las_de_por_defecto(self):
        self.tarifas(cpu_nucleo_hora="-1")
        self.assertEqual(fx.leer_tarifa(), fx.TARIFA_POR_DEFECTO)


# ============================================================ pantalla del cliente
class PantallaCliente(Base):

    def perfil(self, ns=SIMAN):
        return {"namespace": ns, "base": "/proyectos/tienda-siman", "plan": {}}

    def preparar(self):
        self.llenar_mes(SIMAN, "2026-09")
        self.llenar_mes(SELECTOS, "2026-09")
        fx.cerrar_meses(SIMAN, epoch("2026-10-01T00:30"))
        fx.cerrar_meses(SELECTOS, epoch("2026-10-01T00:30"))

    def test_lista_y_estimacion(self):
        self.preparar()
        fx.registrar_uso(SIMAN, epoch("2026-10-22T15:30"))
        html = cf.vista_facturacion(self.perfil(), {}, epoch("2026-10-22T15:30"))
        self.assertIn("Estimación", html)
        self.assertIn("/proyectos/tienda-siman/facturacion/2026-09", html)
        self.assertIn("46.80 USD", html)

    def test_estado_vacio(self):
        html = cf.vista_facturacion(self.perfil(), {}, epoch("2026-10-22T15:30"))
        self.assertIn("Todavía no hay registros de uso", html)
        self.assertIn("Aún no hay facturas cerradas", html)

    def test_detalle_con_tarifa_aplicada(self):
        self.preparar()
        html = cf.vista_factura(self.perfil(), "2026-09")
        self.assertIn("versión predeterminada", html)
        self.assertIn("Descargar CSV", html)

    def test_no_ve_facturas_de_otro_inquilino(self):
        self.preparar()
        os.makedirs(os.path.join(self.tmp, "facturas", SIMAN, "2026-08"), exist_ok=True)
        for periodo in ("../super-selectos/2026-09", "..\\super-selectos\\2026-09", "2026-9", "2026-09/",
                        "2026-09.json", "", None, "2026-08/../../super-selectos/2026-09"):
            self.assertIsNone(cf.vista_factura(self.perfil(), periodo), periodo)
        # El namespace del perfil manda: un perfil sin namespace valido no lee nada.
        for ns in ("../super-selectos", "super-selectos/..", "", 'a"}or{'):
            html = cf.vista_factura(self.perfil(ns), "2026-09")
            self.assertTrue(html is None or "aviso-error" in html)
        html = cf.vista_facturacion(self.perfil("../" + SELECTOS), {})
        self.assertIn("aviso-error", html)

    def test_la_factura_de_otro_inquilino_copiada_no_se_muestra(self):
        self.preparar()
        with open(os.path.join(self.tmp, "facturas", SELECTOS, "2026-09.json"), encoding="utf-8") as fh:
            ajena = json.load(fh)
        # Copiada tal cual con otro nombre: no coincide el periodo, se muestra como dañada.
        with open(os.path.join(self.tmp, "facturas", SIMAN, "2026-07.json"), "w", encoding="utf-8") as fh:
            json.dump(ajena, fh)
        html = cf.vista_factura(self.perfil(), "2026-07")
        self.assertIn("aviso-error", html)
        self.assertNotIn("46.80", html)
        # Con el periodo ajustado: es de otro inquilino y no existe para este.
        ajena["periodo"] = "2026-06"
        with open(os.path.join(self.tmp, "facturas", SIMAN, "2026-06.json"), "w", encoding="utf-8") as fh:
            json.dump(ajena, fh)
        self.assertIsNone(cf.vista_factura(self.perfil(), "2026-06"))

    def test_la_pantalla_no_consulta_prometheus(self):
        self.preparar()
        self.prom.consultas.clear()
        cf.vista_facturacion(self.perfil(), {}, epoch("2026-10-22T15:30"))
        cf.vista_factura(self.perfil(), "2026-09")
        self.assertEqual(self.prom.consultas, [])

    def test_sin_guion_largo(self):
        self.preparar()
        for html in (cf.vista_facturacion(self.perfil(), {}), cf.vista_factura(self.perfil(), "2026-09"),
                     cf.CSS, cf.JS):
            self.assertNotIn("—", html)


# ============================================================ pantalla del administrador
class PantallaAdmin(Base):
    INQUILINOS = [{"usuario": "a", "nombre": "Super Selectos", "namespace": SELECTOS, "plan": {}},
                  {"usuario": "b", "nombre": "Almacenes Siman", "namespace": SIMAN, "plan": {}}]

    def setUp(self):
        super().setUp()
        self.vivo = []
        self.vivo_caido = False
        self.consultar_admin = ca.consultar

        def consultar(ruta, parametros):
            self.vivo.append(parametros["query"])
            if self.vivo_caido:
                raise OSError("caido")
            q = parametros["query"]
            v = "4" if "allocatable" in q and "cpu" in q else str(8 * 2 ** 30) if "allocatable" in q else \
                "0.5" if "cpu" in q else str(2 ** 30)
            return {"status": "success", "data": {"result": [{"metric": {}, "value": [0, v]}]}}
        ca.consultar = consultar

    def tearDown(self):
        ca.consultar = self.consultar_admin
        super().tearDown()

    def test_totales_capacidad_y_facturas(self):
        self.llenar_mes(SIMAN, "2026-09")
        fx.cerrar_meses(SIMAN, epoch("2026-10-01T00:30"))
        html = ca.vista_admin(self.INQUILINOS, {}, epoch("2026-10-22T15:30"))
        self.assertIn("46.80 USD", html)
        self.assertIn("/admin/facturas/almacenes-siman/2026-09", html)
        self.assertIn("Todos los inquilinos", html)
        self.assertIn("12.5 %", html, "0.5 de 4 nucleos")
        self.assertNotIn("<form", html, "la vista del administrador es de solo lectura")

    def test_las_consultas_solo_usan_namespaces_de_la_lista(self):
        lista = self.INQUILINOS + [{"usuario": "x", "nombre": "X", "namespace": 'kube-system"}or{x="', "plan": {}},
                                   {"usuario": "y", "nombre": "Y", "namespace": "../otro", "plan": {}}]
        ca.vista_admin(lista, {})
        for q in self.vivo:
            if "namespace=" in q:
                self.assertTrue('namespace="%s"' % SELECTOS in q or 'namespace="%s"' % SIMAN in q, q)
            self.assertNotIn("kube-system", q)

    def test_prometheus_caido_sin_numeros_inventados(self):
        self.vivo_caido = True
        html = ca.vista_admin(self.INQUILINOS, {})
        self.assertIn("Prometheus no responde", html)
        self.assertNotIn("núcleos", html)

    def test_detalle_rechaza_inquilino_o_periodo_manipulado(self):
        self.llenar_mes(SIMAN, "2026-09")
        fx.cerrar_meses(SIMAN, epoch("2026-10-01T00:30"))
        self.assertIsNotNone(ca.vista_admin_factura(self.INQUILINOS[1], "2026-09"))
        for inq in ({"namespace": "../almacenes-siman"}, {"namespace": "kube-system/.."}, None, "almacenes-siman"):
            self.assertIsNone(ca.vista_admin_factura(inq, "2026-09"), inq)
        for periodo in ("../2026-09", "2026-9", "2026-09.json", None):
            self.assertIsNone(ca.vista_admin_factura(self.INQUILINOS[1], periodo), periodo)

    def test_sin_guion_largo(self):
        self.assertNotIn("—", ca.vista_admin(self.INQUILINOS, {}) + ca.CSS + ca.JS)


if __name__ == "__main__":
    unittest.main()
