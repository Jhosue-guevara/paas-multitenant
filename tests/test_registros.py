"""
Pruebas de los registros en vivo: el servicio con permisos (registros.py) y
la pantalla del panel (consola_registros.py).

Comprueban que un cliente no pueda leer registros de otro inquilino ni del
sistema, aunque manipule la peticion.

    python -m unittest tests.test_registros -v
"""

import io
import json
import types
import unittest

from tests.test_seguridad import cargar

NS = "almacenes-siman"
APP = "tienda-siman"
AJENO = "super-selectos"

PODS = {
    NS: [("tienda-siman-6d9f7c-abcde", APP, True), ("tienda-siman-6d9f7c-fghij", APP, True),
         ("postgres-0", "postgres", True)],
    AJENO: [("tienda-selectos-77c-xyz12", "tienda-selectos", True)],
    "kube-system": [("coredns-5d78c9869d-abcde", "coredns", True)],
}


def linea_ingress(upstream, ruta="/", codigo=200):
    return ('2026-10-22T21:00:00.000Z 10.244.0.1 - - [22/Oct/2026:21:00:00 +0000] "GET %s HTTP/1.1" %d 612 '
            '"-" "Mozilla/5.0" 431 0.002 [%s] [] 10.244.1.5:80 612 0.002 %d abc123'
            % (ruta, codigo, upstream, codigo))


INGRESS = [
    linea_ingress("almacenes-siman-tienda-siman-80", "/propia-1"),
    linea_ingress("super-selectos-tienda-selectos-80", "/ajena"),
    # La ruta la escribe cualquier visitante: no debe valer como upstream.
    linea_ingress("super-selectos-tienda-selectos-80", "/[almacenes-siman-tienda-siman-80]"),
    linea_ingress("almacenes-siman-tienda-siman-80-extra", "/otro-servicio"),
    "2026/10/22 21:00:01 [error] 33#33: upstream timed out, upstream: \"http://10.0.0.9\" [almacenes-siman-tienda-siman-80]",
    linea_ingress("almacenes-siman-tienda-siman-80", "/propia-2", 500),
]


def resultado(codigo=0, salida=""):
    return types.SimpleNamespace(returncode=codigo, stdout=salida, stderr="")


class ServicioDeRegistros(unittest.TestCase):

    def setUp(self):
        self.r = cargar("registros")
        self.r.INQUILINOS = {NS, AJENO}
        self.llamadas = []

    def ejecutar(self, cmd, **kw):
        self.llamadas.append(list(cmd))
        ns = cmd[cmd.index("--namespace") + 1]
        if cmd[1:3] == ["get", "pods"]:
            app = cmd[cmd.index("--selector") + 1].split("=", 1)[1]
            items = [{"metadata": {"name": n, "namespace": ns},
                      "status": {"phase": "Running", "containerStatuses": [{"ready": listo, "restartCount": 0}]}}
                     for n, a, listo in PODS.get(ns, []) if a == app]
            return resultado(salida=json.dumps({"items": items}))
        if cmd[1] == "logs" and ns == self.r.INGRESS_NS:
            return resultado(salida="\n".join(INGRESS) + "\n")
        if cmd[1] == "logs":
            return resultado(salida="linea del pod %s\n" % cmd[4])
        raise AssertionError("comando inesperado %r" % cmd)

    def pedir(self, peticion, popen=None):
        salida = []
        self.r.atender(peticion, salida.append, ejecutar=self.ejecutar, popen=popen)
        cabecera = json.loads(salida[0])
        return cabecera, [json.loads(x) for x in salida[1:]]

    def logs_llamados(self):
        return [c for c in self.llamadas if c[1] == "logs"]

    # -------------------------------------------------- aislamiento
    def test_no_lee_otro_namespace_ni_el_del_sistema(self):
        for ns in ("kube-system", "ingress-nginx", "default", "", None, ["almacenes-siman"]):
            cab, _ = self.pedir({"op": "registros", "namespace": ns, "app": "coredns",
                                 "pod": "coredns-5d78c9869d-abcde", "lineas": 10})
            self.assertFalse(cab["ok"], ns)
        self.assertFalse(self.llamadas, "se consulto el cluster con un namespace no permitido")

    def test_pod_de_otro_inquilino_aunque_el_nombre_sea_valido(self):
        cab, lineas = self.pedir({"op": "registros", "namespace": NS, "app": APP,
                                  "pod": "tienda-selectos-77c-xyz12", "lineas": 10})
        self.assertFalse(cab["ok"])
        self.assertIn("no pertenece", cab["error"])
        self.assertFalse(self.logs_llamados(), "se leyeron registros de un pod ajeno")

    def test_pod_de_otra_aplicacion_del_mismo_namespace(self):
        cab, _ = self.pedir({"op": "registros", "namespace": NS, "app": APP, "pod": "postgres-0", "lineas": 10})
        self.assertFalse(cab["ok"])
        self.assertFalse(self.logs_llamados())

    def test_pod_propio(self):
        cab, lineas = self.pedir({"op": "registros", "namespace": NS, "app": APP,
                                  "pod": "tienda-siman-6d9f7c-abcde", "lineas": 10})
        self.assertTrue(cab["ok"])
        self.assertEqual(lineas, ["linea del pod tienda-siman-6d9f7c-abcde"])
        cmd = self.logs_llamados()[0]
        self.assertEqual(cmd[cmd.index("--namespace") + 1], NS)

    def test_nombres_y_opciones_no_validos(self):
        for p in ({"op": "exec", "namespace": NS, "app": APP},
                  {"op": "registros", "namespace": NS, "app": APP, "pod": "--all-namespaces", "lineas": 10},
                  {"op": "registros", "namespace": NS, "app": APP, "pod": "a/../b", "lineas": 10},
                  {"op": "pods", "namespace": NS, "app": "app=x,tier!=y"},
                  {"op": "pods", "namespace": NS, "app": "-l"}):
            cab, _ = self.pedir(p)
            self.assertFalse(cab["ok"], p)
        self.assertFalse(self.llamadas)

    def test_topes_de_lineas(self):
        base = {"op": "registros", "namespace": NS, "app": APP, "pod": "tienda-siman-6d9f7c-abcde"}
        for lineas in (-1, 2001, True, "50", 1.5, None):
            cab, _ = self.pedir(dict(base, lineas=lineas))
            self.assertFalse(cab["ok"], lineas)
        cab, _ = self.pedir(dict(base, lineas=2000))
        self.assertTrue(cab["ok"])

    # -------------------------------------------------- Ingress
    def test_servidor_solo_deja_pasar_su_upstream(self):
        cab, lineas = self.pedir({"op": "ingress", "namespace": NS, "app": APP, "lineas": 100})
        self.assertTrue(cab["ok"], cab)
        self.assertEqual(len(lineas), 2, lineas)
        self.assertTrue(all("/propia-" in x for x in lineas), lineas)
        cmd = self.logs_llamados()[0]
        self.assertEqual(cmd[cmd.index("--namespace") + 1], self.r.INGRESS_NS)

    def test_servidor_pide_mas_y_devuelve_n(self):
        cab, lineas = self.pedir({"op": "ingress", "namespace": NS, "app": APP, "lineas": 1})
        self.assertEqual(lineas, [INGRESS[-1]], "deben quedar las ultimas N lineas propias")
        cmd = self.logs_llamados()[0]
        self.assertEqual(cmd[cmd.index("--tail") + 1], "20")
        self.pedir({"op": "ingress", "namespace": NS, "app": APP, "lineas": 2000})
        cmd = self.logs_llamados()[-1]
        self.assertEqual(cmd[cmd.index("--tail") + 1], str(self.r.MAX_LECTURA_INGRESS))

    def test_servidor_con_namespace_que_es_prefijo_de_otro(self):
        """'almacenes' + 'siman-tienda-siman' y 'almacenes-siman' + 'tienda-siman' dan el mismo upstream."""
        self.r.INQUILINOS = {NS, "almacenes"}
        for ns, app in ((NS, APP), ("almacenes", "siman-tienda-siman")):
            cab, lineas = self.pedir({"op": "ingress", "namespace": ns, "app": app, "lineas": 100})
            self.assertFalse(cab["ok"], (ns, app))
            self.assertFalse(lineas)
        self.assertFalse(self.llamadas, "no se puede saber de quien es cada linea: no se debe leer nada")

    def test_servidor_en_vivo_filtra_y_corta_kubectl(self):
        proceso = types.SimpleNamespace(stdout=io.StringIO("\n".join(INGRESS) + "\n"), muerto=False)
        proceso.kill = lambda: setattr(proceso, "muerto", True)
        proceso.wait = lambda: 0
        cmds = []

        def popen(cmd, **kw):
            cmds.append(cmd)
            return proceso
        cab, lineas = self.pedir({"op": "ingress", "namespace": NS, "app": APP, "lineas": 0, "seguir": True},
                                 popen=popen)
        self.assertTrue(cab["ok"])
        self.assertEqual(len(lineas), 2)
        self.assertIn("--follow", cmds[0])
        self.assertTrue(proceso.muerto)


# ============================================================ pantalla del panel
class PantallaDeRegistros(unittest.TestCase):

    def setUp(self):
        self.c = cargar("consola_registros")
        self.c._flujos.clear()
        self.peticiones = []
        self.perfil = {"namespace": NS, "base": "/proyectos/tienda-siman", "csrf": "x"}
        self.d = {"appName": APP}
        self.lineas_pod = ['10.0.0.1 - - "GET / HTTP/1.1" 200 12 "-" "curl"',
                           '<script>alert(1)</script> "GET /x HTTP/1.1" 404 0']
        self.c.conectar = self.conectar

    def conectar(self, peticion):
        self.peticiones.append(dict(peticion))

        def gen():
            if peticion["op"] == "pods":
                yield json.dumps({"ok": True, "pods": [
                    {"nombre": "tienda-siman-6d9f7c-abcde", "fase": "Running", "listo": True},
                    {"nombre": "tienda-siman-6d9f7c-fghij", "fase": "Pending", "listo": False}]})
                return
            yield json.dumps({"ok": True})
            if peticion.get("seguir"):
                yield None
            for x in self.lineas_pod:
                yield json.dumps(x)
        return gen()

    def test_el_namespace_sale_de_la_sesion(self):
        consulta = {"namespace": [AJENO], "app": ["tienda-selectos"], "pod": ["tienda-selectos-77c-xyz12"]}
        for fuente in ("terminal", "servidor"):
            self.c.vista_registros(self.perfil, self.d, dict(consulta, fuente=[fuente]))
        manejador = Manejador()
        self.c.servir_flujo(manejador, self.perfil, self.d, consulta)
        self.assertTrue(self.peticiones)
        for p in self.peticiones:
            self.assertEqual(p["namespace"], NS, p)
            self.assertEqual(p["app"], APP, p)

    def test_un_pod_ajeno_en_la_url_no_se_usa_en_la_vista(self):
        self.c.vista_registros(self.perfil, self.d, {"pod": ["tienda-selectos-77c-xyz12"]})
        pedidos = [p for p in self.peticiones if p["op"] == "registros"]
        self.assertEqual(pedidos[0]["pod"], "tienda-siman-6d9f7c-abcde")

    def test_escapa_el_html_y_resalta_el_codigo(self):
        html = self.c.vista_registros(self.perfil, self.d, {})
        self.assertNotIn("<script>alert", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertIn('<b class="reg-c ok">200</b>', html)
        self.assertIn('<b class="reg-c c4">404</b>', html)
        self.assertIn('data-flujo="/proyectos/tienda-siman/registros/flujo?fuente=terminal&amp;pod=', html)

    def test_flujo_sse(self):
        m = Manejador()
        self.c.servir_flujo(m, self.perfil, self.d, {"pod": ["tienda-siman-6d9f7c-abcde"]})
        texto = m.texto()
        self.assertEqual(m.cabeceras["Content-Type"], "text/event-stream; charset=utf-8")
        self.assertEqual(m.cabeceras["X-Accel-Buffering"], "no")
        self.assertIn(": ping", texto)
        self.assertIn("data: " + json.dumps(self.lineas_pod[1], ensure_ascii=False), texto)
        self.assertIn("event: fin", texto)
        p = self.peticiones[-1]
        self.assertEqual((p["seguir"], p["lineas"]), (True, 0))
        self.assertEqual(self.c._flujos[NS], 0, "el cupo debe liberarse al terminar")

    def test_tope_de_dos_flujos_por_namespace(self):
        self.c._flujos[NS] = 2
        m = Manejador()
        self.c.servir_flujo(m, self.perfil, self.d, {})
        self.assertIn("event: error", m.texto())
        self.assertFalse(self.peticiones, "no debe abrir un tercer seguimiento")
        self.assertEqual(self.c._flujos[NS], 2)
        # Otro inquilino no comparte el cupo.
        otro = dict(self.perfil, namespace=AJENO)
        self.c.servir_flujo(Manejador(), otro, {"appName": "tienda-selectos"}, {})
        self.assertEqual(self.peticiones[-1]["namespace"], AJENO)

    def test_el_navegador_se_va(self):
        cerrado = []

        def conectar(peticion):
            def gen():
                try:
                    yield json.dumps({"ok": True})
                    while True:
                        yield json.dumps("linea")
                finally:
                    cerrado.append(True)
            return gen()
        self.c.conectar = conectar
        m = Manejador(romper_tras=3)
        self.c.servir_flujo(m, self.perfil, self.d, {})
        self.assertTrue(cerrado, "debe cerrar la conexion con el servicio para que corte kubectl")
        self.assertEqual(self.c._flujos[NS], 0)

    def test_servicio_no_disponible(self):
        c = cargar("consola_registros")
        c.SOCKET = "/no/existe/registros.sock"
        html = c.vista_registros(self.perfil, self.d, {})
        self.assertIn('reg-estado error', html)
        self.assertNotIn("data-flujo", html, "sin servicio no se abre el seguimiento")

    def test_sin_pods(self):
        def conectar(peticion):
            return iter([json.dumps({"ok": True, "pods": []})])
        self.c.conectar = conectar
        html = self.c.vista_registros(self.perfil, self.d, {})
        self.assertIn("no tiene pods en ejecución", html)

    def test_error_del_servicio_se_muestra(self):
        def conectar(peticion):
            if peticion["op"] == "pods":
                return iter([json.dumps({"ok": True, "pods": [{"nombre": "tienda-siman-1", "listo": True}]})])
            return iter([json.dumps({"ok": False, "error": "el pod no pertenece a esta aplicacion"})])
        self.c.conectar = conectar
        html = self.c.vista_registros(self.perfil, self.d, {})
        self.assertIn("Ese pod no pertenece a su aplicación.", html)


class Manejador:
    """Lo minimo de BaseHTTPRequestHandler que usa servir_flujo."""

    def __init__(self, romper_tras=None):
        self.cabeceras, self.partes, self.romper_tras = {}, [], romper_tras
        manejador = self

        class Salida:
            def write(self, datos):
                if manejador.romper_tras is not None and len(manejador.partes) >= manejador.romper_tras:
                    raise BrokenPipeError()
                manejador.partes.append(datos)

            def flush(self):
                pass
        self.wfile = Salida()

    def send_response(self, codigo):
        self.codigo = codigo

    def send_header(self, k, v):
        self.cabeceras[k] = v

    def end_headers(self):
        pass

    def texto(self):
        return b"".join(self.partes).decode("utf-8")


if __name__ == "__main__":
    unittest.main()
