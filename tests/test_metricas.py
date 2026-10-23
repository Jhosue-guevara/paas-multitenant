"""
Pruebas de la monitorizacion del cliente (panel/consola_metricas.py).

Prometheus esta simulado: el gancho consultar se reemplaza por uno que anota
cada consulta. Lo que importa es que ninguna consulta salga del namespace de
la sesion.

    python -m unittest tests.test_metricas -v
"""

import re
import time
import unittest

from tests.test_seguridad import cargar

PERFIL = {"usuario": "b", "nombre": "B", "namespace": "almacenes-siman", "archivo": "",
          "plan": {"maxReplicas": 3, "maxRpm": 300, "maxConexiones": 10}, "csrf": "x",
          "base": "/proyectos/siman"}
D = {"appName": "siman", "conexiones": 5, "containerPort": 80}


def matriz(valores):
    ahora = int(time.time()) // 60 * 60
    return {"status": "success", "data": {"resultType": "matrix", "result": [
        {"metric": {}, "values": [[ahora - 60 * (len(valores) - 1 - i), str(v)]
                                  for i, v in enumerate(valores)]}]}}


def vector(muestras):
    return {"status": "success", "data": {"resultType": "vector", "result": [
        {"metric": m, "value": [time.time(), str(v)]} for m, v in muestras]}}


VACIO = {"status": "success", "data": {"resultType": "matrix", "result": []}}


class Prometheus:
    """Responde segun la consulta y anota cada una."""

    def __init__(self, caido=False, sin_datos=False):
        self.consultas, self.caido, self.sin_datos = [], caido, sin_datos

    def __call__(self, ruta, parametros):
        self.consultas.append(parametros.get("query", ""))
        if self.caido:
            raise OSError("conexion rechazada")
        q = parametros["query"]
        if self.sin_datos:
            return VACIO if ruta.endswith("query_range") else vector([])
        if "nginx_ingress_controller_requests" in q:
            return matriz([120, 150, 240])
        if "container_cpu_usage_seconds_total" in q:
            return matriz([0.1, 0.2, 0.25])
        if "container_memory_working_set_bytes" in q:
            return matriz([100 * 2 ** 20, 120 * 2 ** 20, 128 * 2 ** 20])
        if "kube_deployment_status_replicas_available" in q:
            return vector([({}, 2)])
        if "kube_resourcequota" in q:
            return vector([({"resource": "limits.cpu", "type": "used"}, 0.5),
                           ({"resource": "limits.cpu", "type": "hard"}, 2),
                           ({"resource": "limits.memory", "type": "used"}, 256 * 2 ** 20),
                           ({"resource": "limits.memory", "type": "hard"}, 1024 * 2 ** 20)])
        return VACIO


class Monitorizacion(unittest.TestCase):

    def setUp(self):
        self.m = cargar("consola_metricas")
        self.prom = Prometheus()
        self.m.consultar = self.prom

    def vista(self, perfil=None):
        return self.m.vista_monitorizacion(dict(perfil or PERFIL), D)

    def test_todas_las_consultas_son_del_namespace_de_la_sesion(self):
        self.vista()
        self.assertGreaterEqual(len(self.prom.consultas), 5)
        for q in self.prom.consultas:
            nombres = set(re.findall(r'namespace="([^"]*)"', q))
            self.assertEqual(nombres, {"almacenes-siman"}, q)
            self.assertNotIn("super-selectos", q)
            self.assertNotIn("=~\"almacenes", q, "el namespace no debe ir como expresion regular")

    def test_un_namespace_no_valido_no_consulta_nada(self):
        for ns in ('a"}or{', "super-selectos\"", "{}", "a b", "", "x" * 64, "Almacenes",
                   'almacenes-siman",namespace="super-selectos'):
            self.prom.consultas.clear()
            html = self.vista(dict(PERFIL, namespace=ns))
            self.assertEqual(self.prom.consultas, [], "consulto con el namespace %r" % ns)
            self.assertIn("aviso-error", html)

    def test_la_vista_no_recibe_nada_de_la_peticion(self):
        """La firma no admite parametros de la URL: no hay por donde inyectar PromQL."""
        import inspect
        self.assertEqual(list(inspect.signature(self.m.vista_monitorizacion).parameters), ["perfil", "d"])

    def test_prometheus_caido_muestra_el_error(self):
        self.m.consultar = Prometheus(caido=True)
        html = self.vista()
        self.assertIn("No se pudo consultar el servicio de métricas", html)
        self.assertNotIn("<svg", html)

    def test_sin_datos(self):
        self.m.consultar = Prometheus(sin_datos=True)
        html = self.vista()
        self.assertIn("Sin datos", html)
        self.assertIn("métricas del controlador", html, "debe explicar por que no hay peticiones")
        self.assertNotIn("<svg", html)
        self.assertNotIn("pet/min</div>", html, "no debe mostrar un valor de peticiones inventado")

    def test_graficos_y_valores_actuales(self):
        html = self.vista()
        self.assertEqual(html.count("<svg"), 3)
        self.assertIn("240 pet/min", html)
        self.assertIn("250 m", html)
        self.assertIn("128 MiB", html)
        self.assertIn("Ver datos", html)

    def test_las_barras_usan_los_topes_del_plan(self):
        html = self.vista()
        self.assertIn("2 de 3", html, "replicas disponibles frente a maxReplicas")
        self.assertIn("240 de 300", html, "peticiones frente a maxRpm")
        self.assertIn("límite 5 de 10 del plan", html, "conexiones frente a maxConexiones")
        self.assertIn("500 milinúcleos de 2.00 núcleos", html)
        self.assertIn("256 MiB de 1.00 GiB", html)

    def test_cerca_del_tope_se_dice_con_texto(self):
        perfil = dict(PERFIL, plan={"maxReplicas": 2, "maxRpm": 250, "maxConexiones": 10})
        html = self.vista(perfil)
        self.assertIn("en el tope", html)
        self.assertIn("cerca del tope", html)

    def test_sin_guion_largo(self):
        for prom in (Prometheus(), Prometheus(caido=True), Prometheus(sin_datos=True)):
            self.m.consultar = prom
            self.assertNotIn("—", self.vista())
        self.assertNotIn("—", self.m.CSS + self.m.JS)


if __name__ == "__main__":
    unittest.main()
