"""
Pruebas de la comprobacion de salud en el panel: los campos de General, el
bloque salud del values.yaml, la tarjeta Salud del Resumen y la marca
"Activo" del historial.

    python -m unittest tests.test_salud_panel -v
"""

import http.client
import json
import os
import re
import shutil
import tempfile
import threading
import types
import unittest
from urllib.parse import urlencode

from tests.test_seguridad import cargar, values

PLAN = {"maxReplicas": 3, "maxRpm": 300, "maxConexiones": 10}
BASE = "/proyectos/siman"


class SaludPanel(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="paas-salud-")
        os.environ["PAAS_BASE"] = cls.tmp
        cls.p = cargar("panel")
        cls.p.REGISTRO = os.path.join(cls.tmp, "clientes.json")
        cls.p.REGISTRO_DOMINIOS = os.path.join(cls.tmp, "admin", "dominios.json")
        cls.p.DOMINIO_BASE = "paas.local"
        cls.carpeta = os.path.join(cls.tmp, "almacenes-siman")
        os.makedirs(cls.carpeta)
        cls.values = os.path.join(cls.carpeta, "values.yaml")
        sal, h = cls.p.hashear("clave-de-prueba")
        cls.p.guardar_registro({"b": {"nombre": "B", "namespace": "almacenes-siman", "sal": sal, "hash": h,
                                      "archivo": cls.values, "plan": dict(PLAN)}})
        cls.pods = [{"nombre": "siman-1", "listo": True}, {"nombre": "siman-2", "listo": True},
                    {"nombre": "siman-3", "listo": False}]
        cls.p.consola_registros = types.SimpleNamespace(
            pods=lambda perfil, d: (list(cls.pods), None), CSS="", JS="")
        cls.p.Manejador.log_message = lambda *a, **k: None
        cls.srv = cls.p.ThreadingHTTPServer(("127.0.0.1", 0), cls.p.Manejador)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.puerto = cls.srv.server_address[1]
        _, cab, _ = cls._pedir("POST", "/acceder", {"usuario": "b", "contrasena": "clave-de-prueba"})
        cls.cookie = cab["Set-Cookie"].split(";")[0]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def _pedir(cls, metodo, ruta, campos=None, cookie=None):
        c = http.client.HTTPConnection("127.0.0.1", cls.puerto, timeout=10)
        cab = {"Content-Type": "application/x-www-form-urlencoded"}
        if cookie:
            cab["Cookie"] = cookie
        c.request(metodo, ruta, urlencode(campos or {}, doseq=True) if metodo == "POST" else None, cab)
        r = c.getresponse()
        return r.status, dict(r.getheaders()), r.read().decode("utf-8", "replace")

    def setUp(self):
        with open(self.values, "w", encoding="utf-8") as fh:
            fh.write(values(app="siman"))
        with open(os.path.join(self.carpeta, "historial.json"), "w", encoding="utf-8") as fh:
            json.dump([], fh)

    def _csrf(self):
        return self.p._sesiones[self.cookie.split("=", 1)[1]]["csrf"]

    def _general(self, **extra):
        campos = {"csrf": self._csrf(), "seccion_escalado": "1", "appName": "siman",
                  "containerPort": "8000", "replicaCount": "1", "minReplicas": "1",
                  "maxReplicas": "2", "targetCPU": "70", "autoscaling": "on"}
        campos.update(extra)
        return self._pedir("POST", "/guardar/despliegue", campos, self.cookie)

    def _leer(self):
        with open(self.values, encoding="utf-8") as fh:
            return fh.read()

    # ------------------------------------------------------------ General
    def test_guardar_ruta_y_puerto(self):
        estado, _, _ = self._general(saludRuta="/salud", saludPuerto="9000")
        self.assertEqual(estado, 303)
        texto = self._leer()
        self.assertIn('salud:\n  ruta: "/salud"\n  puerto: 9000', texto)
        d = self.p.leer_valores(self.values)
        self.assertEqual((d["saludRuta"], d["saludPuerto"]), ("/salud", 9000))

    def test_puerto_vacio_usa_el_de_la_aplicacion(self):
        self._general(saludRuta="/", saludPuerto="")
        self.assertIn('salud:\n  ruta: "/"\n  puerto: 0', self._leer())

    def test_rechaza_ruta_y_puerto_invalidos(self):
        for campo, valor in (("saludRuta", "sin-barra"), ("saludRuta", "/a b"), ("saludRuta", "/<x>"),
                             ("saludRuta", '/"x'), ("saludPuerto", "70000"), ("saludPuerto", "-1"),
                             ("saludPuerto", "abc")):
            extra = {"saludRuta": "/", "saludPuerto": ""}
            extra[campo] = valor
            estado, _, html = self._general(**extra)
            self.assertEqual(estado, 200, "%s=%r se acepto" % (campo, valor))
            self.assertIn("comprobacion", html.lower())
            self.assertNotIn("salud:", self._leer(), "%s=%r llego al archivo" % (campo, valor))

    def test_la_pantalla_general_muestra_los_campos(self):
        _, _, html = self._pedir("GET", BASE + "/ajustes", cookie=self.cookie)
        self.assertIn('name="saludRuta"', html)
        self.assertIn('name="saludPuerto"', html)
        self.assertIn("disponibilidad", html)
        self.assertIn("vitalidad", html)

    # ------------------------------------------------------------ values.yaml
    def test_sin_bloque_salud_usa_los_valores_por_defecto(self):
        d = self.p.leer_valores(self.values)
        self.assertEqual((d["saludRuta"], d["saludPuerto"]), ("/", 0))

    def test_el_editor_yaml_valida_la_ruta(self):
        mal = values(app="siman").replace("containerPort: 80",
                                          'containerPort: 80\n\nsalud:\n  ruta: "sin-barra"\n  puerto: 0')
        d, errores = self.p.validar_yaml_crudo(mal, PLAN)
        self.assertIsNone(d)
        self.assertTrue(any("comprobacion" in x for x in errores), errores)
        bien = mal.replace('"sin-barra"', '"/salud"')
        d, errores = self.p.validar_yaml_crudo(bien, PLAN)
        self.assertFalse(errores)
        self.assertEqual(d["saludRuta"], "/salud")

    # ------------------------------------------------------------ Resumen
    def test_tarjeta_de_salud(self):
        _, _, html = self._pedir("GET", BASE, cookie=self.cookie)
        self.assertIn("2 de 3 réplicas responden", html)
        self.assertIn("Degradado", html)

    def test_tarjeta_sin_replicas_y_con_error(self):
        original = self.p.consola_registros
        try:
            self.p.consola_registros = types.SimpleNamespace(pods=lambda p, d: ([], None), CSS="", JS="")
            _, _, html = self._pedir("GET", BASE, cookie=self.cookie)
            self.assertIn("Sin réplicas en ejecución", html)
            self.p.consola_registros = types.SimpleNamespace(pods=lambda p, d: (None, "caido"), CSS="", JS="")
            _, _, html = self._pedir("GET", BASE, cookie=self.cookie)
            self.assertIn("No se pudo consultar el estado", html)
        finally:
            self.p.consola_registros = original

    # ------------------------------------------------------------ Despliegues
    def test_un_despliegue_fallido_nunca_es_el_activo(self):
        historial = [
            {"id": "20261022120000000003", "inicio": "2026-10-22T12:03:00", "estado": "error",
             "mensaje": "Sonda fallida", "motivo": "Los pods nunca pasaron la comprobacion de salud."},
            {"id": "20261022120000000002", "inicio": "2026-10-22T12:02:00", "estado": "ok", "revision": "2",
             "mensaje": "Version buena"},
            {"id": "20261022120000000001", "inicio": "2026-10-22T12:01:00", "estado": "ok", "revision": "1",
             "mensaje": "Primera"},
        ]
        with open(os.path.join(self.carpeta, "historial.json"), "w", encoding="utf-8") as fh:
            json.dump(historial, fh)
        _, _, html = self._pedir("GET", BASE + "/despliegues", cookie=self.cookie)
        filas = re.findall(r'<div class="desp">.*?</div></div>', html, re.S)
        por_id = {ident: next(f for f in filas if ident in f) for ident in
                  ("20261022120000000003", "20261022120000000002", "20261022120000000001")}
        self.assertNotIn("Activo", por_id["20261022120000000003"])
        self.assertIn("Falló", por_id["20261022120000000003"])
        self.assertIn("Activo", por_id["20261022120000000002"])
        self.assertNotIn("Activo", por_id["20261022120000000001"])


    # ------------------------------------------------------------ acceso
    def test_pagina_de_acceso(self):
        estado, _, html = self._pedir("GET", "/entrar")
        self.assertEqual(estado, 200)
        self.assertNotIn("scrypt", html)
        self.assertNotIn("Cada cliente accede", html)
        self.assertNotIn("—", html)
        self.assertIn('action="/acceder"', html)
        self.assertIn('name="usuario"', html)
        self.assertIn('name="contrasena"', html)
        self.assertIn('href="/"', html, "falta Volver al inicio")
        self.assertIn('src="/estatico/laboratorio.jpg" alt="" aria-hidden="true"', html,
                      "la foto del acceso es decorativa")

    def test_el_error_de_acceso_va_en_un_aviso(self):
        estado, _, html = self._pedir("POST", "/acceder", {"usuario": "b", "contrasena": "mala"})
        self.assertIn('role="alert"', html)
        self.assertLess(html.index('role="alert"'), html.index('action="/acceder"'),
                        "el aviso debe ir arriba del formulario")


if __name__ == "__main__":
    unittest.main()
