"""
Pruebas de los equipos: roles, invitaciones y el usuario en el historial.
Caja negra contra el panel real con dos proyectos: a (super-selectos) y
b (almacenes-siman), mas un administrador.

    python -m unittest tests.test_equipos -v
"""

import datetime
import json
import os
import re
import tempfile
import time
import unittest

from tests.test_panel_consola import Consola, PLAN
from tests.test_seguridad import WatcherBase, values


class Equipos(Consola):
    """Reutiliza el servidor de prueba de Consola, sin heredar sus pruebas."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.p.CARPETA_EQUIPOS = os.path.join(cls.tmp, "equipos")
        cls.cookie_a, _ = cls._entrar("a")

    def setUp(self):
        super().setUp()
        self.p._intentos.clear()          # el bloqueo por intentos es por IP y todas usan 127.0.0.1
        # Cada prueba arranca con los proyectos sin miembros invitados.
        reg = self.p.cargar_registro()
        for u in [u for u, c in reg.items() if isinstance(c, dict) and c.get("proyecto")]:
            reg.pop(u)
        self.p.guardar_registro(reg)
        for nombre in ("a.json", "b.json"):
            try:
                os.remove(os.path.join(self.p.CARPETA_EQUIPOS, nombre))
            except OSError:
                pass

    # ------------------------------------------------------------ ayudas
    def _invitar(self, rol, cookie=None, base=None):
        cookie = cookie or self.cookie_b
        base = base or self.base_b
        estado, _, html = self._pedir("POST", base + "/ajustes/miembros/invitar",
                                      {"csrf": self._csrf(cookie), "rol": rol}, cookie)
        self.assertEqual(estado, 200, html[:300])
        m = re.search(r"/invitacion/([A-Za-z0-9_-]{43})", html)
        self.assertIsNotNone(m, "no se mostro el enlace de invitacion")
        return m.group(1)

    def _miembro(self, rol, usuario):
        token = self._invitar(rol)
        estado, cab, html = self._pedir("POST", "/invitacion/" + token,
                                        {"usuario": usuario, "nombre": usuario.title(),
                                         "contrasena": "clave-de-prueba", "contrasena2": "clave-de-prueba"})
        self.assertEqual(estado, 303, html[:300])
        return cab["Set-Cookie"].split(";")[0]

    # ------------------------------------------------------------ aislamiento entre proyectos
    def test_un_miembro_de_b_no_ve_nada_de_a(self):
        cookie = self._miembro("propietario", "vale")
        for sub in ("", "/despliegues", "/registros", "/facturacion", "/ajustes/miembros",
                    "/despliegues/20261022110000000005"):
            estado, _, html = self._pedir("GET", self.base_a + sub, cookie=cookie)
            self.assertEqual(estado, 404, sub)
            self.assertNotIn("super-selectos", html)
        # su perfil resuelve el proyecto de b aunque la peticion diga otra cosa
        estado, _, html = self._pedir("GET", self.base_b + "?proyecto=a&namespace=super-selectos", cookie=cookie)
        self.assertEqual(estado, 200)
        self.assertIn("almacenes-siman", html)
        self.assertNotIn("super-selectos", html)

    def test_una_invitacion_de_a_no_da_acceso_a_b(self):
        token = self._invitar("desarrollador", self.cookie_a, self.base_a)
        _, cab, _ = self._pedir("POST", "/invitacion/" + token,
                                {"usuario": "tomas", "contrasena": "clave-de-prueba",
                                 "contrasena2": "clave-de-prueba", "proyecto": "b"})
        cookie = cab["Set-Cookie"].split(";")[0]
        self.assertEqual(self.p.cargar_registro()["tomas"]["proyecto"], "a")
        estado, _, _ = self._pedir("GET", self.base_b, cookie=cookie)
        self.assertEqual(estado, 404)
        estado, _, _ = self._pedir("POST", self.base_b + "/ajustes/miembros/invitar",
                                   {"csrf": self._csrf(cookie), "rol": "propietario"}, cookie)
        self.assertIn(estado, (403, 404))
        self.assertFalse(self.p.leer_equipo("b")["invitaciones"])

    # ------------------------------------------------------------ observador
    def test_el_observador_solo_consulta(self):
        cookie = self._miembro("observador", "olga")
        csrf = self._csrf(cookie)
        for sub in ("", "/despliegues", "/registros", "/ajustes", "/origen"):
            estado, _, _ = self._pedir("GET", self.base_b + sub, cookie=cookie)
            self.assertEqual(estado, 200, sub)
        for sub in ("/facturacion", "/ajustes/miembros", "/consola", "/consola/ws"):
            estado, _, _ = self._pedir("GET", self.base_b + sub, cookie=cookie)
            self.assertEqual(estado, 403, sub)
        carpeta = self.carpetas["b"]
        antes = open(os.path.join(carpeta, "values.yaml"), encoding="utf-8").read()
        posts = [
            ("/guardar/despliegue", {"seccion_escalado": "1", "appName": "siman", "containerPort": "80",
                                     "replicaCount": "1", "minReplicas": "1", "maxReplicas": "2",
                                     "targetCPU": "70", "autoscaling": "on"}),
            ("/guardar/variables", {"seccion_variables": "1", "envName": "X", "envValue": "1"}),
            ("/redesplegar", {}),
            (self.base_b + "/despliegues/20261022220000000003/revertir", {}),
            (self.base_b + "/bases", {"nombre": "datos", "motor": "postgresql", "prefijo": "DB"}),
            (self.base_b + "/bases/datos/eliminar", {"confirmar": "datos"}),
            (self.base_b + "/tareas", {"nombre": "x1", "cron": "0 3 * * *", "comando": "echo"}),
            (self.base_b + "/tareas/x1/ejecutar", {}),
            (self.base_b + "/previas/ajustes", {"activas": "on"}),
            (self.base_b + "/previas/3/eliminar", {}),
            (self.base_b + "/alertas/ajustes", {"webhook": "https://ejemplo.com/x"}),
            (self.base_b + "/alertas/prueba", {}),
            (self.base_b + "/origen/llave", {"repositorio": "https://github.com/a/b"}),
            (self.base_b + "/origen/llave/comprobar", {"repositorio": "https://github.com/a/b"}),
            (self.base_b + "/origen/dockerfile", {"dockerfile": "FROM nginx"}),
            (self.base_b + "/ajustes/miembros/invitar", {"rol": "propietario"}),
            (self.base_b + "/ajustes/miembros/b/rol", {"rol": "observador"}),
            (self.base_b + "/ajustes/miembros/olga/rol", {"rol": "propietario"}),
        ]
        for ruta, campos in posts:
            campos = dict(campos, csrf=csrf)
            estado, _, _ = self._pedir("POST", ruta, campos, cookie)
            self.assertEqual(estado, 403, ruta)
        self.assertEqual(open(os.path.join(carpeta, "values.yaml"), encoding="utf-8").read(), antes)
        for nombre in ("redesplegar", "revertir.json", "bases.json", "tareas.json", "alertas.json",
                       "previas.json", "llave-solicitud.json", "dockerfile-aprobado.json"):
            self.assertFalse(os.path.exists(os.path.join(carpeta, nombre)), nombre)
        self.assertEqual(self.p.membresia("olga")[1], "observador")
        estado, _, html = self._pedir("GET", self.base_b + "/despliegues", cookie=cookie)
        self.assertNotIn("Redesplegar proyecto</button>", html)
        self.assertNotIn("Revertir</a>", html)

    # ------------------------------------------------------------ desarrollador
    def test_el_desarrollador_despliega_pero_no_factura_ni_invita(self):
        cookie = self._miembro("desarrollador", "dani")
        for sub in ("/facturacion", "/facturacion/2026-09", "/ajustes/miembros"):
            estado, _, _ = self._pedir("GET", self.base_b + sub, cookie=cookie)
            self.assertEqual(estado, 403, sub)
        estado, _, html = self._pedir("GET", self.base_b, cookie=cookie)
        self.assertNotIn(self.base_b + "/facturacion", html, "el menu no debe ofrecer facturacion")
        estado, _, _ = self._pedir("POST", self.base_b + "/ajustes/miembros/invitar",
                                   {"csrf": self._csrf(cookie), "rol": "desarrollador"}, cookie)
        self.assertEqual(estado, 403)
        estado, cab, _ = self._pedir("POST", "/redesplegar", {"csrf": self._csrf(cookie)}, cookie)
        self.assertEqual(estado, 303)
        self.assertTrue(os.path.exists(os.path.join(self.carpetas["b"], "redesplegar")))
        with open(os.path.join(self.carpetas["b"], "actor.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["usuario"], "dani")

    # ------------------------------------------------------------ invitaciones
    def test_el_token_se_guarda_solo_como_hash(self):
        token = self._invitar("observador")
        texto = open(os.path.join(self.p.CARPETA_EQUIPOS, "b.json"), encoding="utf-8").read()
        self.assertNotIn(token, texto)
        self.assertIn(self.p._hash_token(token), texto)

    def test_invitacion_usada_o_caducada(self):
        token = self._invitar("observador")
        campos = {"usuario": "uno", "contrasena": "clave-de-prueba", "contrasena2": "clave-de-prueba"}
        self.assertEqual(self._pedir("POST", "/invitacion/" + token, campos)[0], 303)
        estado, _, _ = self._pedir("POST", "/invitacion/" + token, dict(campos, usuario="dos"))
        self.assertEqual(estado, 404, "la invitacion es de un solo uso")
        self.assertNotIn("dos", self.p.cargar_registro())
        token = self._invitar("observador")
        equipo = self.p.leer_equipo("b")
        for inv in equipo["invitaciones"].values():
            inv["caduca"] = time.time() - 1
        self.p.guardar_equipo("b", equipo)
        self.assertEqual(self._pedir("GET", "/invitacion/" + token)[0], 404)
        self.assertEqual(self._pedir("POST", "/invitacion/" + token, dict(campos, usuario="tres"))[0], 404)
        # Cada intento con un enlace invalido cuenta para el bloqueo por IP: tras
        # varios, la respuesta pasa a 429 en lugar de 404.
        for malo in ("x", "../b", "A" * 43):
            self.assertIn(self._pedir("GET", "/invitacion/" + malo)[0], (404, 429), malo)
        self.assertEqual(self._pedir("GET", "/invitacion/" + "B" * 43)[0], 429)

    def test_revocar_y_tope_de_invitaciones(self):
        token = self._invitar("observador")
        h = self.p._hash_token(token)
        estado, _, _ = self._pedir("POST", self.base_b + "/ajustes/miembros/invitaciones/%s/revocar" % h,
                                   {"csrf": self._csrf(self.cookie_b)}, self.cookie_b)
        self.assertEqual(estado, 303)
        self.assertEqual(self._pedir("GET", "/invitacion/" + token)[0], 404)
        for _ in range(self.p.MAX_INVITACIONES):
            self._invitar("observador")
        estado, _, html = self._pedir("POST", self.base_b + "/ajustes/miembros/invitar",
                                      {"csrf": self._csrf(self.cookie_b), "rol": "observador"}, self.cookie_b)
        self.assertEqual(estado, 400)
        self.assertIn("pendientes", html)

    # ------------------------------------------------------------ propietarios
    def test_no_se_queda_sin_propietario(self):
        csrf = self._csrf(self.cookie_b)
        estado, _, html = self._pedir("POST", self.base_b + "/ajustes/miembros/b/rol",
                                      {"csrf": csrf, "rol": "observador"}, self.cookie_b)
        self.assertEqual(estado, 400)
        self.assertIn("al menos un propietario", html)
        self.assertEqual(self.p.membresia("b")[1], "propietario")
        cookie = self._miembro("propietario", "pia")
        estado, _, _ = self._pedir("POST", self.base_b + "/ajustes/miembros/b/rol",
                                   {"csrf": csrf, "rol": "desarrollador"}, self.cookie_b)
        self.assertEqual(estado, 303)
        estado, _, html = self._pedir("POST", self.base_b + "/ajustes/miembros/pia/quitar",
                                      {"csrf": self._csrf(cookie), "confirmar": "pia"}, cookie)
        self.assertEqual(estado, 400, "pia es la unica propietaria ahora")
        estado, _, _ = self._pedir("POST", self.base_b + "/ajustes/miembros/b/rol",
                                   {"csrf": self._csrf(cookie), "rol": "propietario"}, cookie)
        self.assertEqual(estado, 303)

    def test_quitar_un_miembro_le_cierra_el_acceso(self):
        cookie = self._miembro("desarrollador", "quim")
        estado, _, _ = self._pedir("POST", self.base_b + "/ajustes/miembros/quim/quitar",
                                   {"csrf": self._csrf(self.cookie_b), "confirmar": "quim"}, self.cookie_b)
        self.assertEqual(estado, 303)
        self.assertNotIn("quim", self.p.cargar_registro())
        estado, _, html = self._pedir("GET", self.base_b, cookie=cookie)
        self.assertNotIn("almacenes-siman", html)

    # ------------------------------------------------------------ cuentas y administracion
    def test_las_cuentas_anteriores_siguen_entrando(self):
        self.assertEqual(self.p.membresia("a"), ("a", "propietario"))
        estado, _, html = self._pedir("GET", self.base_b + "/ajustes/miembros", cookie=self.cookie_b)
        self.assertEqual(estado, 200)
        self.assertIn("Miembros del proyecto", html)

    def test_el_administrador_no_es_miembro(self):
        self.assertIsNone(self.p.membresia("adm"))
        estado, _, _ = self._pedir("GET", self.base_b + "/ajustes/miembros", cookie=self.cookie_adm)
        self.assertEqual(estado, 403)
        estado, _, _ = self._pedir("POST", self.base_b + "/ajustes/miembros/invitar",
                                   {"csrf": self._csrf(self.cookie_adm), "rol": "propietario"}, self.cookie_adm)
        self.assertEqual(estado, 403)
        nombres = [x["namespace"] for x in self.p.inquilinos()]
        self.assertEqual(sorted(nombres), ["almacenes-siman", "super-selectos"])

    def test_sin_guion_largo(self):
        token = self._invitar("observador")
        for ruta, cookie in ((self.base_b + "/ajustes/miembros", self.cookie_b), ("/invitacion/" + token, None),
                             ("/invitacion/x", None)):
            _, _, html = self._pedir("GET", ruta, cookie=cookie)
            self.assertNotIn("—", html, ruta)

    def test_el_historial_muestra_quien(self):
        historial = os.path.join(self.carpetas["b"], "historial.json")
        datos = json.load(open(historial, encoding="utf-8"))
        datos[1]["usuario"] = "dani"
        json.dump(datos, open(historial, "w", encoding="utf-8"))
        try:
            _, _, html = self._pedir("GET", self.base_b + "/despliegues", cookie=self.cookie_b)
            self.assertIn("por dani", html)
        finally:
            datos[1].pop("usuario")
            json.dump(datos, open(historial, "w", encoding="utf-8"))


# Las pruebas de Consola se ejecutan en su propio modulo.
for _n in [n for n in dir(Consola) if n.startswith("test_")]:
    setattr(Equipos, _n, None)


class UsuarioEnElHistorial(WatcherBase):
    """El watcher anota en cada entrada quien hizo el cambio en el panel."""

    def _actor(self, carpeta, usuario, hace=0):
        fecha = (datetime.datetime.now() - datetime.timedelta(seconds=hace)).isoformat(timespec="seconds")
        with open(os.path.join(carpeta, "actor.json"), "w", encoding="utf-8") as fh:
            json.dump({"usuario": usuario, "accion": "/guardar/variables", "fecha": fecha}, fh)

    def _ultima(self, cliente):
        with open(os.path.join(self.w.RAIZ, cliente, "historial.json"), encoding="utf-8") as fh:
            return json.load(fh)[0]

    def test_cambio_y_redespliegue_llevan_el_usuario(self):
        ruta = self.cliente("almacenes-siman", values(app="siman"))
        carpeta = os.path.dirname(ruta)
        estado = {"almacenes-siman": {"huella": "otra"}}
        self._actor(carpeta, "dani")
        self.w.atender("almacenes-siman", self.w.CLIENTES["almacenes-siman"], estado)
        self.assertEqual(self._ultima("almacenes-siman").get("usuario"), "dani")
        open(os.path.join(carpeta, "redesplegar"), "w").close()
        self._actor(carpeta, "pia")
        self.w.atender("almacenes-siman", self.w.CLIENTES["almacenes-siman"], estado)
        self.assertEqual(self._ultima("almacenes-siman").get("usuario"), "pia")

    def test_actor_viejo_o_invalido_no_se_usa(self):
        ruta = self.cliente("almacenes-siman", values(app="siman"))
        carpeta = os.path.dirname(ruta)
        for usuario, hace in (("dani", 3 * 86400), ("<script>", 0), ("../x", 0)):
            self._actor(carpeta, usuario, hace)
            self.assertIsNone(self.w.actor_de(carpeta), usuario)


# Las clases importadas se ejecutan en su propio modulo.
del Consola, WatcherBase

if __name__ == "__main__":
    unittest.main()
