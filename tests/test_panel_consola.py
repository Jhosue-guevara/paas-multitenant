"""
Pruebas de caja negra de la consola: rutas, historial, reversion y la sesion
de administracion. Levantan el panel real en un puerto local con dos clientes
(a = super-selectos, b = almacenes-siman) y un administrador.

    python -m unittest tests.test_panel_consola -v
"""

import http.client
import json
import os
import re
import shutil
import tempfile
import threading
import unittest
from urllib.parse import urlencode

from tests.test_seguridad import cargar, values

PLAN = {"maxReplicas": 3, "maxRpm": 300, "maxConexiones": 10}


def historial_de(prefijo):
    """Activo v5, fallido sin revision, v4 anterior, cancelado, v1 anterior, en curso al principio."""
    return [
        {"id": prefijo + "0000000006", "inicio": "2026-10-22T10:06:00", "estado": "en_curso",
         "origen": "Nuevo commit en master", "commit": "ccccccc", "mensaje": "Cambio en curso"},
        {"id": prefijo + "0000000005", "inicio": "2026-10-22T10:05:00", "estado": "ok", "revision": "5",
         "duracion": 74, "commit": "58ab6e1", "rama": "master", "mensaje": "Aplicacion inicial",
         "imagen": "paas/x/app:git-58ab6e1bdb63"},
        {"id": prefijo + "0000000004", "inicio": "2026-10-22T10:04:00", "estado": "error",
         "commit": "a1b2c3d", "rama": "master", "mensaje": "Prueba de puerto", "motivo": "La construccion fallo."},
        {"id": prefijo + "0000000003", "inicio": "2026-10-22T10:03:00", "estado": "ok", "revision": "4",
         "duracion": 12, "origen": "Cambio de configuracion", "imagen": "nginx:alpine"},
        {"id": prefijo + "0000000002", "inicio": "2026-10-22T10:02:00", "estado": "cancelado",
         "origen": "Redespliegue manual"},
        {"id": prefijo + "0000000001", "inicio": "2026-10-22T10:01:00", "estado": "ok", "revision": "1",
         "duracion": 9, "origen": "Primera lectura", "imagen": "nginx:alpine"},
    ]


class Consola(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="paas-consola-")
        os.environ["PAAS_BASE"] = cls.tmp
        cls.p = cargar("panel")
        cls.p.REGISTRO = os.path.join(cls.tmp, "clientes.json")
        cls.p.REGISTRO_DOMINIOS = os.path.join(cls.tmp, "admin", "dominios.json")
        cls.p.DOMINIO_BASE = "paas.local"
        registro, cls.carpetas = {}, {}
        for usuario, ns, app, prefijo in (("a", "super-selectos", "tienda", "2026102211"),
                                          ("b", "almacenes-siman", "siman", "2026102222")):
            carpeta = os.path.join(cls.tmp, ns)
            os.makedirs(carpeta)
            with open(os.path.join(carpeta, "values.yaml"), "w", encoding="utf-8") as fh:
                fh.write(values(app=app))
            with open(os.path.join(carpeta, "historial.json"), "w", encoding="utf-8") as fh:
                json.dump(historial_de(prefijo), fh)
            sal, h = cls.p.hashear("clave-de-prueba")
            registro[usuario] = {"nombre": usuario.upper(), "namespace": ns, "sal": sal, "hash": h,
                                 "archivo": os.path.join(carpeta, "values.yaml"), "plan": dict(PLAN)}
            cls.carpetas[usuario] = carpeta
        sal, h = cls.p.hashear("clave-de-prueba")
        registro["adm"] = {"nombre": "Administracion", "rol": "administrador", "sal": sal, "hash": h}
        cls.p.guardar_registro(registro)
        cls.p.Manejador.log_message = lambda *a, **k: None
        cls.srv = cls.p.ThreadingHTTPServer(("127.0.0.1", 0), cls.p.Manejador)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.puerto = cls.srv.server_address[1]
        cls.cookie_b, cls.destino_b = cls._entrar("b")
        cls.cookie_adm, cls.destino_adm = cls._entrar("adm")
        cls.base_b = "/proyectos/siman"
        cls.base_a = "/proyectos/tienda"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def _pedir(cls, metodo, ruta, campos=None, cookie=None):
        """(estado, cabeceras, html), sin seguir redirecciones."""
        c = http.client.HTTPConnection("127.0.0.1", cls.puerto, timeout=10)
        cab = {"Content-Type": "application/x-www-form-urlencoded"}
        if cookie:
            cab["Cookie"] = cookie
        c.request(metodo, ruta, urlencode(campos or {}, doseq=True) if metodo == "POST" else None, cab)
        r = c.getresponse()
        return r.status, dict(r.getheaders()), r.read().decode("utf-8", "replace")

    @classmethod
    def _entrar(cls, usuario):
        _, cab, _ = cls._pedir("POST", "/acceder", {"usuario": usuario, "contrasena": "clave-de-prueba"})
        return cab["Set-Cookie"].split(";")[0], cab.get("Location")

    def _csrf(self, cookie):
        token = cookie.split("=", 1)[1]
        return self.p._sesiones[token]["csrf"]

    def _revertir_json(self, usuario):
        return os.path.join(self.carpetas[usuario], "revertir.json")

    def setUp(self):
        for u in ("a", "b"):
            for nombre in ("revertir.json", "redesplegar"):
                try:
                    os.remove(os.path.join(self.carpetas[u], nombre))
                except OSError:
                    pass

    # ------------------------------------------------------------ barra lateral
    def test_la_barra_lateral_arranca_plegada_con_un_proyecto(self):
        _, _, html = self._pedir("GET", self.base_b, cookie=self.cookie_b)
        self.assertIn('<div class="app plegada">', html)
        self.assertIn('aria-expanded="false"', html)
        self.assertIn('aria-label="Desplegar la barra lateral"', html)
        self.assertIn('href="/proyectos"', html, "Proyectos sigue accesible desde la ruta de navegacion")

    def test_la_eleccion_del_cliente_se_respeta(self):
        _, _, html = self._pedir("GET", self.base_b, cookie=self.cookie_b + "; paas_lateral=abierta")
        self.assertIn('<div class="app">', html)
        self.assertIn('aria-expanded="true"', html)
        _, _, html = self._pedir("GET", self.base_b, cookie=self.cookie_b + "; paas_lateral=plegada")
        self.assertIn('<div class="app plegada">', html)

    # ------------------------------------------------------------ rutas
    def test_cada_pantalla_tiene_su_ruta(self):
        for sub in ("", "/servicios", "/dominios", "/despliegues", "/monitorizacion", "/origen",
                    "/registros", "/facturacion", "/ajustes", "/ajustes/variables", "/ajustes/limites",
                    "/ajustes/yaml", "/despliegues/20261022220000000005"):
            estado, _, html = self._pedir("GET", self.base_b + sub, cookie=self.cookie_b)
            self.assertEqual(estado, 200, sub)
            self.assertIn("Panel</a>", html, sub)
        estado, _, html = self._pedir("GET", "/proyectos", cookie=self.cookie_b)
        self.assertEqual(estado, 200)
        self.assertIn(self.base_b, html)

    def test_las_rutas_viejas_redirigen(self):
        for vieja, nueva in (("/despliegue", "/ajustes"), ("/imagen", "/origen"), ("/metricas", "/monitorizacion"),
                             ("/configuracion", "/ajustes/yaml"), ("/despliegues", "/despliegues")):
            estado, cab, _ = self._pedir("GET", vieja, cookie=self.cookie_b)
            self.assertEqual(estado, 301, vieja)
            self.assertEqual(cab["Location"], self.base_b + nueva)
        estado, cab, _ = self._pedir("GET", "/", cookie=self.cookie_b)
        self.assertEqual((estado, cab["Location"]), (303, self.base_b))

    def test_el_proyecto_de_otro_cliente_no_existe(self):
        for sub in ("", "/despliegues", "/registros", "/monitorizacion", "/despliegues/20261022110000000005"):
            estado, _, html = self._pedir("GET", self.base_a + sub, cookie=self.cookie_b)
            self.assertEqual(estado, 404, sub)
            self.assertNotIn("super-selectos", html)
            self.assertNotIn("20261022110000000005", html)

    def test_la_entrada_de_otro_cliente_no_existe_en_mi_proyecto(self):
        estado, _, _ = self._pedir("GET", self.base_b + "/despliegues/20261022110000000005", cookie=self.cookie_b)
        self.assertEqual(estado, 404)

    def test_periodos_de_facturacion_no_validos(self):
        for ruta in (self.base_b + "/facturacion/../x", self.base_b + "/facturacion/2026-9",
                     self.base_b + "/facturacion/2026-09/../../x", "/facturacion", "/facturacion/2026-09"):
            estado, _, _ = self._pedir("GET", ruta, cookie=self.cookie_b)
            self.assertEqual(estado, 404, ruta)

    # ------------------------------------------------------------ historial
    def test_filtros_del_historial(self):
        def shas(consulta):
            _, _, html = self._pedir("GET", self.base_b + "/despliegues" + consulta, cookie=self.cookie_b)
            return re.findall(r'<span class="sha"[^>]*>([0-9a-f]{7})</span>', html), html
        todos, _ = shas("")
        self.assertEqual(todos, ["ccccccc", "58ab6e1", "a1b2c3d"])
        self.assertEqual(shas("?estado=fallidos")[0], ["a1b2c3d"])
        self.assertEqual(shas("?estado=compilando")[0], ["ccccccc"])
        _, html = shas("?estado=cancelados")
        self.assertIn("Cancelado", html)
        self.assertNotIn("Desplegado</span>", html)
        self.assertEqual(shas("?q=58ab6e1")[0], ["58ab6e1"])
        self.assertEqual(shas("?q=puerto&estado=correctos")[0], [])
        # Un estado desconocido se trata como "todos" y no se refleja sin escapar.
        _, html = shas("?estado=%3Cb%3Ex&q=%3Cb%3Ey")
        self.assertIn('aria-current="page">Todos</a>', html)
        self.assertNotIn("<b>x", html)
        self.assertNotIn("<b>y", html)

    def test_revertir_solo_en_las_entradas_anteriores_que_estuvieron_activas(self):
        _, _, html = self._pedir("GET", self.base_b + "/despliegues", cookie=self.cookie_b)
        enlaces = re.findall(r'href="%s/despliegues/(\d+)/revertir"' % self.base_b, html)
        # v4 y v1: correctas y no activas. Ni la activa (v5), ni la fallida, ni la cancelada, ni la en curso.
        self.assertEqual(enlaces, ["20261022220000000003", "20261022220000000001"])
        for ident in ("20261022220000000005", "20261022220000000004", "20261022220000000002",
                      "20261022220000000006"):
            estado, _, _ = self._pedir("GET", "%s/despliegues/%s/revertir" % (self.base_b, ident),
                                       cookie=self.cookie_b)
            self.assertEqual(estado, 404, ident)
        estado, _, html = self._pedir("GET", self.base_b + "/despliegues/20261022220000000003/revertir",
                                      cookie=self.cookie_b)
        self.assertEqual(estado, 200)
        self.assertIn("Revertir a v4", html)

    # ------------------------------------------------------------ reversion
    def _revertir(self, ident, extra=None, cookie=None, base=None, csrf=True):
        cookie = cookie or self.cookie_b
        campos = {"csrf": self._csrf(cookie)} if csrf else {}
        campos.update(extra or {})
        return self._pedir("POST", "%s/despliegues/%s/revertir" % (base or self.base_b, ident), campos, cookie)

    def test_la_reversion_se_escribe_en_la_carpeta_del_cliente_de_la_sesion(self):
        estado, cab, _ = self._revertir("20261022220000000003", {
            "namespace": "super-selectos", "carpeta": self.carpetas["a"], "revision": "1",
            "archivo": os.path.join(self.carpetas["a"], "values.yaml")})
        self.assertEqual(estado, 303)
        self.assertEqual(cab["Location"], self.base_b + "/despliegues?revertir=1")
        self.assertFalse(os.path.exists(self._revertir_json("a")), "se escribio en la carpeta de otro cliente")
        with open(self._revertir_json("b"), encoding="utf-8") as fh:
            pedido = json.load(fh)
        self.assertEqual(set(pedido), {"revision", "id", "solicitado"})
        self.assertEqual(pedido["revision"], 4, "la revision sale del historial, no de la peticion")

    def test_no_se_revierte_una_entrada_de_otro_cliente(self):
        estado, _, _ = self._revertir("20261022110000000003")
        self.assertEqual(estado, 404)
        estado, _, _ = self._revertir("20261022110000000003", base=self.base_a)
        self.assertEqual(estado, 404)
        estado, _, _ = self._revertir("20261022220000000003", base=self.base_a)
        self.assertEqual(estado, 404)
        self.assertFalse(os.path.exists(self._revertir_json("a")))
        self.assertFalse(os.path.exists(self._revertir_json("b")))

    def test_entradas_que_no_se_pueden_revertir(self):
        for ident in ("99999999999999999999", "20261022220000000004", "20261022220000000005",
                      "20261022220000000002", "20261022220000000006"):
            estado, _, _ = self._revertir(ident)
            self.assertEqual(estado, 404, ident)
        self.assertFalse(os.path.exists(self._revertir_json("b")))

    def test_la_reversion_exige_csrf(self):
        self._revertir("20261022220000000003", csrf=False)
        self._revertir("20261022220000000003", {"csrf": "falso"}, csrf=False)
        self.assertFalse(os.path.exists(self._revertir_json("b")))

    # ------------------------------------------------------------ textos
    def _pantallas(self):
        subs = ("", "/servicios", "/dominios", "/despliegues", "/monitorizacion", "/origen", "/registros",
                "/facturacion", "/ajustes", "/ajustes/variables", "/ajustes/limites", "/ajustes/yaml",
                "/despliegues/20261022220000000005", "/despliegues/20261022220000000003/revertir")
        yield "/", self._pedir("GET", "/")[2]
        yield "/entrar", self._pedir("GET", "/entrar")[2]
        yield "/proyectos", self._pedir("GET", "/proyectos", cookie=self.cookie_b)[2]
        for sub in subs:
            yield sub, self._pedir("GET", self.base_b + sub, cookie=self.cookie_b)[2]
        yield "/admin", self._pedir("GET", "/admin", cookie=self.cookie_adm)[2]

    def test_sin_guion_largo(self):
        for ruta, html in self._pantallas():
            texto = re.sub(r"<script>.*?</script>|<style>.*?</style>", "", html, flags=re.S)
            self.assertNotIn("—", texto, ruta)

    def test_el_cliente_nunca_ve_grafana(self):
        for ruta, html in self._pantallas():
            self.assertNotIn("grafana", html.lower(), ruta)

    # ------------------------------------------------------------ bases de datos
    def _bases_falsas(self):
        """
        Sustituye consola_bases por uno que recuerda con que perfil se lo llamo.
        Asi se prueba el contrato del panel (namespace de la sesion, nombre
        validado, csrf) sin depender de la implementacion del modulo.
        """
        llamadas, bases = [], {"super-selectos": {"base-de-a"}, "almacenes-siman": {"base-de-b"}}

        class Falso:
            CSS, JS = "", ""

            @staticmethod
            def vista_bases(perfil, d, consulta):
                llamadas.append(("lista", perfil["namespace"]))
                return "<p>%s</p>" % " ".join(sorted(bases[perfil["namespace"]]))

            @staticmethod
            def vista_base(perfil, d, nombre):
                llamadas.append(("ver", perfil["namespace"], nombre))
                return "<p>%s</p>" % nombre if nombre in bases[perfil["namespace"]] else None

            @staticmethod
            def crear(perfil, form):
                llamadas.append(("crear", perfil["namespace"]))
                return []

            @staticmethod
            def eliminar(perfil, nombre, form):
                llamadas.append(("eliminar", perfil["namespace"], nombre))
                return []
        anterior = self.p.consola_bases
        self.p.consola_bases = Falso
        self.addCleanup(setattr, self.p, "consola_bases", anterior)
        return llamadas

    def test_bases_rutas_manipuladas(self):
        llamadas = self._bases_falsas()
        estado, _, html = self._pedir("GET", self.base_b + "/bases", cookie=self.cookie_b)
        self.assertEqual(estado, 200)
        self.assertIn("base-de-b", html)
        self.assertNotIn("base-de-a", html)
        for nombre in ("../x", "..%2Fx", "Base-de-b", "BASE", "a", "base-de-a", "base_de_b", "x" * 30,
                       "base-de-b/../base-de-a", "-base"):
            estado, _, _ = self._pedir("GET", self.base_b + "/bases/" + nombre, cookie=self.cookie_b)
            self.assertEqual(estado, 404, nombre)
        estado, _, _ = self._pedir("GET", self.base_b + "/bases/base-de-b", cookie=self.cookie_b)
        self.assertEqual(estado, 200)
        estado, _, _ = self._pedir("GET", self.base_a + "/bases/base-de-a", cookie=self.cookie_b)
        self.assertEqual(estado, 404)
        self.assertTrue(all(x[1] == "almacenes-siman" for x in llamadas), llamadas)

    def test_bases_post_usa_el_namespace_de_la_sesion_y_exige_csrf(self):
        llamadas = self._bases_falsas()
        estado, cab, _ = self._pedir("POST", self.base_b + "/bases",
                                     {"csrf": self._csrf(self.cookie_b), "namespace": "super-selectos",
                                      "nombre": "inventario"}, self.cookie_b)
        self.assertEqual((estado, cab.get("Location")), (303, self.base_b + "/bases?ok=1"))
        self.assertEqual(llamadas[-1], ("crear", "almacenes-siman"))
        del llamadas[:]
        for ruta in (self.base_b + "/bases", self.base_b + "/bases/base-de-b/eliminar"):
            self._pedir("POST", ruta, {"nombre": "x"}, self.cookie_b)
            self._pedir("POST", ruta, {"csrf": "falso", "nombre": "x"}, self.cookie_b)
        self.assertEqual(llamadas, [], "un POST sin csrf valido llego al modulo")
        estado, _, _ = self._pedir("POST", self.base_b + "/bases/..%2Fx/eliminar",
                                   {"csrf": self._csrf(self.cookie_b)}, self.cookie_b)
        self.assertEqual(estado, 404)
        estado, _, _ = self._pedir("POST", self.base_a + "/bases/base-de-a/eliminar",
                                   {"csrf": self._csrf(self.cookie_b)}, self.cookie_b)
        self.assertEqual(estado, 404)
        self.assertEqual(llamadas, [])

    def test_el_admin_no_crea_ni_elimina_bases(self):
        llamadas = self._bases_falsas()
        csrf = self._csrf(self.cookie_adm)
        for ruta in (self.base_b + "/bases", self.base_b + "/bases/base-de-b/eliminar"):
            estado, _, _ = self._pedir("POST", ruta, {"csrf": csrf, "nombre": "x"}, self.cookie_adm)
            self.assertEqual(estado, 403, ruta)
        estado, _, _ = self._pedir("GET", self.base_b + "/bases", cookie=self.cookie_adm)
        self.assertEqual(estado, 403)
        self.assertEqual(llamadas, [])

    # ------------------------------------------------------------ administracion
    def test_el_login_del_admin_lleva_a_admin(self):
        self.assertEqual(self.destino_adm, "/admin")
        self.assertEqual(self.destino_b, "/")
        estado, _, html = self._pedir("GET", "/admin", cookie=self.cookie_adm)
        self.assertEqual(estado, 200)
        self.assertIn("Solo lectura", html)

    def test_el_cliente_no_ve_admin(self):
        for ruta in ("/admin", "/admin/", "/admin/facturas/almacenes-siman/2026-10",
                     "/admin/facturas/super-selectos/2026-10"):
            estado, _, html = self._pedir("GET", ruta, cookie=self.cookie_b)
            self.assertEqual(estado, 404, ruta)
            self.assertNotIn("Administración</a>", html)

    def test_el_admin_no_entra_a_rutas_de_inquilino(self):
        for ruta in ("/proyectos", self.base_b, self.base_b + "/despliegues", self.base_b + "/registros",
                     self.base_b + "/registros/flujo?pod=x", self.base_a + "/ajustes", "/despliegue"):
            estado, _, html = self._pedir("GET", ruta, cookie=self.cookie_adm)
            self.assertEqual(estado, 403, ruta)
            self.assertNotIn("almacenes-siman", html)

    def test_el_admin_no_modifica_nada(self):
        with open(os.path.join(self.carpetas["b"], "values.yaml"), encoding="utf-8") as fh:
            antes = fh.read()
        csrf = self._csrf(self.cookie_adm)
        for ruta, campos in (("/guardar/despliegue", {"seccion_escalado": "1", "appName": "otro",
                                                      "containerPort": "80", "replicaCount": "1",
                                                      "minReplicas": "1", "maxReplicas": "2", "targetCPU": "70"}),
                             ("/guardar/configuracion", {"contenido": values(app="otro")}),
                             ("/guardar/dominios", {"seccion_dominio": "1", "dominioPropio": "x.ejemplo.com"}),
                             ("/redesplegar", {}),
                             (self.base_b + "/despliegues/20261022220000000003/revertir", {})):
            campos = dict(campos, csrf=csrf)
            estado, _, _ = self._pedir("POST", ruta, campos, self.cookie_adm)
            self.assertEqual(estado, 403, ruta)
        with open(os.path.join(self.carpetas["b"], "values.yaml"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), antes)
        for u in ("a", "b"):
            self.assertFalse(os.path.exists(self._revertir_json(u)))
            self.assertFalse(os.path.exists(os.path.join(self.carpetas[u], "redesplegar")))

    def test_el_admin_no_pide_facturas_de_namespaces_desconocidos(self):
        for ruta in ("/admin/facturas/no-existe/2026-10", "/admin/facturas/../2026-10",
                     "/admin/facturas/almacenes-siman/../../x", "/admin/facturas/almacenes-siman/2026-9",
                     "/admin/facturas/kube-system/2026-10", "/admin/facturas/ALMACENES-SIMAN/2026-10"):
            estado, _, _ = self._pedir("GET", ruta, cookie=self.cookie_adm)
            self.assertEqual(estado, 404, ruta)


if __name__ == "__main__":
    unittest.main()
