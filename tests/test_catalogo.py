"""
Pruebas del catalogo de aplicaciones.

kubectl y helm se simulan: nada toca un cluster.

    python -m unittest tests.test_catalogo -v
"""

import json
import os
import shutil
import tempfile
import unittest

from tests.test_seguridad import RAIZ_REPO, WatcherBase, cargar, values

NS = "almacenes-siman"
DEFS = os.path.join(RAIZ_REPO, "catalogo")


def definicion(**extra):
    d = {"id": "demo", "nombre": "Demo", "categoria": "herramientas", "descripcion": "Una prueba.",
         "icono": "", "imagen": "nginx:1.27.0", "puerto": 80, "env": [], "volumen": None, "base": None,
         "recursos": {"requests": {"cpu": "50m", "memory": "64Mi"}, "limits": {"cpu": "100m", "memory": "128Mi"}}}
    d.update(extra)
    return d


# ============================================================ definiciones
class Definiciones(unittest.TestCase):
    def setUp(self):
        self.c = cargar("catalogo")
        self.tmp = tempfile.mkdtemp(prefix="paas-catalogo-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def escribir(self, nombre, datos):
        with open(os.path.join(self.tmp, nombre + ".json"), "w", encoding="utf-8") as fh:
            fh.write(datos if isinstance(datos, str) else json.dumps(datos))

    def test_las_cinco_iniciales_son_validas(self):
        avisos = []
        defs = self.c.leer_definiciones(DEFS, avisos.append)
        self.assertEqual(sorted(defs), ["adminer", "code-server", "pgadmin", "uptime-kuma", "wordpress"], avisos)
        self.assertEqual(defs["wordpress"]["base"], {"motor": "mariadb"})
        self.assertEqual(defs["uptime-kuma"]["volumen"]["ruta"], "/app/data")

    def test_definicion_invalida_se_ignora_y_se_anota(self):
        self.escribir("demo", definicion())
        self.escribir("latest", definicion(id="latest", imagen="nginx:latest"))
        self.escribir("ajena", definicion(id="ajena", imagen="paas/super-selectos/tienda:git-1"))
        self.escribir("otro-id", definicion(id="distinto"))
        self.escribir("roto", "{no es json")
        self.escribir("grande", definicion(id="grande", recursos={"requests": {"cpu": "50m", "memory": "64Mi"},
                                                                  "limits": {"cpu": "4000m", "memory": "128Mi"}}))
        self.escribir("base-sin-base", definicion(id="base-sin-base",
                                                  env=[{"nombre": "X", "desde_base": "HOST"}]))
        avisos = []
        defs = self.c.leer_definiciones(self.tmp, avisos.append)
        self.assertEqual(list(defs), ["demo"])
        self.assertEqual(len(avisos), 6, avisos)

    def test_una_definicion_nueva_aparece_sin_cambiar_el_codigo(self):
        self.escribir("demo", definicion())
        self.assertEqual(list(self.c.leer_definiciones(self.tmp)), ["demo"])
        self.escribir("otra", definicion(id="otra", nombre="Otra"))
        self.assertEqual(sorted(self.c.leer_definiciones(self.tmp)), ["demo", "otra"])

    @unittest.skipUnless(hasattr(os, "symlink") and os.name != "nt", "enlaces simbolicos solo en POSIX")
    def test_una_definicion_enlazada_no_se_lee(self):
        destino = os.path.join(self.tmp, "fuera.txt")
        with open(destino, "w") as fh:
            fh.write(json.dumps(definicion(id="enlace")))
        os.symlink(destino, os.path.join(self.tmp, "enlace.json"))
        self.assertEqual(self.c.leer_definiciones(self.tmp), {})


# ============================================================ watcher
class CatalogoWatcher(WatcherBase):
    def setUp(self):
        super().setUp()
        self.c = self.w.catalogo
        self.assertIsNotNone(self.c, "watcher.py no cargo catalogo.py")
        self.c.CATALOGO = DEFS
        self.c.ESTADO = os.path.join(self.admin, "catalogo-estado")
        self.w.BASES = os.path.join(self.admin, "bases")
        self.cuota = {"pods": ("10", "2"), "services": ("8", "1"), "persistentvolumeclaims": ("6", "1"),
                      "requests.storage": ("10Gi", "1Gi"), "requests.cpu": ("2", "200m"),
                      "requests.memory": ("2Gi", "384Mi"), "limits.cpu": ("4", "600m"),
                      "limits.memory": ("4Gi", "768Mi")}
        self.base_lista = False
        self.aplicados = []
        base = self._ejecutar

        def ejecutar(cmd, **kw):
            cmd = list(cmd)
            k = self.w.KUBECTL
            if cmd[:2] == ["helm", "uninstall"]:
                self.llamadas.append({"cmd": cmd})
                return self._resultado()
            if cmd[:3] == [k, "get", "resourcequota"]:
                self.llamadas.append({"cmd": cmd})
                st = {"hard": {x: v[0] for x, v in self.cuota.items()},
                      "used": {x: v[1] for x, v in self.cuota.items()}}
                return self._resultado(salida=json.dumps({"items": [{"status": st}]}))
            if cmd[:2] == [k, "apply"]:
                self.llamadas.append({"cmd": cmd})
                self.aplicados.append(json.loads(kw.get("input") or "{}"))
                return self._resultado()
            if cmd[:3] == [k, "get", "statefulset"]:
                self.llamadas.append({"cmd": cmd})
                return self._resultado(salida=json.dumps({"status": {"readyReplicas": 1 if self.base_lista else 0}}))
            if cmd[:2] in ([k, "delete"], [k, "get"]) and "--output" in cmd and "name" in cmd:
                self.llamadas.append({"cmd": cmd})
                return self._resultado(salida="")
            if cmd[:2] == [k, "delete"]:
                self.llamadas.append({"cmd": cmd})
                return self._resultado()
            return base(cmd, **kw)
        self.w.subprocess.run = ejecutar
        self.cliente("almacenes-siman", values(app="siman"))

    def pedir(self, apps, cliente="almacenes-siman"):
        with open(os.path.join(self.w.RAIZ, cliente, "apps.json"), "w", encoding="utf-8") as fh:
            json.dump({"apps": apps}, fh)

    def vuelta(self, cliente="almacenes-siman"):
        self.c.atender(self.w, cliente, self.w.CLIENTES[cliente])

    def estado(self):
        return self.c.leer_estado(NS)

    def helm(self, sub):
        return [c["cmd"] for c in self.llamadas if c["cmd"][:2] == ["helm", sub]]

    def registro(self):
        try:
            with open(self.w.REGISTRO_DOMINIOS, encoding="utf-8") as fh:
                return json.load(fh)["hosts"]
        except FileNotFoundError:
            return {}

    def test_crea_un_release_aparte_con_replica_unica_y_su_subdominio(self):
        self.pedir([{"id": "uptime-kuma", "nombre": "monitor", "subdominio": "estado-siman"}])
        self.vuelta()
        cmd = self.helm("upgrade")[0]
        self.assertEqual(cmd[3], "tienda-siman-app-monitor")
        self.assertEqual(cmd[cmd.index("--namespace") + 1], NS)
        v = self.values_de_helm()[0]
        for esperado in ('appName: "estado-siman"', "replicaCount: 1", "  enabled: false",
                         'repository: "louislam/uptime-kuma"', 'tag: "1.23.13"', "containerPort: 3001",
                         "volumen:", '  ruta: "/app/data"', 'memory: "384Mi"', "basesDeDatos: []"):
            self.assertIn(esperado, v)
        self.assertNotIn("API_URL", v)
        self.assertEqual(self.estado()["monitor"]["estado"], "activa")
        self.assertEqual(self.registro()["estado-siman.paas.local"], {
            "inquilino": NS, "desde": self.registro()["estado-siman.paas.local"]["desde"], "app": "monitor"})

    def test_wordpress_crea_su_base_y_usa_secretkeyref(self):
        self.pedir([{"id": "wordpress", "nombre": "blog", "subdominio": "blog-siman"}])
        self.vuelta()
        self.assertFalse(self.helm("upgrade"), "no se instala antes de que la base responda")
        self.assertEqual(self.estado()["blog"]["estado"], "creando_base")
        lista = self.aplicados[-1]
        conjunto = next(i for i in lista["items"] if i["kind"] == "StatefulSet")
        self.assertEqual(conjunto["metadata"]["name"], "db-cat-blog")
        self.assertEqual(conjunto["spec"]["template"]["spec"]["containers"][0]["image"], "mariadb:11.4")
        clave = next(i for i in lista["items"] if i["kind"] == "Secret")["stringData"]["PASSWORD"]
        self.base_lista = True
        self.vuelta()
        v = self.values_de_helm()[0]
        self.assertNotIn(clave, v, "la contrasena de la base no puede ir en el values")
        for var, k in (("WORDPRESS_DB_HOST", "HOST"), ("WORDPRESS_DB_PASSWORD", "PASSWORD"),
                       ("WORDPRESS_DB_USER", "USER"), ("WORDPRESS_DB_NAME", "NAME")):
            self.assertIn('  - nombre: "%s"\n    secreto: "db-cat-blog"\n    clave: "%s"' % (var, k), v)
        self.assertNotIn(clave, json.dumps([c["cmd"] for c in self.llamadas]), "ni en argv")
        # La base de la app no entra en las bases del cliente ni en su aplicacion principal.
        self.assertEqual(self.w.leer_estado_bases(NS), {})

    def test_secreto_generado_por_secret_y_visible_para_el_cliente(self):
        self.pedir([{"id": "code-server", "nombre": "editor", "subdominio": "codigo-siman"}])
        self.vuelta()
        secreto = next(x for x in self.aplicados if x.get("kind") == "Secret")
        self.assertEqual(secreto["metadata"]["name"], "cat-editor")
        clave = secreto["stringData"]["PASSWORD"]
        v = self.values_de_helm()[0]
        self.assertNotIn(clave, v)
        self.assertIn('  - nombre: "PASSWORD"\n    secreto: "cat-editor"\n    clave: "PASSWORD"', v)
        self.assertIn("  fsGroup: 1000", v)
        with open(self.c.ruta_credenciales(NS, "editor"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["credenciales"], [{"etiqueta": "Contraseña", "valor": clave}])

    def test_sin_cuota_queda_rechazada_con_el_motivo(self):
        self.cuota["persistentvolumeclaims"] = ("2", "2")
        self.pedir([{"id": "uptime-kuma", "nombre": "monitor", "subdominio": "estado-siman"}])
        self.vuelta()
        info = self.estado()["monitor"]
        self.assertEqual(info["estado"], "rechazada")
        self.assertIn("persistentvolumeclaims", info["motivo"])
        self.assertFalse(self.helm("upgrade"))
        self.assertNotIn("estado-siman.paas.local", self.registro())

    def test_subdominio_de_otro_cliente_rechazado(self):
        with open(self.w.REGISTRO_DOMINIOS, "w", encoding="utf-8") as fh:
            json.dump({"hosts": {"tienda.paas.local": {"inquilino": "super-selectos"}}}, fh)
        self.pedir([{"id": "adminer", "nombre": "admin", "subdominio": "tienda"}])
        self.vuelta()
        self.assertEqual(self.estado()["admin"]["estado"], "rechazada")
        self.assertIn("otro cliente", self.estado()["admin"]["motivo"])
        self.assertFalse(self.helm("upgrade"))
        self.assertEqual(self.registro()["tienda.paas.local"]["inquilino"], "super-selectos")

    def test_subdominio_de_la_app_principal_rechazado(self):
        self.pedir([{"id": "adminer", "nombre": "admin", "subdominio": "siman"}])
        self.vuelta()
        self.assertEqual(self.estado()["admin"]["estado"], "rechazada")

    def test_eliminar_borra_todo(self):
        self.pedir([{"id": "wordpress", "nombre": "blog", "subdominio": "blog-siman"}])
        self.base_lista = True
        self.vuelta()
        self.vuelta()
        self.assertEqual(self.estado()["blog"]["estado"], "activa")
        self.pedir([])
        self.llamadas.clear()
        self.vuelta()
        cmds = [" ".join(c["cmd"]) for c in self.llamadas]
        self.assertTrue(any(c.startswith("helm uninstall tienda-siman-app-blog --namespace %s" % NS) for c in cmds))
        self.assertTrue(any("delete secret" in c and "paas-app=blog" in c for c in cmds))
        self.assertTrue(any("delete statefulset,service,secret" in c and "paas-base=cat-blog" in c for c in cmds))
        self.assertTrue(any("delete pvc" in c and "paas-base=cat-blog" in c for c in cmds))
        self.assertEqual(self.estado(), {})
        self.assertNotIn("blog-siman.paas.local", self.registro())
        self.assertTrue(all("super-selectos" not in c for c in cmds))

    def test_apps_json_con_namespace_ajeno_solo_afecta_al_propio(self):
        self.pedir([{"id": "adminer", "nombre": "admin", "subdominio": "adm-siman", "namespace": "super-selectos"}])
        self.vuelta()
        cmd = self.helm("upgrade")[0]
        self.assertEqual(cmd[cmd.index("--namespace") + 1], NS)
        self.assertTrue(all("super-selectos" not in " ".join(c["cmd"]) for c in self.llamadas))

    def test_apps_json_roto_no_elimina_nada(self):
        self.pedir([{"id": "adminer", "nombre": "admin", "subdominio": "adm-siman"}])
        self.vuelta()
        with open(os.path.join(self.w.RAIZ, "almacenes-siman", "apps.json"), "w") as fh:
            fh.write("{roto")
        self.vuelta()
        self.assertFalse(self.helm("uninstall"))
        self.assertEqual(self.estado()["admin"]["estado"], "activa")

    def test_la_produccion_no_puede_tomar_el_subdominio_de_una_app(self):
        self.pedir([{"id": "adminer", "nombre": "admin", "subdominio": "nuevo"}])
        self.vuelta()
        ruta = self.cliente("almacenes-siman", values(app="nuevo"))
        self.llamadas.clear()
        ok, entrada = self.desplegar("almacenes-siman", ruta)
        self.assertFalse(ok)
        self.assertFalse(self.helm("upgrade"))


# ============================================================ panel
class CatalogoPanel(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="paas-catpanel-")
        self.cc = cargar("consola_catalogo")
        self.c = self.cc.cat
        self.c.CATALOGO = DEFS
        self.c.ESTADO = os.path.join(self.tmp, "estado")
        self.cc.REGISTRO_DOMINIOS = os.path.join(self.tmp, "dominios.json")
        self.perfiles = {}
        for u, ns, app in (("a", "super-selectos", "tienda"), ("b", "almacenes-siman", "siman")):
            carpeta = os.path.join(self.tmp, ns)
            os.makedirs(carpeta)
            ruta = os.path.join(carpeta, "values.yaml")
            with open(ruta, "w", encoding="utf-8") as fh:
                fh.write(values(app=app))
            self.perfiles[u] = {"usuario": u, "namespace": ns, "archivo": ruta, "csrf": "x",
                                "base": "/proyectos/" + app}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def form(self, **k):
        return {c: [v] for c, v in k.items()}

    def apps(self, u):
        with open(os.path.join(os.path.dirname(self.perfiles[u]["archivo"]), "apps.json"), encoding="utf-8") as fh:
            return json.load(fh)["apps"]

    def test_instalar_escribe_solo_en_la_carpeta_de_la_sesion(self):
        errores = self.cc.instalar(self.perfiles["b"], self.form(id="adminer", nombre="admin", subdominio="adm",
                                                                 namespace="super-selectos",
                                                                 archivo="../super-selectos/apps.json"))
        self.assertEqual(errores, [])
        self.assertEqual([a["nombre"] for a in self.apps("b")], ["admin"])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "super-selectos", "apps.json")))

    def test_validaciones_del_formulario(self):
        p = self.perfiles["b"]
        self.assertTrue(self.cc.instalar(p, self.form(id="../wordpress", nombre="blog", subdominio="blog")))
        self.assertTrue(self.cc.instalar(p, self.form(id="wordpress", nombre="Blog!", subdominio="blog")))
        self.assertTrue(self.cc.instalar(p, self.form(id="wordpress", nombre="blog", subdominio="-blog")))
        self.assertTrue(self.cc.instalar(p, self.form(id="wordpress", nombre="blog", subdominio="siman")),
                        "es el subdominio de la app principal")
        with open(self.cc.REGISTRO_DOMINIOS, "w", encoding="utf-8") as fh:
            json.dump({"hosts": {"tienda.paas.local": {"inquilino": "super-selectos"}}}, fh)
        errores = self.cc.instalar(p, self.form(id="wordpress", nombre="blog", subdominio="tienda"))
        self.assertTrue(any("otro cliente" in x for x in errores))

    def test_tope_de_aplicaciones(self):
        p = self.perfiles["b"]
        for i in range(self.c.MAX_APPS):
            self.assertEqual(self.cc.instalar(p, self.form(id="adminer", nombre="app%d" % i, subdominio="s%d" % i)), [])
        self.assertTrue(self.cc.instalar(p, self.form(id="adminer", nombre="otra", subdominio="otra")))

    def test_b_no_ve_las_apps_ni_las_credenciales_de_a(self):
        self.assertEqual(self.cc.instalar(self.perfiles["a"], self.form(id="code-server", nombre="editor",
                                                                        subdominio="ed-tienda")), [])
        os.makedirs(os.path.join(self.c.ESTADO, "super-selectos"))
        with open(self.c.ruta_estado("super-selectos"), "w", encoding="utf-8") as fh:
            json.dump({"apps": {"editor": {"id": "code-server", "nombre": "editor", "subdominio": "ed-tienda",
                                           "estado": "activa"}}}, fh)
        with open(self.c.ruta_credenciales("super-selectos", "editor"), "w", encoding="utf-8") as fh:
            json.dump({"credenciales": [{"etiqueta": "Contraseña", "valor": "clave-de-a"}]}, fh)
        html_a = self.cc.vista_apps(self.perfiles["a"], {}, {})
        self.assertIn("clave-de-a", html_a)
        html_b = self.cc.vista_apps(self.perfiles["b"], {}, {})
        self.assertNotIn("editor", html_b)
        self.assertNotIn("clave-de-a", html_b)
        self.assertEqual(self.cc.credenciales("almacenes-siman", "editor"), [])
        self.assertEqual(self.cc.credenciales("almacenes-siman", "../super-selectos/editor"), [])
        self.assertTrue(self.cc.eliminar(self.perfiles["b"], "editor", self.form(confirmar="editor")))
        self.assertEqual(len(self.apps("a")), 1)

    def test_vistas_sin_guion_largo_y_con_iconos(self):
        p = self.perfiles["b"]
        html = self.cc.vista_catalogo(p, {}, {})
        self.assertIn("WordPress", html)
        self.assertIn('class="marca-icono"', html)
        self.assertIn("marca-monograma", html, "pgAdmin no tiene icono: monograma")
        for v in (html, self.cc.vista_entrada(p, {}, "wordpress"), self.cc.vista_apps(p, {}, {}), self.cc.CSS,
                  self.cc.JS):
            self.assertNotIn("—", v)
        self.assertIsNone(self.cc.vista_entrada(p, {}, "../x"))
        self.assertIsNone(self.cc.vista_entrada(p, {}, "no-existe"))
        for f in os.listdir(DEFS):
            with open(os.path.join(DEFS, f), encoding="utf-8") as fh:
                self.assertNotIn("—", fh.read())

    def test_busqueda_y_categoria_del_lado_del_servidor(self):
        p = self.perfiles["b"]
        html = self.cc.vista_catalogo(p, {}, {"categoria": ["bases-de-datos"]})
        self.assertIn("Adminer", html)
        self.assertNotIn("WordPress", html)
        html = self.cc.vista_catalogo(p, {}, {"q": ["monitor"]})
        self.assertIn("Uptime Kuma", html)
        self.assertNotIn("Adminer", html)


# ============================================================ aprobacion con rama predeterminada
class AprobadoRamaPredeterminada(WatcherBase):
    def test_rama_vacia_vale_para_la_predeterminada(self):
        carpeta = os.path.dirname(self.cliente("almacenes-siman", values(app="siman")))
        url = "https://github.com/Jhosue-guevara/siman-inventario"
        with open(os.path.join(carpeta, "dockerfile-aprobado.json"), "w", encoding="utf-8") as fh:
            json.dump({"repositorio": url, "rama": "", "dockerfile": "FROM nginx:alpine\n"}, fh)
        self.assertEqual(self.w.leer_aprobado(carpeta, url, "master", ""), "FROM nginx:alpine\n")
        self.assertIsNone(self.w.leer_aprobado(carpeta, url, "master", "produccion"),
                          "si la conexion fija otra rama, la aprobacion vacia no vale")
        self.assertIsNone(self.w.leer_aprobado(carpeta, url, "master"))


if __name__ == "__main__":
    unittest.main()
