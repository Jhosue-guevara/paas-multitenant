"""
Pruebas de las bases de datos administradas y de la comprobacion de salud.

kubectl y helm estan simulados: el "cluster" es un diccionario de objetos por
namespace, y readyReplicas lo decide la prueba.

    python -m unittest tests.test_bases -v
"""

import json
import os
import re
import shutil
import tempfile
import types
import unittest

from tests.test_seguridad import WatcherBase, cargar, values

CLAVES = ["HOST", "PORT", "NAME", "USER", "PASSWORD", "URL"]
CHART = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "chart", "paas-app-chart")


class BasesBase(WatcherBase):
    def setUp(self):
        super().setUp()
        self.w.BASES = os.path.join(self.admin, "bases")
        self.w.TIEMPO_BASE = 300
        self.cluster = {}             # (ns, kind, nombre) -> objeto
        self.listos = {}              # (ns, statefulset) -> readyReplicas
        self.kubectl = []             # (cmd, entrada)
        self.helm_falla = None
        helm_y_docker = self._ejecutar

        def ejecutar(cmd, **kw):
            if cmd[0] == self.w.KUBECTL and "ingress" not in cmd:
                self.kubectl.append((list(cmd), kw.get("input")))
                return self._kubectl(cmd, kw.get("input"))
            if cmd[0] == "helm" and self.helm_falla:
                r = helm_y_docker(cmd, **kw)
                return types.SimpleNamespace(returncode=1, stdout="", stderr=self.helm_falla)
            return helm_y_docker(cmd, **kw)
        self.w.subprocess.run = ejecutar

    def _ns(self, cmd):
        return cmd[cmd.index("--namespace") + 1]

    def _kubectl(self, cmd, entrada):
        ok = lambda salida="": self._resultado(salida=salida)
        ns = self._ns(cmd)
        if cmd[1] == "apply":
            for o in json.loads(entrada)["items"]:
                self.cluster[(ns, o["kind"], o["metadata"]["name"])] = o
                if o["kind"] == "StatefulSet":
                    nombre = o["metadata"]["name"]
                    # el StatefulSet crea su PVC con las etiquetas de la plantilla
                    plantilla = o["spec"]["volumeClaimTemplates"][0]
                    self.cluster[(ns, "PersistentVolumeClaim", "datos-%s-0" % nombre)] = {
                        "kind": "PersistentVolumeClaim", "metadata": {
                            "name": "datos-%s-0" % nombre, "labels": plantilla["metadata"]["labels"]}}
            return ok()
        selector = cmd[cmd.index("--selector") + 1] if "--selector" in cmd else None
        if cmd[1] == "get" and cmd[2] == "statefulset":
            listos = self.listos.get((ns, cmd[3]), 0)
            return ok(json.dumps({"status": {"readyReplicas": listos}}))
        if cmd[1] == "get" and cmd[2] == "events":
            return ok(json.dumps({"items": [{"message": "0/1 nodes: insufficient memory"}]}))
        tipos = {"statefulset": "StatefulSet", "service": "Service", "secret": "Secret",
                 "pvc": "PersistentVolumeClaim"}
        clave, valor = selector.split("=")
        elegidos = [k for k, o in self.cluster.items()
                    if k[0] == ns and k[1] in [tipos[t] for t in cmd[2].split(",")]
                    and o["metadata"].get("labels", {}).get(clave) == valor]
        if cmd[1] == "delete":
            for k in elegidos:
                del self.cluster[k]
            return ok()
        if cmd[1] == "get":
            return ok("\n".join("%s/%s" % (k[1].lower(), k[2]) for k in elegidos))
        raise AssertionError("kubectl inesperado: %s" % cmd)

    # ---------------------------------------------------------------- ayudas
    def pedir(self, cliente, bases):
        carpeta = os.path.join(self.w.RAIZ, cliente)
        os.makedirs(carpeta, exist_ok=True)
        with open(os.path.join(carpeta, "bases.json"), "w", encoding="utf-8") as fh:
            json.dump({"bases": bases}, fh)

    def vuelta(self, cliente="almacenes-siman", estado=None):
        estado = estado if estado is not None else self.estado
        self.w.atender(cliente, self.w.CLIENTES[cliente], estado)

    def estado_bases(self, ns="almacenes-siman"):
        return self.w.leer_estado_bases(ns)

    def historial(self, cliente="almacenes-siman"):
        with open(os.path.join(self.w.RAIZ, cliente, "historial.json"), encoding="utf-8") as fh:
            return json.load(fh)


class CicloDeVida(BasesBase):
    def setUp(self):
        super().setUp()
        self.estado = {}
        self.cliente("almacenes-siman", values(app="siman"))
        self.vuelta()                                   # primer despliegue, sin bases
        self.llamadas.clear()

    def test_no_aparece_disponible_hasta_que_el_motor_responde(self):
        self.pedir("almacenes-siman", [{"nombre": "principal", "motor": "postgresql", "prefijo": "DB"}])
        self.vuelta()
        self.assertEqual(self.estado_bases()["principal"]["estado"], "inicializando")
        self.assertFalse(self.helm_llamado(), "no se redespliega con una base que aun no responde")
        self.vuelta()
        self.assertEqual(self.estado_bases()["principal"]["estado"], "inicializando")
        self.listos[("almacenes-siman", "db-principal")] = 1
        self.vuelta()
        self.assertEqual(self.estado_bases()["principal"]["estado"], "disponible")
        self.assertTrue(self.helm_llamado(), "al quedar disponible se redespliega para inyectarla")
        self.assertEqual(self.historial()[0]["origen"], "Base principal disponible: variables inyectadas")

    def test_tope_de_tiempo(self):
        self.pedir("almacenes-siman", [{"nombre": "principal", "motor": "mysql", "prefijo": "DB"}])
        self.vuelta()
        self.w.TIEMPO_BASE = -1
        self.vuelta()
        info = self.estado_bases()["principal"]
        self.assertEqual(info["estado"], "error")
        self.assertIn("insufficient memory", info["mensaje"])
        self.assertFalse(self.helm_llamado())

    def test_la_contrasena_no_llega_a_ningun_values(self):
        self.pedir("almacenes-siman", [{"nombre": "principal", "motor": "postgresql", "prefijo": "DB"}])
        self.vuelta()
        self.listos[("almacenes-siman", "db-principal")] = 1
        self.vuelta()
        with open(os.path.join(self.w.BASES, "almacenes-siman", "principal.json"), encoding="utf-8") as fh:
            clave = json.load(fh)["PASSWORD"]
        secreto = self.cluster[("almacenes-siman", "Secret", "db-principal")]
        self.assertEqual(secreto["stringData"]["PASSWORD"], clave)
        for _, entrada in self.kubectl:
            pass
        argv = " ".join(" ".join(c) for c, _ in self.kubectl)
        self.assertNotIn(clave, argv, "la contrasena viajo en la linea de comandos")
        with open(os.path.join(self.w.RAIZ, "almacenes-siman", "values.yaml"), encoding="utf-8") as fh:
            self.assertNotIn(clave, fh.read())
        helm = self.values_de_helm()[-1]
        self.assertNotIn(clave, helm)
        self.assertIn('basesDeDatos:\n  - secreto: "db-principal"\n    prefijo: "DB"', helm)
        # El chart convierte cada entrada en seis variables por secretKeyRef.
        with open(os.path.join(CHART, "templates", "deployment.yaml"), encoding="utf-8") as fh:
            plantilla = fh.read()
        self.assertIn("secretKeyRef:", plantilla)
        self.assertIn('list "HOST" "PORT" "NAME" "USER" "PASSWORD" "URL"', plantilla)
        self.assertNotIn("PASSWORD }}", plantilla.replace('"PASSWORD"', ""))
        esperado = ["DB_" + k for k in CLAVES]
        self.assertEqual(self.w.variables_de("DB"), esperado)

    def test_al_eliminar_se_borra_todo_y_se_retiran_las_variables(self):
        self.pedir("almacenes-siman", [{"nombre": "principal", "motor": "postgresql", "prefijo": "DB"}])
        self.vuelta()
        self.listos[("almacenes-siman", "db-principal")] = 1
        self.vuelta()
        self.llamadas.clear()
        self.pedir("almacenes-siman", [])
        self.vuelta()
        restos = [k for k in self.cluster if k[0] == "almacenes-siman"]
        self.assertEqual(restos, [], "quedaron objetos de la base: %s" % restos)
        self.assertNotIn("principal", self.estado_bases())
        self.assertFalse(os.path.exists(os.path.join(self.w.BASES, "almacenes-siman", "principal.json")))
        helm = self.values_de_helm()
        self.assertTrue(helm, "se debe redesplegar para retirar las variables")
        self.assertIn("basesDeDatos: []", helm[-1])
        self.assertEqual(self.historial()[0]["origen"], "Base principal eliminada")
        borrados = [c for c, _ in self.kubectl if c[1] == "delete"]
        self.assertTrue(any("pvc" in c for c in borrados), "el volumen no se borro")

    def test_bases_json_no_decide_el_namespace(self):
        self.pedir("almacenes-siman", [{"nombre": "principal", "motor": "postgresql", "prefijo": "DB",
                                        "namespace": "super-selectos"}])
        self.vuelta()
        for cmd, entrada in self.kubectl:
            self.assertNotIn("super-selectos", " ".join(cmd))
            self.assertNotIn("super-selectos", entrada or "")
        self.assertIn(("almacenes-siman", "StatefulSet", "db-principal"), self.cluster)
        self.assertEqual(self.w.leer_estado_bases("super-selectos"), {})

    def test_archivo_roto_no_borra_bases(self):
        self.pedir("almacenes-siman", [{"nombre": "principal", "motor": "postgresql", "prefijo": "DB"}])
        self.vuelta()
        with open(os.path.join(self.w.RAIZ, "almacenes-siman", "bases.json"), "w") as fh:
            fh.write("{roto")
        self.vuelta()
        self.assertIn(("almacenes-siman", "StatefulSet", "db-principal"), self.cluster)

    def test_limite_y_nombres_invalidos(self):
        for bases in ([{"nombre": n, "motor": "postgresql", "prefijo": p}
                       for n, p in (("uno", "A"), ("dos", "B"), ("tres", "C"))],
                      [{"nombre": "../x", "motor": "postgresql", "prefijo": "DB"}],
                      [{"nombre": "Mayus", "motor": "postgresql", "prefijo": "DB"}],
                      [{"nombre": "ok-1", "motor": "oracle", "prefijo": "DB"}]):
            self.pedir("almacenes-siman", bases)
            self.assertIsNone(self.w.leer_bases_deseadas(os.path.join(self.w.RAIZ, "almacenes-siman")))
        self.vuelta()
        self.assertFalse([c for c, _ in self.kubectl if c[1] == "apply"])


class Prefijos(BasesBase):
    def setUp(self):
        super().setUp()
        self.estado = {}

    def test_prefijo_por_defecto(self):
        self.cliente("almacenes-siman", values(app="siman"))
        self.pedir("almacenes-siman", [{"nombre": "principal", "motor": "postgresql"}])
        self.vuelta()
        self.listos[("almacenes-siman", "db-principal")] = 1
        self.vuelta()
        self.assertEqual(sorted(self.w.variables_inyectadas("almacenes-siman")),
                         sorted(["DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_URL"]))

    def test_prefijos_invalidos_o_duplicados(self):
        carpeta = os.path.join(self.w.RAIZ, "almacenes-siman")
        for prefijo in ("db", "DB-X", "", "D" * 21, "DB_", "_DB", "1DB"):
            self.pedir("almacenes-siman", [{"nombre": "principal", "motor": "postgresql", "prefijo": prefijo}])
            self.assertIsNone(self.w.leer_bases_deseadas(carpeta), prefijo)
        self.pedir("almacenes-siman", [{"nombre": "uno", "motor": "postgresql", "prefijo": "DB"},
                                       {"nombre": "dos", "motor": "mysql", "prefijo": "DB"}])
        self.assertIsNone(self.w.leer_bases_deseadas(carpeta))

    def test_choque_con_una_variable_del_cliente_al_crear(self):
        texto = values(app="siman").replace("env: []", 'env:\n  - name: "DB_HOST"\n    value: "x"')
        self.cliente("almacenes-siman", texto)
        self.pedir("almacenes-siman", [{"nombre": "principal", "motor": "postgresql", "prefijo": "DB"}])
        self.vuelta()
        info = self.estado_bases()["principal"]
        self.assertEqual(info["estado"], "error")
        self.assertIn("DB_HOST", info["mensaje"])
        self.assertFalse([c for c, _ in self.kubectl if c[1] == "apply"], "no debe crear la base")

    def test_choque_con_una_base_disponible_al_desplegar(self):
        self.cliente("almacenes-siman", values(app="siman"))
        self.pedir("almacenes-siman", [{"nombre": "principal", "motor": "postgresql", "prefijo": "DB"}])
        self.vuelta()
        self.listos[("almacenes-siman", "db-principal")] = 1
        self.vuelta()
        ruta = self.cliente("almacenes-siman",
                            values(app="siman").replace("env: []", 'env:\n  - name: "DB_PASSWORD"\n    value: "x"'))
        ok, entrada = self.desplegar("almacenes-siman", ruta)
        self.assertFalse(ok)
        self.assertTrue(any("DB_PASSWORD" in x and "principal" in x for x in entrada["detalle"]), entrada)

    def test_el_cliente_no_puede_escribir_basesDeDatos(self):
        texto = values(app="siman") + 'basesDeDatos:\n  - secreto: "db-ajena"\n'
        d, errores = self.w.interpretar_values(texto)
        self.assertIsNone(d)
        self.assertTrue(errores)


class PanelBases(unittest.TestCase):
    def setUp(self):
        self.b = cargar("consola_bases")
        self.tmp = tempfile.mkdtemp(prefix="paas-bases-")
        self.b.BASES = os.path.join(self.tmp, "admin")
        self.perfiles = {}
        for usuario, ns in (("a", "super-selectos"), ("b", "almacenes-siman")):
            carpeta = os.path.join(self.tmp, "clientes", ns)
            os.makedirs(carpeta)
            with open(os.path.join(carpeta, "values.yaml"), "w", encoding="utf-8") as fh:
                fh.write(values(app=ns))
            self.perfiles[usuario] = {"usuario": usuario, "namespace": ns, "csrf": "t",
                                      "archivo": os.path.join(carpeta, "values.yaml"),
                                      "base": "/proyectos/" + ns}
        # super-selectos ya tiene una base disponible con sus credenciales
        os.makedirs(os.path.join(self.b.BASES, "super-selectos"))
        with open(os.path.join(self.b.BASES, "super-selectos", "estado.json"), "w") as fh:
            json.dump({"bases": {"ventas": {"estado": "disponible", "motor": "postgresql", "prefijo": "DB"}}}, fh)
        with open(os.path.join(self.b.BASES, "super-selectos", "ventas.json"), "w") as fh:
            json.dump({"HOST": "h", "PORT": 5432, "NAME": "ventas", "USER": "app", "PASSWORD": "secreta-de-a",
                       "URL": "postgresql://app:secreta-de-a@h:5432/ventas"}, fh)
        with open(os.path.join(os.path.dirname(self.perfiles["a"]["archivo"]), "bases.json"), "w") as fh:
            json.dump({"bases": [{"nombre": "ventas", "motor": "postgresql", "prefijo": "DB"}]}, fh)

    def form(self, **campos):
        return {k: [v] for k, v in campos.items()}

    def test_crear_solo_escribe_en_la_carpeta_de_la_sesion(self):
        errores = self.b.crear(self.perfiles["b"], self.form(nombre="principal", motor="postgresql", prefijo="DB",
                                                             namespace="super-selectos",
                                                             archivo="../super-selectos/values.yaml"))
        self.assertEqual(errores, [])
        with open(os.path.join(os.path.dirname(self.perfiles["b"]["archivo"]), "bases.json")) as fh:
            self.assertEqual([x["nombre"] for x in json.load(fh)["bases"]], ["principal"])
        with open(os.path.join(os.path.dirname(self.perfiles["a"]["archivo"]), "bases.json")) as fh:
            self.assertEqual([x["nombre"] for x in json.load(fh)["bases"]], ["ventas"])

    def test_no_se_leen_credenciales_de_otro_inquilino(self):
        for nombre in ("ventas", "../super-selectos/ventas", "..", "ventas.json"):
            r = self.b.vista_base(self.perfiles["b"], {}, nombre)
            self.assertIsNone(r, nombre)
        html = self.b.vista_bases(self.perfiles["b"], {}, {})
        self.assertNotIn("secreta-de-a", html)
        self.assertNotIn("ventas", html)
        propia = self.b.vista_base(self.perfiles["a"], {}, "ventas")
        self.assertIn("secreta-de-a", propia, "el duenio si ve su contrasena")

    def test_inicializando_no_se_muestra_como_lista(self):
        os.makedirs(os.path.join(self.b.BASES, "almacenes-siman"))
        with open(os.path.join(self.b.BASES, "almacenes-siman", "estado.json"), "w") as fh:
            json.dump({"bases": {"principal": {"estado": "inicializando", "motor": "mysql", "prefijo": "DB"}}}, fh)
        with open(os.path.join(self.b.BASES, "almacenes-siman", "principal.json"), "w") as fh:
            json.dump({"PASSWORD": "aun-no"}, fh)
        self.b.crear(self.perfiles["b"], self.form(nombre="principal", motor="mysql", prefijo="DB"))
        with open(os.path.join(os.path.dirname(self.perfiles["b"]["archivo"]), "bases.json"), "w") as fh:
            json.dump({"bases": [{"nombre": "principal", "motor": "mysql", "prefijo": "DB"}]}, fh)
        html = self.b.vista_bases(self.perfiles["b"], {}, {})
        self.assertIn("Inicializando", html)
        self.assertNotIn("Disponible", html)
        detalle = self.b.vista_base(self.perfiles["b"], {}, "principal")
        self.assertNotIn("aun-no", detalle, "no se muestran credenciales antes de tiempo")

    def test_limite_prefijos_y_choques(self):
        p = self.perfiles["b"]
        self.assertTrue(self.b.crear(p, self.form(nombre="x", motor="postgresql", prefijo="DB")))
        for prefijo in ("db", "DB-X", "D" * 21, "DB_"):
            self.assertTrue(self.b.crear(p, self.form(nombre="principal", motor="postgresql", prefijo=prefijo)),
                            prefijo)
        self.assertEqual(self.b.crear(p, self.form(nombre="uno", motor="postgresql", prefijo="")), [])
        dup = self.b.crear(p, self.form(nombre="dos", motor="mysql", prefijo="DB"))
        self.assertTrue(any("prefijo" in e for e in dup), dup)
        self.assertEqual(self.b.crear(p, self.form(nombre="dos", motor="mysql", prefijo="OTRA")), [])
        tope = self.b.crear(p, self.form(nombre="tres", motor="mysql", prefijo="TRES"))
        self.assertTrue(any("admite" in e for e in tope), tope)
        with open(p["archivo"], "w", encoding="utf-8") as fh:
            fh.write(values(app="b").replace("env: []", 'env:\n  - name: "API_HOST"\n    value: "x"'))
        os.remove(os.path.join(os.path.dirname(p["archivo"]), "bases.json"))
        choque = self.b.crear(p, self.form(nombre="api", motor="mysql", prefijo="API"))
        self.assertTrue(any("API_HOST" in e for e in choque), choque)

    def test_eliminar_exige_confirmacion_y_es_propio(self):
        p = self.perfiles["b"]
        self.b.crear(p, self.form(nombre="principal", motor="postgresql", prefijo="DB"))
        self.assertTrue(self.b.eliminar(p, "principal", self.form(confirmar="otra")))
        self.assertTrue(self.b.eliminar(p, "ventas", self.form(confirmar="ventas")), "no puede borrar la de a")
        self.assertEqual(self.b.eliminar(p, "principal", self.form(confirmar="principal")), [])
        with open(os.path.join(os.path.dirname(self.perfiles["a"]["archivo"]), "bases.json")) as fh:
            self.assertEqual(len(json.load(fh)["bases"]), 1)

    def test_sin_guion_largo(self):
        p = self.perfiles["a"]
        for html in (self.b.vista_bases(p, {}, {}), self.b.vista_base(p, {}, "ventas"),
                     self.b.vista_bases(self.perfiles["b"], {}, {}), self.b.CSS, self.b.JS):
            self.assertNotIn("\u2014", html)


# ============================================================ comprobacion de salud
class Salud(WatcherBase):
    def test_values_sin_salud_usa_los_valores_por_defecto(self):
        ruta = self.cliente("almacenes-siman", values(app="siman"))
        ok, entrada = self.desplegar("almacenes-siman", ruta)
        self.assertTrue(ok, entrada)
        self.assertIn('salud:\n  ruta: "/"\n  puerto: 80', self.values_de_helm()[0])

    def test_salud_propia_llega_a_helm(self):
        ruta = self.cliente("almacenes-siman", values(app="siman") + 'salud:\n  ruta: "/salud"\n  puerto: 8080\n')
        ok, entrada = self.desplegar("almacenes-siman", ruta)
        self.assertTrue(ok, entrada)
        self.assertIn('salud:\n  ruta: "/salud"\n  puerto: 8080', self.values_de_helm()[0])

    def test_ruta_y_puerto_invalidos(self):
        for bloque in ('salud:\n  ruta: "salud"\n  puerto: 0\n', 'salud:\n  ruta: "/a b"\n  puerto: 0\n',
                       'salud:\n  ruta: "/x?y=1"\n  puerto: 0\n', 'salud:\n  ruta: "/"\n  puerto: 70000\n'):
            self.llamadas.clear()
            ruta = self.cliente("almacenes-siman", values(app="siman") + bloque)
            ok, _ = self.desplegar("almacenes-siman", ruta)
            self.assertFalse(ok, bloque)
            self.assertFalse(self.helm_llamado(), bloque)

    def test_las_sondas_estan_en_el_chart(self):
        with open(os.path.join(CHART, "templates", "deployment.yaml"), encoding="utf-8") as fh:
            t = fh.read()
        for sonda in ("readinessProbe", "livenessProbe"):
            self.assertIn(sonda, t)
        self.assertIn(".Values.salud.puerto | default .Values.containerPort", t)

    def test_timeout_de_helm_queda_en_error_con_el_motivo(self):
        ruta = self.cliente("almacenes-siman", values(app="siman") + 'salud:\n  ruta: "/salud"\n  puerto: 0\n')
        base = self._ejecutar

        def falla(cmd, **kw):
            if cmd[0] == "helm":
                return types.SimpleNamespace(returncode=1, stdout="", stderr=(
                    "Error: UPGRADE FAILED: release tienda-siman failed, and has been rolled back due to "
                    "atomic being set: timed out waiting for the condition"))
            return base(cmd, **kw)
        self.w.subprocess.run = falla
        estado = {}
        self.w.atender("almacenes-siman", self.w.CLIENTES["almacenes-siman"], estado)
        with open(os.path.join(self.w.RAIZ, "almacenes-siman", "historial.json"), encoding="utf-8") as fh:
            ultimo = json.load(fh)[0]
        self.assertEqual(ultimo["estado"], "error")
        self.assertEqual(ultimo["motivo"], "La aplicación no pasó la comprobación de salud (/salud en el "
                                           "puerto 80) a tiempo; se mantuvo la versión anterior.")

    def test_reversion_a_una_revision_sin_salud(self):
        viejos = {"appName": "siman", "image": {"repository": "nginx", "tag": "alpine", "pullPolicy": "IfNotPresent"},
                  "replicaCount": 1, "autoscaling": {"enabled": True, "minReplicas": 1, "maxReplicas": 2,
                                                     "targetCPU": 70},
                  "env": [], "containerPort": 80,
                  "dominio": {"base": "paas.local", "propio": "", "tls": False, "emisor": ""},
                  "rateLimit": {"enabled": True, "peticionesPorMinuto": 100, "conexionesSimultaneas": 5}}
        d = self.w._values_como_cliente(viejos)
        self.assertEqual(d["salud"], {"ruta": "/", "puerto": 80})


if __name__ == "__main__":
    unittest.main()


class EstadoIlegibleDelPanel(unittest.TestCase):
    """Sin poder leer el estado: el motivo queda en la bitacora y, sin bases pedidas, estado vacio."""

    def setUp(self):
        import io
        import contextlib
        self.io, self.contextlib = io, contextlib
        self.b = cargar("consola_bases")
        self.tmp = tempfile.mkdtemp(prefix="paas-bases-ilegible-")
        self.b.BASES = os.path.join(self.tmp, "bases")
        os.makedirs(os.path.join(self.b.BASES, "almacenes-siman"))
        with open(os.path.join(self.b.BASES, "almacenes-siman", "estado.json"), "w") as fh:
            fh.write("{}")
        self.archivo = os.path.join(self.tmp, "values.yaml")
        open(self.archivo, "w").close()
        self.perfil = {"usuario": "b", "namespace": "almacenes-siman", "archivo": self.archivo, "csrf": "x",
                       "base": "/proyectos/tienda-siman"}
        abrir = os.open

        def sin_permiso(ruta, *a, **k):
            if str(ruta).endswith("estado.json"):
                raise PermissionError(13, "Permission denied")
            return abrir(ruta, *a, **k)
        self.b.os.open = sin_permiso
        self.addCleanup(setattr, self.b.os, "open", abrir)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _vista(self):
        salida = self.io.StringIO()
        with self.contextlib.redirect_stderr(salida):
            html = self.b.vista_bases(self.perfil, {}, {})
        return html, salida.getvalue()

    def test_sin_bases_muestra_el_estado_vacio_y_registra_el_motivo(self):
        html, bitacora = self._vista()
        self.assertNotIn("No se pudo leer el estado de las bases", html)
        self.assertIn('action="/proyectos/tienda-siman/bases"', html, "falta el formulario para crear")
        self.assertIn("estado.json", bitacora)
        self.assertIn("Permission denied", bitacora)

    def test_con_bases_pedidas_el_fallo_se_muestra_y_se_registra(self):
        with open(os.path.join(self.tmp, "bases.json"), "w", encoding="utf-8") as fh:
            json.dump({"bases": [{"nombre": "inventario", "motor": "postgresql", "prefijo": "DB"}]}, fh)
        html, bitacora = self._vista()
        self.assertIn("No se pudo leer el estado de las bases", html)
        self.assertIn("Permission denied", bitacora)


class BasesJsonInvalido(WatcherBase):
    """El watcher dice que encontro y que esperaba, y no repite el aviso en cada vuelta."""

    def _bases_json(self, contenido):
        carpeta = os.path.join(self.w.RAIZ, "almacenes-siman")
        os.makedirs(carpeta, exist_ok=True)
        with open(os.path.join(carpeta, "bases.json"), "w", encoding="utf-8") as fh:
            fh.write(contenido)
        return carpeta

    def test_motivos_concretos(self):
        casos = [("{", "no es JSON valido"),
                 ('{"otra": 1}', 'falta la lista "bases"'),
                 ('{"bases": [{"nombre": "inv", "motor": "oracle"}]}', "motor 'oracle'"),
                 ('{"bases": [{"nombre": "Inv", "motor": "postgresql"}]}', "nombre 'Inv'"),
                 ('{"bases": [{"nombre": "inv", "motor": "postgresql", "prefijo": "db"}]}', "prefijo 'db'")]
        for contenido, esperado in casos:
            d, motivo = self.w.diagnosticar_bases_deseadas(self._bases_json(contenido))
            self.assertIsNone(d)
            self.assertIn(esperado, motivo, contenido)

    def test_archivo_ilegible_explica_como_corregirlo(self):
        carpeta = self._bases_json('{"bases": []}')
        original = self.w.leer_regular

        def sin_permiso(ruta, maximo):
            raise ValueError("no se pudo abrir bases.json (Permission denied)")
        self.w.leer_regular = sin_permiso
        try:
            d, motivo = self.w.diagnosticar_bases_deseadas(carpeta)
        finally:
            self.w.leer_regular = original
        self.assertIsNone(d)
        self.assertIn("Permission denied", motivo)
        self.assertIn("paas-edicion", motivo)
        self.assertIn("acceso", motivo)
        self.assertNotIn("no es JSON", motivo)

    def test_el_aviso_no_se_repite_en_cada_vuelta(self):
        avisos = []
        self.w.registrar = avisos.append
        self.w._avisos_bases.clear()
        carpeta = self._bases_json("{")
        for _ in range(5):
            self.w.reconciliar_bases("almacenes-siman", self.w.CLIENTES["almacenes-siman"], carpeta)
        self.assertEqual(len([a for a in avisos if "bases.json" in a]), 1, avisos)
        self._bases_json('{"bases": []}')
        self.w.reconciliar_bases("almacenes-siman", self.w.CLIENTES["almacenes-siman"], carpeta)
        self.assertTrue(any("vuelve a ser valido" in a for a in avisos), avisos)


@unittest.skipUnless(hasattr(os, "fchmod"), "os.fchmod solo existe en POSIX (Linux)")
class PermisosDeLosArchivosDelPanel(unittest.TestCase):
    def test_bases_json_queda_legible_para_el_watcher(self):
        b = cargar("consola_bases")
        tmp = tempfile.mkdtemp(prefix="paas-permisos-")
        try:
            archivo = os.path.join(tmp, "values.yaml")
            open(archivo, "w").close()
            b._escribir_deseadas({"archivo": archivo}, [])
            modo = os.stat(os.path.join(tmp, "bases.json")).st_mode & 0o777
            self.assertEqual(modo, 0o640, oct(modo))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class GrupoDelPanelEnElEstado(WatcherBase):
    """Cada carpeta y archivo de estado nuevo lleva el grupo del panel, sin depender del setgid."""

    def test_carpeta_y_archivos_de_un_inquilino_nuevo(self):
        grupos = []
        self.w.gid_panel = lambda: 4242
        chown_original = getattr(self.w.os, "chown", None)
        fchown_original = getattr(self.w.os, "fchown", None)
        self.w.os.chown = lambda ruta, uid, gid, **k: grupos.append((os.path.basename(ruta), gid))
        self.w.os.fchown = lambda fd, uid, gid: grupos.append(("fd", gid))
        try:
            self.w.guardar_estado_bases("super-selectos", {"inv": {"estado": "creando"}})
        finally:
            for nombre, original in (("chown", chown_original), ("fchown", fchown_original)):
                if original is None:
                    delattr(self.w.os, nombre)
                else:
                    setattr(self.w.os, nombre, original)
        self.assertIn(("super-selectos", 4242), grupos, "la carpeta nueva no recibio el grupo del panel")
        self.assertIn(("fd", 4242), grupos, "estado.json no recibio el grupo del panel")
