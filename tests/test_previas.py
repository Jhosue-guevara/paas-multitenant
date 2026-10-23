"""
Pruebas de las vistas previas de los pull requests.

La API de GitHub, kubectl, helm, docker y minikube se simulan: nada sale a
Internet ni toca un cluster.

    python -m unittest tests.test_previas -v
"""

import json
import os
import re
import time
import unittest

from tests.test_seguridad import DOCKERFILE, WatcherBase, cargar, values

URL = "https://github.com/Jhosue-guevara/siman-inventario"
SLUG = "Jhosue-guevara/siman-inventario"
SHA_A = "a" * 40
SHA_B = "b" * 40
NS = "almacenes-siman"


def pr(n, ref="mejora-catalogo", sha=SHA_A, fork=False, titulo="Agrega el catalogo", autor="jhosue"):
    return {"number": n, "title": titulo, "user": {"login": autor},
            "head": {"ref": ref, "sha": sha, "repo": {"full_name": "tercero/siman-inventario" if fork else SLUG}},
            "base": {"repo": {"full_name": SLUG}}}


class PreviasBase(WatcherBase):
    def setUp(self):
        super().setUp()
        self.p = self.w.previas
        self.assertIsNotNone(self.p, "watcher.py no cargo previas.py")
        self.p.PREVIAS = os.path.join(self.admin, "previas")
        self.p.REVISION_PREVIAS = 0
        self.w.BASES = os.path.join(self.admin, "bases")
        self.abiertos = [pr(12)]
        self.respuesta = None            # (codigo, restantes, reinicio) forzados
        self.consultas = []
        self.clonados = []
        self.cuota = {"pods": ("8", "2"), "services": ("4", "1"),
                      "requests.cpu": ("1", "200m"), "requests.memory": ("1Gi", "384Mi"),
                      "limits.cpu": ("2", "600m"), "limits.memory": ("2Gi", "768Mi")}
        self.p.consultar_github = self._github
        self.w.clonar_repositorio = self._clonar
        base = self._ejecutar

        def ejecutar(cmd, **kw):
            cmd = list(cmd)
            if cmd[:2] == ["helm", "uninstall"]:
                self.llamadas.append({"cmd": cmd})
                return self._resultado()
            if cmd[:3] == [self.w.KUBECTL, "get", "resourcequota"]:
                self.llamadas.append({"cmd": cmd})
                st = {"hard": {k: v[0] for k, v in self.cuota.items()},
                      "used": {k: v[1] for k, v in self.cuota.items()}}
                return self._resultado(salida=json.dumps({"items": [{"status": st}]}))
            if cmd[:3] == [self.w.KUBECTL, "get", "deployment,service,ingress"]:
                self.llamadas.append({"cmd": cmd})
                return self._resultado(salida="")
            if "image" in cmd and "rm" in cmd:
                self.llamadas.append({"cmd": cmd})
                return self._resultado()
            return base(cmd, **kw)
        self.w.subprocess.run = ejecutar
        self.p.subprocess.run = ejecutar

    # ---------------------------------------------------------------- simulaciones
    def _github(self, slug, etag):
        self.consultas.append((slug, etag))
        if self.respuesta:
            codigo, restantes, reinicio = self.respuesta
            return codigo, None, etag, restantes, reinicio
        return 200, json.loads(json.dumps(self.abiertos)), '"etag-%d"' % len(self.consultas), "50", None

    def _clonar(self, url, rama, destino):
        self.clonados.append((url, rama))
        os.makedirs(destino, exist_ok=True)
        with open(os.path.join(destino, "Dockerfile"), "wb") as fh:
            fh.write(DOCKERFILE)
        sha = next((x["head"]["sha"] for x in self.abiertos if x["head"]["ref"] == rama), SHA_A)
        return sha, "Agrega el catalogo"

    # ---------------------------------------------------------------- ayudas
    def preparar(self, cliente="almacenes-siman", app="siman", activas=True, url=URL, env=None):
        texto = values(app=app)
        if env:
            texto = texto.replace("env: []", "env:\n" + "".join(
                '  - name: "%s"\n    value: "%s"\n' % (n, v) for n, v in env).rstrip("\n"))
        ruta = self.cliente(cliente, texto)
        carpeta = os.path.dirname(ruta)
        with open(os.path.join(carpeta, "repositorio.json"), "w", encoding="utf-8") as fh:
            json.dump({"actual": {"url": url, "rama": "", "auto": True}}, fh)
        self.activar(cliente, activas)
        return carpeta

    def activar(self, cliente, activas=True, extra=None):
        datos = {"activas": activas}
        datos.update(extra or {})
        with open(os.path.join(self.w.RAIZ, cliente, "previas.json"), "w", encoding="utf-8") as fh:
            json.dump(datos, fh)

    def vuelta(self, cliente="almacenes-siman"):
        self.p.atender(self.w, cliente, self.w.CLIENTES[cliente])

    def estado(self, ns=NS):
        with open(os.path.join(self.p.PREVIAS, ns + ".json"), encoding="utf-8") as fh:
            return json.load(fh)

    def helm(self, sub):
        return [c["cmd"] for c in self.llamadas if c["cmd"][:2] == ["helm", sub]]

    def registro(self):
        try:
            with open(self.w.REGISTRO_DOMINIOS, encoding="utf-8") as fh:
                return json.load(fh)["hosts"]
        except FileNotFoundError:
            return {}


# ============================================================ despliegue
class DespliegueDeVistasPrevias(PreviasBase):

    def test_pr_del_mismo_repositorio_se_despliega_aparte(self):
        self.preparar(env=[("API_URL", "https://api.siman.sv"), ("DB_HOST", "bd-siman"),
                           ("DATABASE_URL", "postgres://x"), ("PGPASSWORD", "secreto")])
        self.vuelta()
        instalaciones = self.helm("upgrade")
        self.assertEqual(len(instalaciones), 1)
        cmd = instalaciones[0]
        self.assertEqual(cmd[3], "tienda-siman-pr-12", "release aparte del de produccion")
        self.assertEqual(cmd[cmd.index("--namespace") + 1], NS)
        v = self.values_de_helm()[0]
        self.assertIn('appName: "siman-pr-12"', v)
        self.assertIn("replicaCount: 1", v)
        self.assertIn("  enabled: false", v)
        self.assertIn("basesDeDatos: []", v)
        self.assertIn('propio: ""', v)
        self.assertIn("tls: false", v)
        self.assertIn("recursos:", v)
        self.assertIn('cpu: "50m"', v)
        self.assertIn("API_URL", v, "las variables de entorno se heredan")
        for n in ("DB_HOST", "DATABASE_URL", "PGPASSWORD", "postgres://", "secreto"):
            self.assertNotIn(n, v, "una vista previa no debe recibir datos de la base de produccion")
        build = self.docker_llamado()[0]["cmd"]
        self.assertEqual(build[build.index("--tag") + 1], "paas/%s/siman-pr-12:git-%s" % (NS, SHA_A[:12]))
        p = self.estado()["previas"]["12"]
        self.assertEqual(p["estado"], "activa")
        self.assertEqual(p["subdominio"], "siman-pr-12.paas.local")
        self.assertEqual(p["url_pr"], "https://github.com/%s/pull/12" % SLUG)
        self.assertEqual(self.registro()["siman-pr-12.paas.local"]["inquilino"], NS)
        self.assertEqual(self.clonados, [(URL, "mejora-catalogo")])
        self.assertFalse(self.almacen, "la imagen no queda en el Docker de construccion")

    def test_el_despliegue_de_produccion_no_libera_el_subdominio_de_la_vista_previa(self):
        self.preparar()
        self.vuelta()
        self.w.reservar_dominios(["siman.paas.local"], NS)
        self.assertIn("siman-pr-12.paas.local", self.registro())

    def test_pr_cerrado_no_deja_nada(self):
        self.preparar()
        self.vuelta()
        self.abiertos = []
        self.vuelta()
        desinstalar = self.helm("uninstall")
        self.assertEqual(len(desinstalar), 1)
        self.assertEqual(desinstalar[0][2], "tienda-siman-pr-12")
        self.assertEqual(desinstalar[0][desinstalar[0].index("--namespace") + 1], NS)
        self.assertNotIn("siman-pr-12.paas.local", self.registro())
        quitadas = [c["cmd"] for c in self.llamadas if "rm" in c["cmd"] and "image" in c["cmd"]]
        self.assertTrue(any("paas/%s/siman-pr-12:git-" % NS in " ".join(c) for c in quitadas))
        self.assertEqual(self.estado()["previas"], {})

    def test_un_commit_nuevo_reconstruye_y_quita_la_imagen_anterior(self):
        self.preparar()
        self.vuelta()
        self.abiertos = [pr(12, sha=SHA_B)]
        self.vuelta()
        self.assertEqual(len(self.helm("upgrade")), 2)
        quitadas = [" ".join(c["cmd"]) for c in self.llamadas if "rm" in c["cmd"] and "image" in c["cmd"]]
        self.assertTrue(any("git-" + SHA_A[:12] in q for q in quitadas))
        self.vuelta()
        self.assertEqual(len(self.helm("upgrade")), 2, "el mismo commit no se reconstruye")

    def test_un_fork_no_se_despliega(self):
        self.preparar()
        self.abiertos = [pr(7, fork=True)]
        self.vuelta()
        self.assertFalse(self.docker_llamado())
        self.assertFalse(self.helm("upgrade"))
        p = self.estado()["previas"]["7"]
        self.assertEqual(p["estado"], "fork")
        self.assertIn("fork", p["motivo"])

    def test_tope_de_tres_simultaneas(self):
        self.preparar()
        self.abiertos = [pr(n, ref="rama-%d" % n) for n in (1, 2, 3, 4)]
        for _ in range(6):
            self.vuelta()
        previas = self.estado()["previas"]
        self.assertEqual(sorted(k for k, p in previas.items() if p["estado"] == "activa"), ["1", "2", "3"])
        self.assertEqual(previas["4"]["estado"], "rechazada")
        self.assertIn("tope de 3", previas["4"]["motivo"])
        self.assertEqual(len(self.helm("upgrade")), 3)

    def test_sin_cuota_se_rechaza_con_el_motivo(self):
        self.preparar()
        self.cuota["pods"] = ("8", "8")
        self.vuelta()
        self.assertFalse(self.docker_llamado())
        self.assertFalse(self.helm("upgrade"))
        p = self.estado()["previas"]["12"]
        self.assertEqual(p["estado"], "rechazada")
        self.assertIn("pods", p["motivo"])
        self.cuota["services"] = ("4", "4")
        self.cuota["pods"] = ("8", "2")
        self.vuelta()
        self.assertIn("services", self.estado()["previas"]["12"]["motivo"])

    def test_una_construccion_por_vuelta(self):
        self.preparar()
        self.abiertos = [pr(1, ref="a"), pr(2, ref="b")]
        self.vuelta()
        self.assertEqual(len(self.docker_llamado()), 1)
        self.assertEqual(self.estado()["previas"]["2"]["estado"], "pendiente")


# ============================================================ GitHub
class ConsultasAGitHub(PreviasBase):

    def test_etag_304_no_hace_trabajo(self):
        self.preparar()
        self.vuelta()
        self.respuesta = (304, "49", None)
        antes = len(self.llamadas)
        self.vuelta()
        self.assertEqual(self.consultas[-1][1], '"etag-1"', "debe mandar If-None-Match con el ETag")
        self.assertFalse([c for c in self.llamadas[antes:] if c["cmd"][0] in ("helm", "docker")])

    def test_con_poco_cupo_espera(self):
        self.preparar()
        self.respuesta = (200, "3", str(int(time.time()) + 600))
        self.p.consultar_github = lambda slug, etag: (self.consultas.append((slug, etag)) or
                                                      (200, [pr(12)], '"x"', "3", str(int(time.time()) + 600)))
        self.vuelta()
        self.vuelta()
        self.vuelta()
        self.assertEqual(len(self.consultas), 1, "con poco cupo no se vuelve a consultar hasta el reinicio")

    def test_cada_cinco_minutos(self):
        self.p.REVISION_PREVIAS = 300
        self.preparar()
        self.vuelta()
        self.vuelta()
        self.assertEqual(len(self.consultas), 1)

    def test_el_repositorio_sale_de_la_conexion(self):
        self.preparar()
        self.activar("almacenes-siman", extra={"repositorio": "atacante/otro", "url": "https://github.com/a/b"})
        self.vuelta()
        self.assertEqual({c[0] for c in self.consultas}, {SLUG})
        self.assertEqual({c[0] for c in self.clonados}, {URL})

    def test_conexion_no_valida_no_consulta(self):
        self.preparar(url="https://gitlab.com/a/b")
        self.vuelta()
        self.assertFalse(self.consultas)
        self.assertFalse(self.helm("upgrade"))

    def test_textos_de_github_se_acotan(self):
        self.preparar()
        self.abiertos = [pr(12, titulo="x" * 500 + "\n<b>", autor="evil user")]
        self.vuelta()
        p = self.estado()["previas"]["12"]
        self.assertLessEqual(len(p["titulo"]), 200)
        self.assertNotIn("\n", p["titulo"])
        self.assertEqual(p["autor"], "desconocido")

    def test_rama_con_formato_invalido(self):
        self.preparar()
        self.abiertos = [pr(12, ref="--upload-pack=touch /tmp/x")]
        self.vuelta()
        self.assertFalse(self.clonados)
        self.assertEqual(self.estado()["previas"]["12"]["estado"], "error")


# ============================================================ interruptor y eliminacion
class InterruptorYEliminacion(PreviasBase):

    def test_desactivar_elimina_todas(self):
        self.preparar()
        self.abiertos = [pr(1, ref="a"), pr(2, ref="b")]
        self.vuelta()
        self.vuelta()
        self.activar("almacenes-siman", False)
        self.vuelta()
        self.assertEqual(sorted(c[2] for c in self.helm("uninstall")), ["tienda-siman-pr-1", "tienda-siman-pr-2"])
        self.assertEqual(self.estado()["previas"], {})

    def test_sin_estado_ni_interruptor_no_escribe_nada(self):
        self.preparar(activas=False)
        self.vuelta()
        self.assertFalse(os.path.exists(os.path.join(self.p.PREVIAS, NS + ".json")))
        self.assertFalse(self.consultas)

    def test_eliminar_a_mano_no_se_recrea_con_el_mismo_commit(self):
        carpeta = self.preparar()
        self.vuelta()
        with open(os.path.join(carpeta, "previas-eliminar.json"), "w", encoding="utf-8") as fh:
            json.dump({"numeros": [12]}, fh)
        self.vuelta()
        self.assertEqual(len(self.helm("uninstall")), 1)
        self.assertFalse(os.path.exists(os.path.join(carpeta, "previas-eliminar.json")))
        self.assertEqual(self.estado()["previas"]["12"]["estado"], "descartada")
        self.vuelta()
        self.assertEqual(len(self.helm("upgrade")), 1, "con el mismo commit no vuelve")
        self.abiertos = [pr(12, sha=SHA_B)]
        self.vuelta()
        self.assertEqual(len(self.helm("upgrade")), 2, "con un commit nuevo vuelve")
        self.assertEqual(self.estado()["previas"]["12"]["estado"], "activa")


# ============================================================ aislamiento entre inquilinos
class AislamientoEntreInquilinos(PreviasBase):

    def test_archivos_con_namespace_ajeno_no_afectan_al_otro(self):
        self.preparar("super-selectos", app="tienda", url="https://github.com/Jhosue-guevara/selectos-catalogo")
        self.abiertos = [pr(5)]
        self.p.consultar_github = lambda slug, etag: (200, [dict(pr(5), head={
            "ref": "mejora-catalogo", "sha": SHA_A, "repo": {"full_name": slug}})], '"e"', "50", None)
        self.vuelta("super-selectos")
        selectos = self.estado("super-selectos")
        self.assertEqual(selectos["previas"]["5"]["estado"], "activa")
        # almacenes-siman intenta apagar y eliminar las de super-selectos
        carpeta = self.preparar(activas=False)
        self.activar("almacenes-siman", True, extra={"namespace": "super-selectos", "cliente": "super-selectos"})
        with open(os.path.join(carpeta, "previas-eliminar.json"), "w", encoding="utf-8") as fh:
            json.dump({"numeros": [5], "namespace": "super-selectos"}, fh)
        self.abiertos = []
        self.p.consultar_github = self._github
        self.llamadas.clear()
        self.vuelta()
        self.assertEqual(self.estado("super-selectos")["previas"]["5"]["estado"], "activa")
        for c in self.llamadas:
            self.assertNotIn("super-selectos", c["cmd"], "un cliente actuo sobre otro inquilino: %s" % c["cmd"])
            self.assertNotIn("tienda-selectos-pr-5", c["cmd"])


class PantallaDeVistasPrevias(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.c = cargar("consola_previas")
        self.tmp = tempfile.mkdtemp(prefix="paas-previas-panel-")
        self.c.PREVIAS = os.path.join(self.tmp, "previas")
        os.makedirs(self.c.PREVIAS)
        self.perfiles = {}
        for usuario, ns in (("a", "super-selectos"), ("b", NS)):
            carpeta = os.path.join(self.tmp, ns)
            os.makedirs(carpeta)
            with open(os.path.join(carpeta, "values.yaml"), "w") as fh:
                fh.write("x")
            with open(os.path.join(carpeta, "repositorio.json"), "w") as fh:
                json.dump({"actual": {"url": URL}}, fh)
            with open(os.path.join(carpeta, "previas.json"), "w") as fh:
                json.dump({"activas": True}, fh)
            self.perfiles[usuario] = {"namespace": ns, "archivo": os.path.join(carpeta, "values.yaml"),
                                      "csrf": "tok", "base": "/proyectos/x"}
        self._estado("super-selectos", {"9": {"numero": 9, "titulo": "SECRETO-DE-SELECTOS", "estado": "activa",
                                              "url": "http://tienda-pr-9.paas.local", "sha": SHA_A}})
        self._estado(NS, {"12": {"numero": 12, "titulo": "<script>alert(1)</script>", "estado": "activa",
                                 "rama": "mejora", "autor": "jhosue", "sha": SHA_A,
                                 "url": "http://siman-pr-12.paas.local", "subdominio": "siman-pr-12.paas.local",
                                 "url_pr": "https://github.com/%s/pull/12" % SLUG}})

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _estado(self, ns, previas):
        with open(os.path.join(self.c.PREVIAS, ns + ".json"), "w", encoding="utf-8") as fh:
            json.dump({"previas": previas, "pulls": [], "maximo": 3, "activas": True}, fh)

    def test_un_cliente_no_ve_las_vistas_previas_de_otro(self):
        html = self.c.vista_previas(self.perfiles["b"], {}, {"namespace": ["super-selectos"]})
        self.assertNotIn("SECRETO-DE-SELECTOS", html)
        self.assertIn("siman-pr-12.paas.local", html)

    def test_no_puede_pedir_eliminar_la_de_otro(self):
        errores = self.c.pedir_eliminar(self.perfiles["b"], 9, {})
        self.assertTrue(errores)
        for ns in ("super-selectos", NS):
            self.assertFalse(os.path.exists(os.path.join(self.tmp, ns, "previas-eliminar.json")))
        for numero in ("../super-selectos/9", "9;rm", "-1", "", "1" * 9):
            self.assertTrue(self.c.pedir_eliminar(self.perfiles["b"], numero, {}), numero)

    def test_pedir_eliminar_la_propia(self):
        self.assertEqual(self.c.pedir_eliminar(self.perfiles["b"], "12", {}), [])
        with open(os.path.join(self.tmp, NS, "previas-eliminar.json")) as fh:
            self.assertEqual(json.load(fh), {"numeros": [12]})

    def test_namespace_manipulado_en_el_perfil(self):
        perfil = dict(self.perfiles["b"], namespace="../super-selectos")
        self.assertIn("No se pudo leer", self.c.vista_previas(perfil, {}, {}))

    def test_el_titulo_se_escapa(self):
        html = self.c.vista_previas(self.perfiles["b"], {}, {})
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_aviso_sin_base_de_datos(self):
        html = self.c.vista_previas(self.perfiles["b"], {}, {})
        self.assertIn("no tienen base de datos", html)

    def test_interruptor(self):
        self.assertEqual(self.c.guardar_interruptor(self.perfiles["b"], {"csrf": ["tok"]}), [])
        with open(os.path.join(self.tmp, NS, "previas.json")) as fh:
            self.assertEqual(json.load(fh), {"activas": False})
        self.assertIn("Las vistas previas están desactivadas", self.c.vista_previas(self.perfiles["b"], {}, {}))
        self.c.guardar_interruptor(self.perfiles["b"], {"activas": ["on"]})
        self.assertIn('name="activas" checked', self.c.ajustes_previas(self.perfiles["b"]))

    def test_estados_vacios(self):
        os.remove(os.path.join(self.tmp, NS, "repositorio.json"))
        self.assertIn("Conecte un repositorio", self.c.vista_previas(self.perfiles["b"], {}, {}))

    def test_sin_raya_larga(self):
        textos = [self.c.vista_previas(self.perfiles["b"], {}, {}), self.c.ajustes_previas(self.perfiles["b"]),
                  self.c.CSS, self.c.JS, self.c.AVISO_BASE]
        textos += [t for _, t in self.c.ESTADOS.values()]
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "panel",
                               "previas.py"), encoding="utf-8") as fh:
            textos.append(fh.read())
        for t in textos:
            self.assertNotIn("—", t)


del WatcherBase

if __name__ == "__main__":
    unittest.main()
