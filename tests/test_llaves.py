"""
Pruebas de las llaves de despliegue para repositorios privados.

kubectl, ssh-keygen, git y la API de GitHub son falsos: ninguna prueba sale a
la red ni toca un cluster.

    python -m unittest tests.test_llaves -v
"""

import base64
import json
import os
import shutil
import tempfile
import types
import unittest
from unittest import mock

from tests.test_seguridad import cargar, values

PRIVADA = b"-----BEGIN OPENSSH PRIVATE KEY-----\nPRIVADA-SECRETA-DE-PRUEBA-XYZ\n-----END OPENSSH PRIVATE KEY-----\n"
PUBLICA_B64 = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519" + b"k" * 36).decode()
URL = "https://github.com/Jhosue-guevara/siman-privado"
SHA = "3333333ccccccccccccccccccccccccccccccccc"
META = {"ssh_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
                     "no es una llave"]}


class Base(unittest.TestCase):
    def setUp(self):
        self.l = cargar("llaves")
        self.tmp = tempfile.mkdtemp(prefix="paas-llaves-")
        self.l.LLAVES = os.path.join(self.tmp, "admin", "llaves")
        self.l.w.RAIZ = os.path.join(self.tmp, "clientes")
        self.l.w.registrar = lambda m: None
        self.l.abrir_api = self._api
        self.api_cae = False
        self.apply_falla = False
        self.git_codigo, self.git_error = 0, ""
        self.secretos = {}
        self.argvs, self.entradas, self.temporales = [], [], []
        self.git_vio_llave = None
        self.git_env = None

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---------------- falsos
    def _api(self, url, limite=10):
        if self.api_cae:
            raise OSError("sin red")
        self.assertEqual(url, "https://api.github.com/meta")
        return json.dumps(META).encode()

    def _ejecutar(self, cmd, **kw):
        cmd = list(cmd)
        self.argvs.append(cmd)
        if kw.get("input"):
            self.entradas.append(kw["input"])
        r = lambda c=0, o="", e="": types.SimpleNamespace(returncode=c, stdout=o, stderr=e)
        if cmd[0] == "ssh-keygen":
            ruta = cmd[cmd.index("-f") + 1]
            with open(ruta, "wb") as fh:
                fh.write(PRIVADA)
            with open(ruta + ".pub", "w") as fh:
                fh.write("ssh-ed25519 %s %s\n" % (PUBLICA_B64, cmd[cmd.index("-C") + 1]))
            return r()
        if cmd[:3] == [self.l.w.KUBECTL, "apply", "-f"]:
            if self.apply_falla:
                return r(1, e="forbidden")
            s = json.loads(kw["input"])
            self.secretos[(s["metadata"]["namespace"], s["metadata"]["name"])] = s
            return r()
        if cmd[:3] == [self.l.w.KUBECTL, "get", "secret"]:
            ns = cmd[cmd.index("--namespace") + 1]
            s = self.secretos.get((ns, cmd[3]))
            return r(0, s["data"]["llave"]) if s else r(1, e="NotFound")
        if cmd[0] == self.l.w.GIT and "ls-remote" in cmd:
            env = kw.get("env") or {}
            self.git_env = env
            ssh = env.get("GIT_SSH_COMMAND", "")
            ruta = ssh.split(" -i ")[1].split(" ")[0].strip("'")
            with open(ruta, "rb") as fh:
                self.git_vio_llave = fh.read()
            if self.git_codigo:
                return r(self.git_codigo, e=self.git_error)
            return r(0, "ref: refs/heads/main\tHEAD\n%s\tHEAD\n" % SHA)
        return r(1, e="comando inesperado")

    def _mkdtemp(self, *a, **k):
        d = self._mkdtemp_real(*a, **k)
        self.temporales.append(d)
        return d

    def correr(self, fn, *args):
        self._mkdtemp_real = tempfile.mkdtemp
        with mock.patch.object(self.l.tempfile, "mkdtemp", self._mkdtemp):
            return fn(*args)

    def conf(self, cliente="almacenes-siman"):
        return self.l.w.CLIENTES[cliente]

    def carpeta(self, cliente="almacenes-siman"):
        c = os.path.join(self.l.w.RAIZ, cliente)
        os.makedirs(c, exist_ok=True)
        return c

    def todo_el_disco(self):
        """Bytes de todo lo escrito en la zona del cliente y del administrador."""
        datos = b""
        for raiz, _, nombres in os.walk(self.tmp):
            for n in nombres:
                with open(os.path.join(raiz, n), "rb") as fh:
                    datos += fh.read()
        return datos


# ============================================================ servicio
class Generacion(Base):

    def test_la_privada_va_solo_al_secret_de_paas_plataforma(self):
        self.correr(self.l.generar, "almacenes-siman", self.conf(), URL + ".git", self._ejecutar)
        nombre = "paas-deploykey-almacenes-siman-" + self.l.id_llave(URL)
        self.assertIn(("paas-plataforma", nombre), self.secretos)
        s = self.secretos[("paas-plataforma", nombre)]
        self.assertEqual(base64.b64decode(s["data"]["llave"]), PRIVADA)
        self.assertEqual(s["metadata"]["labels"]["paas-inquilino"], "almacenes-siman")
        self.assertNotIn(b"PRIVADA-SECRETA", self.todo_el_disco(), "la privada quedo en disco")
        for cmd in self.argvs:
            self.assertNotIn("PRIVADA-SECRETA", " ".join(cmd), "la privada aparecio en argv")

    def test_la_publica_queda_para_el_panel(self):
        self.correr(self.l.generar, "almacenes-siman", self.conf(), URL, self._ejecutar)
        estado = self.l.leer_estado("almacenes-siman", URL)
        self.assertEqual(estado["estado"], "pendiente")
        self.assertTrue(estado["publica"].startswith("ssh-ed25519 " + PUBLICA_B64))
        self.assertTrue(estado["huella"].startswith("SHA256:"))
        if hasattr(os, "fchmod"):
            self.assertEqual(os.stat(self.l.ruta_publica("almacenes-siman", URL)).st_mode & 0o777, 0o644)

    def test_el_temporal_se_borra_aunque_falle(self):
        self.apply_falla = True
        with self.assertRaises(self.l.ErrorLlave):
            self.correr(self.l.generar, "almacenes-siman", self.conf(), URL, self._ejecutar)
        self.assertTrue(self.temporales)
        for d in self.temporales:
            self.assertFalse(os.path.exists(d), "quedo el temporal con la privada")
        self.assertIsNone(self.l.leer_estado("almacenes-siman", URL))

    def test_la_solicitud_usa_el_namespace_de_la_carpeta(self):
        with open(os.path.join(self.carpeta(), "llave-solicitud.json"), "w") as fh:
            json.dump({"repositorio": URL, "namespace": "super-selectos", "cliente": "super-selectos"}, fh)
        self.correr(self.l.atender, "almacenes-siman", self.conf(), self._ejecutar)
        nombres = [n for _, n in self.secretos]
        self.assertEqual(nombres, ["paas-deploykey-almacenes-siman-" + self.l.id_llave(URL)])
        self.assertFalse(os.path.exists(os.path.join(self.carpeta(), "llave-solicitud.json")))
        for cmd in self.argvs:
            self.assertNotIn("super-selectos", " ".join(cmd))

    def test_solicitud_con_url_ajena_a_github_se_descarta(self):
        for url in ("https://gitlab.com/a/b", "git@github.com:a/b.git", "file:///etc", "https://github.com/a/../b"):
            with open(os.path.join(self.carpeta(), "llave-solicitud.json"), "w") as fh:
                json.dump({"repositorio": url}, fh)
            self.correr(self.l.atender, "almacenes-siman", self.conf(), self._ejecutar)
        self.assertFalse(self.secretos)
        self.assertFalse([c for c in self.argvs if c[0] == "ssh-keygen"])


class Comprobacion(Base):

    def setUp(self):
        super().setUp()
        self.correr(self.l.generar, "almacenes-siman", self.conf(), URL, self._ejecutar)

    def test_verificada(self):
        self.assertEqual(self.correr(self.l.comprobar, "almacenes-siman", self.conf(), URL, self._ejecutar),
                         "verificada")
        self.assertEqual(self.git_vio_llave, PRIVADA, "git debe usar la llave del Secret")
        cmd = [c for c in self.argvs if "ls-remote" in c][0]
        self.assertIn("git@github.com:Jhosue-guevara/siman-privado.git", cmd)
        self.assertIn("protocol.ssh.allow=always", cmd)
        ssh = self.git_env["GIT_SSH_COMMAND"]
        for opcion in ("IdentitiesOnly=yes", "BatchMode=yes", "StrictHostKeyChecking=yes", "ConnectTimeout=10"):
            self.assertIn(opcion, ssh)
        for d in self.temporales:
            self.assertFalse(os.path.exists(d), "quedo el archivo con la privada")

    def test_sin_acceso_con_motivo(self):
        self.git_codigo, self.git_error = 128, "git@github.com: Permission denied (publickey).\nfatal: Could not read"
        self.assertEqual(self.correr(self.l.comprobar, "almacenes-siman", self.conf(), URL, self._ejecutar),
                         "sin_acceso")
        estado = self.l.leer_estado("almacenes-siman", URL)
        self.assertEqual(estado["motivo"], "La llave no está agregada o no tiene acceso al repositorio.")
        self.assertTrue(estado["comprobada"])

    def test_known_hosts_sale_de_la_api(self):
        self.correr(self.l.comprobar, "almacenes-siman", self.conf(), URL, self._ejecutar)
        with open(os.path.join(self.l.LLAVES, "known_hosts")) as fh:
            lineas = fh.read().splitlines()
        self.assertEqual(lineas, ["github.com " + META["ssh_keys"][0]], "solo las llaves validas de /meta")

    def test_sin_api_ni_copia_no_se_conecta(self):
        self.api_cae = True
        estado = self.correr(self.l.comprobar, "almacenes-siman", self.conf(), URL, self._ejecutar)
        self.assertEqual(estado, "sin_acceso")
        self.assertFalse([c for c in self.argvs if "ls-remote" in c], "git se ejecuto sin known_hosts")
        self.assertIn("llaves de host", self.l.leer_estado("almacenes-siman", URL)["motivo"])

    def test_otro_inquilino_no_usa_la_llave(self):
        """super-selectos pide comprobar el mismo repositorio: no hay llave suya y no se usa la de siman."""
        with open(os.path.join(self.carpeta("super-selectos"), "llave-comprobar.json"), "w") as fh:
            json.dump({"repositorio": URL, "namespace": "almacenes-siman"}, fh)
        self.argvs.clear()
        self.correr(self.l.atender, "super-selectos", self.conf("super-selectos"), self._ejecutar)
        self.assertFalse([c for c in self.argvs if "ls-remote" in c])
        self.assertFalse([c for c in self.argvs if "paas-deploykey-almacenes-siman" in " ".join(c)])

    def test_la_privada_no_queda_en_el_historial_ni_en_disco(self):
        self.correr(self.l.comprobar, "almacenes-siman", self.conf(), URL, self._ejecutar)
        self.assertNotIn(b"PRIVADA-SECRETA", self.todo_el_disco())


class Direcciones(Base):

    def test_url_ssh(self):
        self.assertEqual(self.l.url_ssh("https://github.com/Jhosue-guevara/siman-privado.git/"),
                         "git@github.com:Jhosue-guevara/siman-privado.git")
        for mala in ("https://gitlab.com/a/b", "git@github.com:a/b.git", "https://github.com/a",
                     "https://github.com/a/b/c", "https://user:x@github.com/a/b", "https://github.com/-a/b",
                     "https://github.com/a/b\n-oProxyCommand=x", ""):
            self.assertIsNone(self.l.url_ssh(mala), mala)

    def test_nombre_del_secret(self):
        n = self.l.nombre_secreto("almacenes-siman", URL)
        self.assertRegex(n, r"^paas-deploykey-almacenes-siman-[0-9a-f]{12}$")
        self.assertEqual(n, self.l.nombre_secreto("almacenes-siman", URL.upper().replace("HTTPS://GITHUB.COM",
                                                                                           "https://github.com")))
        with self.assertRaises(self.l.ErrorLlave):
            self.l.nombre_secreto("../x", URL)


# ============================================================ panel
class Panel(Base):

    def setUp(self):
        super().setUp()
        self.c = cargar("consola_llaves")
        self.c.LLAVES = self.l.LLAVES
        self.perfil_a = {"namespace": "super-selectos", "base": "/proyectos/tienda",
                         "archivo": os.path.join(self.carpeta("super-selectos"), "values.yaml"), "csrf": "t"}
        self.perfil_b = {"namespace": "almacenes-siman", "base": "/proyectos/siman",
                         "archivo": os.path.join(self.carpeta("almacenes-siman"), "values.yaml"), "csrf": "t"}
        self.correr(self.l.generar, "super-selectos", self.conf("super-selectos"), URL, self._ejecutar)

    def test_el_panel_muestra_la_publica_y_nunca_la_privada(self):
        html = self.c.bloque_llave(self.perfil_a, URL)
        self.assertIn(PUBLICA_B64, html)
        self.assertIn("Deploy keys", html)
        self.assertIn("Allow write access", html)
        self.assertIn("Comprobar acceso", html)
        self.assertNotIn("PRIVADA", html)
        self.assertNotIn("—", html)

    def test_b_no_ve_la_llave_de_a(self):
        self.assertIsNotNone(self.c.estado_llave(self.perfil_a, URL))
        self.assertIsNone(self.c.estado_llave(self.perfil_b, URL))
        self.assertNotIn(PUBLICA_B64, self.c.bloque_llave(self.perfil_b, URL))
        for url in ("https://github.com/x/../../super-selectos", "../super-selectos/" + self.l.id_llave(URL)):
            self.assertIsNone(self.c.estado_llave(self.perfil_b, url))
        malo = dict(self.perfil_b, namespace="../super-selectos")
        with self.assertRaises(self.c.ErrorLectura):
            self.c.estado_llave(malo, URL)

    def test_pedir_escribe_solo_en_la_carpeta_de_la_sesion(self):
        self.assertEqual(self.c.pedir_llave(self.perfil_b, {"repositorio": [URL + ".git"],
                                                            "namespace": ["super-selectos"]}), [])
        ruta = os.path.join(self.carpeta("almacenes-siman"), "llave-solicitud.json")
        with open(ruta) as fh:
            self.assertEqual(json.load(fh), {"repositorio": URL})
        self.assertFalse(os.path.exists(os.path.join(self.carpeta("super-selectos"), "llave-solicitud.json")))
        self.assertTrue(self.c.pedir_llave(self.perfil_b, {"repositorio": ["https://gitlab.com/a/b"]}))

    def test_comprobar_exige_una_llave_propia(self):
        self.assertTrue(self.c.pedir_comprobacion(self.perfil_b, {"repositorio": [URL]}))
        self.assertEqual(self.c.pedir_comprobacion(self.perfil_a, {"repositorio": [URL]}), [])

    def test_estados_en_pantalla(self):
        open(os.path.join(self.carpeta("super-selectos"), "llave-comprobar.json"), "w").close()
        self.assertIn("Comprobando", self.c.bloque_llave(self.perfil_a, URL))
        os.remove(os.path.join(self.carpeta("super-selectos"), "llave-comprobar.json"))
        self.git_codigo, self.git_error = 128, "Repository not found."
        self.correr(self.l.comprobar, "super-selectos", self.conf("super-selectos"), URL, self._ejecutar)
        html = self.c.bloque_llave(self.perfil_a, URL)
        self.assertIn("Sin acceso", html)
        self.assertIn("no tiene acceso al repositorio", html)
        sin = self.c.bloque_llave(self.perfil_b, URL)
        self.assertIn("Generar llave de despliegue", sin)


# ============================================================ camino privado completo en el watcher
from tests.test_github import GitHubBase, IMAGEN_SIMAN, SHA_1, SHA_2  # noqa: E402

URL_PRIV = "https://github.com/Jhosue-guevara/siman-privado"


class _LlavesFalsas:
    """Lo que el watcher usa de llaves.py; el SSH real ya se prueba arriba."""
    ErrorLlave = type("ErrorLlave", (Exception,), {})
    OPCIONES_GIT_SSH = ["-c", "protocol.allow=never", "-c", "protocol.ssh.allow=always"]

    def __init__(self, prueba):
        self.t, self.estado, self.falla = prueba, "verificada", None
        self.consultas, self.entornos = [], []

    def leer_estado(self, ns, url):
        # Solo existe la llave de almacenes-siman para ese repositorio.
        return {"estado": self.estado} if (ns, url) == ("almacenes-siman", URL_PRIV) else None

    def ls_remote(self, ns, url, rama=""):
        self.consultas.append((ns, url, rama))
        if self.falla:
            raise self.ErrorLlave(self.falla)
        return self.t.ramas["master"], "master"

    def entorno_ssh(self, ns, url):
        import contextlib

        @contextlib.contextmanager
        def ctx():
            self.entornos.append((ns, url))
            yield {"GIT_SSH_COMMAND": "ssh -i /tmp/x -o StrictHostKeyChecking=yes"}
        return ctx()

    def url_ssh(self, url):
        return "git@github.com:%s.git" % url[len("https://github.com/"):]


class CaminoPrivado(GitHubBase):

    def setUp(self):
        super().setUp()
        self.ll = _LlavesFalsas(self)
        self.w.LLAVES_MOD = self.ll
        self.clon_args = []

        def clonar(url, rama, destino, entorno=None, opciones=None):
            self.clon_args.append({"url": url, "entorno": entorno, "opciones": opciones})
            return self._clonar(url, rama, destino)
        self.w.clonar_repositorio = clonar

    def conectar_privado(self, cliente="almacenes-siman", url=URL_PRIV):
        ruta = self.cliente(cliente, values(app="siman", repo=IMAGEN_SIMAN, tag="git"))
        with open(os.path.join(os.path.dirname(ruta), "repositorio.json"), "w", encoding="utf-8") as fh:
            json.dump({"actual": {"url": url, "rama": "", "auto": True, "privado": True}, "conectados": []}, fh)
        return ruta

    def test_del_commit_al_despliegue_por_ssh(self):
        estado = {}
        self.conectar_privado()
        self.atender(estado)
        self.ramas["master"] = SHA_2
        self.atender(estado)
        self.assertEqual(self.ll.consultas[-1], ("almacenes-siman", URL_PRIV, ""))
        self.assertFalse([c for c in self.llamadas if c["cmd"][0] == self.w.GIT],
                         "un repositorio privado no debe consultarse por https")
        self.assertEqual([c["url"] for c in self.clon_args],
                         ["git@github.com:Jhosue-guevara/siman-privado.git"] * 2)
        self.assertIn("GIT_SSH_COMMAND", self.clon_args[0]["entorno"])
        self.assertIn("protocol.ssh.allow=always", self.clon_args[0]["opciones"])
        self.assertEqual(self.ll.entornos, [("almacenes-siman", URL_PRIV)] * 2)
        ultimo = self.historial()[0]
        self.assertEqual(ultimo["estado"], "ok", ultimo)
        self.assertEqual(ultimo["commit"], SHA_2[:7])
        self.assertIn('tag: "git-%s"' % SHA_2[:12], self.values_de_helm()[-1])

    def test_llave_sin_verificar(self):
        self.ll.estado = "sin_acceso"
        ok, entrada = self.desplegar("almacenes-siman", self.conectar_privado())
        self.assertFalse(ok)
        self.assertEqual(entrada["motivo"], self.w.MOTIVO_PRIVADO + ".")
        self.assertFalse(self.ll.consultas)
        self.assertFalse(self.clon_args)
        self.assertFalse(self.helm_llamado())

    def test_otro_inquilino_no_usa_la_llave(self):
        """super-selectos marca privado el mismo repositorio: su llave no existe y la de siman no sirve."""
        ruta = self.cliente("super-selectos", values(app="tienda", repo="paas/super-selectos/tienda", tag="git"))
        with open(os.path.join(os.path.dirname(ruta), "repositorio.json"), "w", encoding="utf-8") as fh:
            json.dump({"actual": {"url": URL_PRIV, "rama": "", "privado": True}}, fh)
        ok, entrada = self.desplegar("super-selectos", ruta)
        self.assertFalse(ok)
        self.assertIn("no está verificada", entrada["motivo"])
        self.assertFalse(self.ll.consultas)
        self.assertFalse(self.ll.entornos)

    def test_error_de_la_llave_con_motivo(self):
        self.ll.falla = "La llave no está agregada o no tiene acceso al repositorio."
        ok, entrada = self.desplegar("almacenes-siman", self.conectar_privado())
        self.assertFalse(ok)
        self.assertIn("no tiene acceso al repositorio", entrada["motivo"])

    def test_publico_que_falla_sugiere_la_llave(self):
        ruta = self.conectar(url=URL_PRIV)
        self.ramas.clear()                       # ls-remote https sin datos
        original = self.w.consultar_commit

        def falla(url, rama):
            raise ValueError("no se pudo leer el repositorio; compruebe que exista y sea publico")
        self.w.consultar_commit = falla
        try:
            ok, entrada = self.desplegar("almacenes-siman", ruta)
        finally:
            self.w.consultar_commit = original
        self.assertFalse(ok)
        self.assertIn("marque 'Repositorio privado' en Origen", entrada["motivo"])

    def test_el_camino_publico_no_cambia(self):
        ok, entrada = self.desplegar("almacenes-siman", self.conectar())
        self.assertTrue(ok, entrada)
        self.assertEqual(self.clon_args[0]["url"], "https://github.com/Jhosue-guevara/siman-inventario")
        self.assertIsNone(self.clon_args[0]["entorno"])
        self.assertFalse(self.ll.consultas)


del GitHubBase


class Documentacion(unittest.TestCase):

    def test_docs_explican_por_que_no_github_app(self):
        ruta = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "llaves.md")
        with open(ruta, encoding="utf-8") as fh:
            texto = fh.read()
        self.assertIn("Por qué no una GitHub App", texto)
        self.assertIn("callback", texto)
        self.assertNotIn("—", texto)


if __name__ == "__main__":
    unittest.main()
