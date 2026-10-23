"""
Pruebas del despliegue desde un repositorio de GitHub.

El watcher no sale a Internet durante las pruebas: `git ls-remote` y el
clonado se simulan, igual que docker, minikube y helm en test_seguridad.

    python -m unittest tests.test_github -v
"""

import json
import os
import shutil
import subprocess
import tempfile
import unittest

from tests.test_seguridad import (DOCKERFILE, PUEDE_ENLAZAR, SIN_ENLACES, ColisionDominiosPanel,
                                  WatcherBase, cargar, values)

SHA_1 = "1111111aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
SHA_2 = "2222222bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
URL = "https://github.com/Jhosue-guevara/siman-inventario"
IMAGEN_SIMAN = "paas/almacenes-siman/siman"


class GitHubBase(WatcherBase):
    def setUp(self):
        super().setUp()
        self.w.REPOSITORIOS = os.path.join(self.admin, "repositorios.json")
        self.w._ultima_revision.clear()
        self.ramas = {"master": SHA_1}
        self.predeterminada = "master"
        self.archivos_repo = {"Dockerfile": DOCKERFILE.decode()}
        self.clonados = []
        docker_y_helm = self._ejecutar

        def ejecutar(cmd, **kw):
            if cmd[0] == self.w.GIT and "ls-remote" in cmd:
                self.llamadas.append({"cmd": list(cmd)})
                return self._ls_remote(cmd)
            return docker_y_helm(cmd, **kw)
        self.w.subprocess.run = ejecutar
        self.w.clonar_repositorio = self._clonar

    def _ls_remote(self, cmd):
        if "--symref" in cmd:
            sha = self.ramas.get(self.predeterminada)
            return self._resultado(salida="ref: refs/heads/%s\tHEAD\n%s\tHEAD\n" % (self.predeterminada, sha))
        rama = cmd[-1][len("refs/heads/"):]
        if rama not in self.ramas:
            return self._resultado()
        return self._resultado(salida="%s\trefs/heads/%s\n" % (self.ramas[rama], rama))

    def _clonar(self, url, rama, destino):
        self.clonados.append((url, rama))
        for nombre, texto in self.archivos_repo.items():
            ruta = os.path.join(destino, nombre)
            os.makedirs(os.path.dirname(ruta), exist_ok=True)
            with open(ruta, "w", encoding="utf-8") as fh:
                fh.write(texto)
        return self.ramas[rama], "Agrega el inventario"

    def conectar(self, cliente="almacenes-siman", url=URL, rama="", auto=True, app="siman",
                 imagen=IMAGEN_SIMAN):
        ruta = self.cliente(cliente, values(app=app, repo=imagen, tag="git"))
        with open(os.path.join(os.path.dirname(ruta), "repositorio.json"), "w", encoding="utf-8") as fh:
            json.dump({"actual": {"url": url, "rama": rama, "auto": auto}, "conectados": []}, fh)
        return ruta

    def git_llamado(self):
        return [c for c in self.llamadas if c["cmd"][0] == self.w.GIT] or self.clonados

    def historial(self, cliente="almacenes-siman"):
        with open(os.path.join(self.w.RAIZ, cliente, "historial.json"), encoding="utf-8") as fh:
            return json.load(fh)

    def atender(self, estado, cliente="almacenes-siman"):
        self.w._ultima_revision.clear()          # como si hubiera pasado el minuto
        self.w.atender(cliente, self.w.CLIENTES[cliente], estado)


# ============================================================ flujo normal
class DespliegueDesdeGitHub(GitHubBase):

    def test_clona_construye_y_despliega_el_commit(self):
        ok, entrada = self.desplegar("almacenes-siman", self.conectar())
        self.assertTrue(ok, entrada)
        self.assertEqual(self.clonados, [(URL, "master")], "debe clonar la rama predeterminada")
        build = self.docker_llamado()
        self.assertEqual(len(build), 1)
        etiqueta = "git-" + SHA_1[:12]
        self.assertEqual(build[0]["cmd"][build[0]["cmd"].index("--tag") + 1], "%s:%s" % (IMAGEN_SIMAN, etiqueta))
        self.assertIn('tag: "%s"' % etiqueta, self.values_de_helm()[0], "Helm debe recibir la etiqueta del commit")
        self.assertEqual(entrada["commit"], SHA_1[:7])
        self.assertEqual(entrada["rama"], "master")
        self.assertEqual(entrada["mensaje"], "Agrega el inventario")
        self.assertFalse(self.almacen, "la imagen no debe quedarse en el Docker de construccion")

    def test_rama_indicada(self):
        self.ramas["produccion"] = SHA_2
        ok, entrada = self.desplegar("almacenes-siman", self.conectar(rama="produccion"))
        self.assertTrue(ok, entrada)
        self.assertEqual(self.clonados, [(URL, "produccion")])
        self.assertEqual(entrada["commit"], SHA_2[:7])

    def test_rama_que_no_existe(self):
        ok, entrada = self.desplegar("almacenes-siman", self.conectar(rama="no-existe"))
        self.assertFalse(ok)
        self.assertFalse(self.clonados)
        self.assertFalse(self.helm_llamado())
        self.assertIn("no existe", entrada["motivo"])

    def test_un_cambio_de_configuracion_reutiliza_la_imagen_del_commit(self):
        ruta = self.conectar()
        self.assertTrue(self.desplegar("almacenes-siman", ruta)[0])
        self.assertTrue(self.desplegar("almacenes-siman", ruta)[0])
        self.assertEqual(len(self.docker_llamado()), 1, "el mismo commit no se construye dos veces")
        self.assertEqual(len(self.values_de_helm()), 2)

    def test_redesplegar_a_mano_reconstruye(self):
        ruta = self.conectar()
        self.assertTrue(self.desplegar("almacenes-siman", ruta)[0])
        self.assertTrue(self.w.desplegar("almacenes-siman", self.w.CLIENTES["almacenes-siman"],
                                         ruta, {}, forzar=True))
        self.assertEqual(len(self.docker_llamado()), 2)


# ============================================================ revision cada minuto
class RevisionDeCommits(GitHubBase):

    def test_un_commit_nuevo_reconstruye_y_queda_en_el_historial(self):
        self.conectar()
        estado = {}
        self.atender(estado)
        self.ramas["master"] = SHA_2
        self.atender(estado)
        self.assertEqual(len(self.docker_llamado()), 2)
        ultimo = self.historial()[0]
        self.assertEqual(ultimo["estado"], "ok", ultimo)
        self.assertEqual(ultimo["origen"], "Nuevo commit en master")
        self.assertEqual(ultimo["commit"], SHA_2[:7], "el historial debe llevar el SHA corto")
        self.assertIn("git-" + SHA_2[:12], ultimo["imagen"])

    def test_sin_commits_nuevos_no_despliega(self):
        self.conectar()
        estado = {}
        self.atender(estado)
        self.atender(estado)
        self.atender(estado)
        self.assertEqual(len(self.values_de_helm()), 1)

    def test_respeta_el_intervalo(self):
        self.conectar()
        estado = {}
        self.atender(estado)
        consultas = len([c for c in self.llamadas if "ls-remote" in c["cmd"]])
        self.ramas["master"] = SHA_2
        self.w.atender("almacenes-siman", self.w.CLIENTES["almacenes-siman"], estado)   # sin esperar
        self.assertEqual(len([c for c in self.llamadas if "ls-remote" in c["cmd"]]), consultas,
                         "no debe preguntar a GitHub en cada vuelta de 10 s")

    def test_un_commit_que_falla_no_se_reintenta_cada_minuto(self):
        self.conectar()
        estado = {}
        self.atender(estado)
        self.archivos_repo["Dockerfile"] = "FROM paas/super-selectos/tienda:b1\n"
        self.ramas["master"] = SHA_2
        self.atender(estado)
        self.atender(estado)
        self.atender(estado)
        self.assertEqual(len(self.clonados), 2, "el commit rechazado se intenta una sola vez")
        self.assertEqual(self.historial()[0]["estado"], "error")

    def test_con_el_despliegue_automatico_apagado_no_revisa(self):
        self.conectar(auto=False)
        estado = {}
        self.atender(estado)
        self.ramas["master"] = SHA_2
        self.atender(estado)
        self.assertEqual(len(self.docker_llamado()), 1)

    def test_cambiar_de_repositorio_despliega(self):
        self.conectar()
        estado = {}
        self.atender(estado)
        otro = "https://github.com/Jhosue-guevara/otro"
        self.conectar(url=otro)
        self.atender(estado)
        self.assertEqual(self.clonados[-1], (otro, "master"))

    def test_sin_github_no_pregunta_nada(self):
        self.cliente("almacenes-siman", values(app="siman"))
        estado = {}
        self.atender(estado)
        self.atender(estado)
        self.assertFalse(self.git_llamado())


# ============================================================ limites y ataques
class RepositorioNoPermitido(GitHubBase):

    def _rechazado(self, ruta, texto=""):
        ok, entrada = self.desplegar("almacenes-siman", ruta)
        self.assertFalse(ok)
        self.assertFalse(self.helm_llamado(), "helm se ejecuto con un repositorio no permitido")
        self.assertFalse(self.docker_llamado())
        if texto:
            self.assertIn(texto, entrada.get("motivo", ""))
        return entrada

    def test_solo_github_com_por_https(self):
        for url in ("https://gitlab.com/usuario/repo", "http://github.com/usuario/repo",
                    "git@github.com:usuario/repo.git", "file:///etc", "ssh://github.com/usuario/repo",
                    "https://github.com.evil.com/usuario/repo", "https://usuario:clave@github.com/a/b",
                    "https://github.com/usuario/repo/../../otro", "https://github.com/usuario",
                    "https://github.com/-usuario/repo", "https://github.com/usuario/repo?x=1",
                    "https://github.com/usuario/repo\n--upload-pack=touch /tmp/x"):
            self.llamadas.clear()
            self.clonados.clear()
            self._rechazado(self.conectar(url=url), "github.com")
            self.assertFalse(self.git_llamado(), "git se ejecuto con %r" % url)

    def test_rama_que_parece_una_opcion_de_git(self):
        for rama in ("--upload-pack=touch /tmp/x", "-b", "a..b", "refs/../x", "x.lock", "a//b", "rama/"):
            self.llamadas.clear()
            self._rechazado(self.conectar(rama=rama), "rama")
            self.assertFalse(self.git_llamado(), "git se ejecuto con la rama %r" % rama)

    def test_el_analizador_revisa_el_dockerfile_del_repositorio(self):
        self.archivos_repo["Dockerfile"] = ("FROM nginx:alpine\n"
                                            "COPY --from=paas/super-selectos/tienda:b1 /app /app\n")
        entrada = self._rechazado(self.conectar())
        self.assertIn("no pertenecen", entrada["motivo"])

    def test_repositorio_sin_dockerfile(self):
        self.archivos_repo = {"README.md": "hola"}
        self._rechazado(self.conectar(), "Dockerfile")

    def test_repositorio_demasiado_grande(self):
        self.w.MAX_REPO = 1024
        self.archivos_repo["datos.bin"] = "x" * 4096
        self._rechazado(self.conectar(), "supera")

    def test_demasiados_archivos(self):
        self.w.MAX_ARCHIVOS_REPO = 5
        for i in range(10):
            self.archivos_repo["f%d.txt" % i] = "x"
        self._rechazado(self.conectar(), "supera")

    @unittest.skipUnless(PUEDE_ENLAZAR, SIN_ENLACES)
    def test_enlace_simbolico_en_el_repositorio(self):
        original = self._clonar

        def con_enlace(url, rama, destino):
            r = original(url, rama, destino)
            os.symlink("/etc/passwd", os.path.join(destino, "secreto"))
            return r
        self.w.clonar_repositorio = con_enlace
        self._rechazado(self.conectar(), "enlace")

    def test_la_marca_git_no_sirve_con_la_imagen_de_otro_cliente(self):
        ruta = self.conectar(imagen="paas/super-selectos/tienda")
        self.desplegar("almacenes-siman", ruta)
        self.assertFalse(self.clonados)
        for t in self.values_de_helm():
            self.assertNotIn("super-selectos", t)

    def test_github_no_responde(self):
        def lento(cmd, **kw):
            raise subprocess.TimeoutExpired(cmd, 30)
        self.w.subprocess.run = lento
        self._rechazado(self.conectar(), "GitHub")


class OpcionesDeGit(unittest.TestCase):
    """Con el git real: solo https, sin enlaces y sin pedir contrasenas."""

    @unittest.skipUnless(shutil.which("git"), "git no esta instalado")
    def test_no_clona_por_file_ni_rutas_locales(self):
        w = cargar("watcher")
        tmp = tempfile.mkdtemp(prefix="paas-git-prueba-")
        try:
            origen = os.path.join(tmp, "origen")
            os.makedirs(origen)
            with open(os.path.join(origen, "Dockerfile"), "w") as fh:
                fh.write("FROM nginx\n")
            for args in (["init", "-q", "-b", "main"], ["add", "."],
                         ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x"]):
                subprocess.run(["git", "-C", origen] + args, check=True, capture_output=True)
            for url in ("file://" + origen.replace("\\", "/"), origen):
                destino = os.path.join(tmp, "copia")
                with self.assertRaises(ValueError, msg="clono %s" % url):
                    w.clonar_repositorio(url, "main", destino)
                shutil.rmtree(destino, ignore_errors=True)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_opciones(self):
        w = cargar("watcher")
        texto = " ".join(w.OPCIONES_GIT)
        for opcion in ("protocol.allow=never", "protocol.https.allow=always", "core.symlinks=false"):
            self.assertIn(opcion, texto)
        entorno = w._entorno_git("/tmp/x")
        self.assertEqual(entorno["GIT_TERMINAL_PROMPT"], "0")


# ============================================================ panel
class PanelBase(unittest.TestCase):
    """El servidor de prueba de ColisionDominiosPanel, sin sus pruebas."""
    for _n in ("setUpClass", "tearDownClass", "_peticion", "_seguir", "_entrar", "_csrf", "_values_b", "setUp"):
        locals()[_n] = ColisionDominiosPanel.__dict__[_n]
    del _n


class PanelGitHub(PanelBase):
    """Caja negra contra el servidor del panel, con el cliente b (almacenes-siman)."""

    def setUp(self):
        super().setUp()
        try:
            os.remove(os.path.join(os.path.dirname(self.values_b), "repositorio.json"))
        except OSError:
            pass

    def _conexion(self):
        with open(os.path.join(os.path.dirname(self.values_b), "repositorio.json"), encoding="utf-8") as fh:
            return json.load(fh)

    def _conectar(self, url, rama="", **extra):
        campos = {"csrf": self._csrf(), "modo": "repositorio", "repo_url": url, "repo_rama": rama,
                  "repo_auto": "on"}
        campos.update(extra)
        return self._peticion("POST", "/guardar/imagen", campos, self.cookie)

    def test_conectar_un_repositorio(self):
        estado, _, _ = self._conectar(URL + ".git/")
        self.assertEqual(estado, 303)
        texto = self._values_b()
        self.assertIn('repository: "paas/almacenes-siman/siman"', texto)
        self.assertIn('tag: "git"', texto)
        c = self._conexion()
        self.assertEqual(c["actual"]["url"], URL, "la URL debe guardarse sin .git ni barra final")
        self.assertTrue(c["actual"]["auto"])
        self.assertEqual(c["conectados"][0]["url"], URL)

    def test_url_que_no_es_de_github(self):
        for url in ("https://gitlab.com/a/b", "https://user:x@github.com/a/b", "git@github.com:a/b.git", ""):
            estado, _, html = self._conectar(url)
            self.assertEqual(estado, 200)
            self.assertNotIn('tag: "git"', self._values_b(), "el panel guardo %r" % url)

    def test_rama_no_valida(self):
        self._conectar(URL, rama="--upload-pack=x")
        self.assertNotIn('tag: "git"', self._values_b())

    def test_la_lista_permite_volver_a_conectar(self):
        otro = "https://github.com/Jhosue-guevara/selectos-catalogo"
        self._conectar(URL, rama="master")
        self._conectar(otro)
        _, ruta, html = self._seguir("/imagen")
        self.assertTrue(ruta.endswith("/origen"), ruta)
        self.assertIn("Jhosue-guevara/siman-inventario", html)
        self.assertIn("Jhosue-guevara/selectos-catalogo", html)
        self.assertIn("Repositorios conectados", html)
        # el segundo de la lista es el primero que se conecto
        self._peticion("POST", "/guardar/imagen", {"csrf": self._csrf(), "modo": "repositorio",
                                                   "usar": "1", "repo_auto": "on"}, self.cookie)
        self.assertEqual(self._conexion()["actual"]["url"], URL)
        self.assertEqual(self._conexion()["actual"]["rama"], "master")

    def test_guardar_sin_url_conserva_el_repositorio(self):
        self._conectar(URL, rama="master")
        self._peticion("POST", "/guardar/imagen", {"csrf": self._csrf(), "modo": "repositorio",
                                                   "repo_url": "", "repo_rama": ""}, self.cookie)
        c = self._conexion()["actual"]
        self.assertEqual((c["url"], c["rama"], c["auto"]), (URL, "master", False))

    def test_la_pagina_muestra_el_repositorio_conectado(self):
        self._conectar(URL)
        _, _, html = self._seguir("/imagen")
        self.assertIn('value="repositorio" checked', html)
        self.assertIn("Despliegue automático con cada commit", html)


class PaginaPublica(PanelBase):

    def test_portada_sin_sesion(self):
        estado, _, html = self._peticion("GET", "/")
        self.assertEqual(estado, 200)
        self.assertIn("git push", html)
        self.assertIn('href="/entrar"', html)
        self.assertNotIn("almacenes-siman", html, "la portada no debe mostrar datos de clientes")

    def test_entrar_muestra_el_acceso(self):
        _, _, html = self._peticion("GET", "/entrar")
        self.assertIn('action="/acceder"', html)

    def test_con_sesion_la_portada_es_la_consola(self):
        estado, ruta, html = self._seguir("/")
        self.assertEqual(estado, 200)
        self.assertTrue(ruta.startswith("/proyectos/"), ruta)
        self.assertIn("Redesplegar", html)


# Las clases importadas se ejecutan en su propio modulo.
del ColisionDominiosPanel, WatcherBase

if __name__ == "__main__":
    unittest.main()
