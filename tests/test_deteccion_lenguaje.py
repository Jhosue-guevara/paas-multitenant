"""
Pruebas de la deteccion del lenguaje para repositorios sin Dockerfile.

    python -m unittest tests.test_deteccion_lenguaje -v
"""

import json
import os
import shutil
import tempfile
import unittest

from tests.test_github import GitHubBase, URL, SHA_2
from tests.test_seguridad import cargar, values

FLASK = {"requirements.txt": "flask==3.0\ngunicorn==22.0\n",
         "app.py": "from flask import Flask\napp = Flask(__name__)\n"}


def repo(archivos):
    d = tempfile.mkdtemp(prefix="paas-det-")
    for nombre, texto in archivos.items():
        ruta = os.path.join(d, nombre)
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        with open(ruta, "w", encoding="utf-8") as fh:
            fh.write(texto)
    return d


class Deteccion(unittest.TestCase):
    def setUp(self):
        self.dl = cargar("deteccion_lenguaje")
        self.w = cargar("watcher")

    def detectar(self, archivos):
        d = repo(archivos)
        try:
            return self.dl.detectar(d)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def assertPasaElAnalizador(self, p):
        self.assertEqual(self.w.referencias_ajenas(p["dockerfile"], "almacenes-siman"), [], p["dockerfile"])
        self.assertNotIn("—", p["dockerfile"])

    def test_python_con_gunicorn(self):
        p = self.detectar(FLASK)
        self.assertEqual((p["lenguaje"], p["puerto"]), ("Python", 8000))
        self.assertIn("FROM python:3.12-slim", p["dockerfile"])
        self.assertIn('"gunicorn", "--bind", "0.0.0.0:8000", "--workers", "2", "app:app"', p["dockerfile"])
        self.assertIn("requirements.txt", p["evidencia"])
        self.assertPasaElAnalizador(p)

    def test_python_fastapi_con_uvicorn(self):
        p = self.detectar({"requirements.txt": "fastapi\nuvicorn\n",
                           "main.py": "from fastapi import FastAPI\napi = FastAPI()\n"})
        self.assertIn('"uvicorn", "main:api"', p["dockerfile"])

    def test_python_sin_servidor_avisa(self):
        p = self.detectar({"pyproject.toml": "[project]\nname='x'\n", "main.py": "print(1)\n"})
        self.assertIn('CMD ["python", "main.py"]', p["dockerfile"])
        self.assertIn("pip install --no-cache-dir .", p["dockerfile"])
        self.assertTrue(p["notas"])

    def test_node(self):
        p = self.detectar({"package.json": json.dumps({"scripts": {"start": "node index.js"}}),
                           "package-lock.json": "{}"})
        self.assertEqual((p["lenguaje"], p["puerto"]), ("Node.js", 3000))
        self.assertIn("FROM node:20-alpine", p["dockerfile"])
        self.assertIn("npm ci --omit=dev", p["dockerfile"])
        self.assertPasaElAnalizador(p)

    def test_node_sin_start_avisa(self):
        p = self.detectar({"package.json": json.dumps({"scripts": {}})})
        self.assertTrue(any("start" in n for n in p["notas"]))

    def test_php_con_composer(self):
        p = self.detectar({"composer.json": "{}", "public/index.php": "<?php"})
        self.assertEqual((p["lenguaje"], p["puerto"]), ("PHP", 80))
        self.assertIn("FROM composer:2 AS dependencias", p["dockerfile"])
        self.assertIn("FROM php:8.3-apache", p["dockerfile"])
        self.assertIn("COPY --from=dependencias", p["dockerfile"])
        self.assertIn("APACHE_DOCUMENT_ROOT=/var/www/html/public", p["dockerfile"])
        self.assertPasaElAnalizador(p)

    def test_php_solo_archivos(self):
        p = self.detectar({"index.php": "<?php echo 1;"})
        self.assertEqual(p["lenguaje"], "PHP")
        self.assertNotIn("composer", p["dockerfile"])
        self.assertPasaElAnalizador(p)

    def test_go(self):
        p = self.detectar({"go.mod": "module ejemplo\n"})
        self.assertEqual((p["lenguaje"], p["puerto"]), ("Go", 8080))
        self.assertIn("FROM golang:1.22-alpine AS compilacion", p["dockerfile"])
        self.assertIn("CGO_ENABLED=0", p["dockerfile"])
        self.assertIn("FROM alpine:3.20", p["dockerfile"])
        self.assertPasaElAnalizador(p)

    def test_no_deducible(self):
        self.assertIsNone(self.detectar({"README.md": "hola", "datos.csv": "1,2"}))

    def test_repositorio_mixto_elige_y_avisa(self):
        p = self.detectar({"composer.json": "{}", "index.php": "<?php",
                           "package.json": json.dumps({"scripts": {"start": "x"}})})
        self.assertEqual(p["lenguaje"], "PHP")
        self.assertTrue(any("Node.js" in n for n in p["notas"]))

    def test_no_sigue_enlaces(self):
        d = repo({"README.md": "x"})
        try:
            try:
                os.symlink(os.path.abspath(__file__), os.path.join(d, "requirements.txt"))
            except (OSError, NotImplementedError):
                self.skipTest("el sistema no permite crear enlaces simbolicos")
            self.assertIsNone(self.dl.detectar(d))
        finally:
            shutil.rmtree(d, ignore_errors=True)


class FlujoDelWatcher(GitHubBase):
    def setUp(self):
        super().setUp()
        self.w.DETECCION = os.path.join(self.admin, "deteccion")
        self.archivos_repo = dict(FLASK)               # sin Dockerfile

    def propuesta(self, ns="almacenes-siman"):
        with open(os.path.join(self.w.DETECCION, ns + ".json"), encoding="utf-8") as fh:
            return json.load(fh)

    def aprobar(self, texto=None, url=URL, rama="master", cliente="almacenes-siman"):
        texto = texto if texto is not None else self.propuesta()["dockerfile"]
        with open(os.path.join(self.w.RAIZ, cliente, "dockerfile-aprobado.json"), "w", encoding="utf-8") as fh:
            json.dump({"repositorio": url, "rama": rama, "dockerfile": texto}, fh)

    def test_sin_aprobar_no_construye(self):
        self.conectar()
        self.atender({})
        self.assertFalse(self.docker_llamado())
        self.assertFalse(self.helm_llamado())
        ultimo = self.historial()[0]
        self.assertEqual(ultimo["estado"], "esperando")
        self.assertIn("propone", ultimo["motivo"])
        p = self.propuesta()
        self.assertEqual((p["lenguaje"], p["repositorio"], p["rama"]), ("Python", URL, "master"))

    def test_aprobado_construye_con_ese_dockerfile(self):
        self.conectar()
        estado = {}
        self.atender(estado)
        editado = self.propuesta()["dockerfile"].replace("--workers\", \"2\"", "--workers\", \"3\"")
        self.aprobar(editado)
        self.atender(estado)
        build = self.docker_llamado()
        self.assertEqual(len(build), 1, "aprobar dispara la construccion")
        self.assertEqual(build[0]["dockerfile"].decode("utf-8"), editado)
        self.assertEqual(self.historial()[0]["estado"], "ok")

    def test_commit_nuevo_reutiliza_el_aprobado(self):
        self.conectar()
        estado = {}
        self.atender(estado)
        self.aprobar()
        self.atender(estado)
        self.ramas["master"] = SHA_2
        self.atender(estado)
        self.assertEqual(len(self.docker_llamado()), 2)

    def test_aprobado_de_otro_repo_o_rama_se_ignora(self):
        self.conectar()
        estado = {}
        self.atender(estado)
        for url, rama in (("https://github.com/otro/repo", "master"), (URL, "desarrollo")):
            self.aprobar("FROM nginx:alpine\n", url=url, rama=rama)
            self.atender(estado)
        self.assertFalse(self.docker_llamado())

    def test_aprobado_que_usa_imagen_ajena_se_rechaza(self):
        self.conectar()
        estado = {}
        self.atender(estado)
        self.aprobar("FROM paas/super-selectos/tienda:b1\n")
        self.atender(estado)
        self.assertFalse(self.docker_llamado(), "el aprobado pasa por el mismo analizador")
        self.assertIn("no pertenecen", self.historial()[0]["motivo"])

    def test_el_dockerfile_del_repo_tiene_prioridad(self):
        self.conectar()
        estado = {}
        self.atender(estado)
        self.aprobar("FROM python:3.12-slim\nCMD [\"python\"]\n")
        self.archivos_repo["Dockerfile"] = "FROM nginx:alpine\n"
        self.ramas["master"] = SHA_2
        self.atender(estado)
        build = self.docker_llamado()
        self.assertEqual(build[-1]["dockerfile"].decode("utf-8").strip(), "FROM nginx:alpine")
        self.assertFalse(os.path.exists(os.path.join(self.w.DETECCION, "almacenes-siman.json")))

    def test_no_deducible_pide_el_dockerfile(self):
        self.archivos_repo = {"README.md": "hola"}
        self.conectar()
        self.atender({})
        ultimo = self.historial()[0]
        self.assertEqual(ultimo["estado"], "error")
        self.assertIn("No se pudo deducir el lenguaje", ultimo["motivo"])
        self.assertIsNone(self.propuesta()["lenguaje"])


class PanelDeteccion(unittest.TestCase):
    def setUp(self):
        self.c = cargar("consola_deteccion")
        self.tmp = tempfile.mkdtemp(prefix="paas-det-panel-")
        self.c.DETECCION = os.path.join(self.tmp, "deteccion")
        os.makedirs(self.c.DETECCION)
        self.perfiles = {}
        for usuario, ns in (("a", "super-selectos"), ("b", "almacenes-siman")):
            carpeta = os.path.join(self.tmp, ns)
            os.makedirs(carpeta)
            archivo = os.path.join(carpeta, "values.yaml")
            with open(archivo, "w", encoding="utf-8") as fh:
                fh.write(values(app=usuario))
            self.perfiles[usuario] = {"namespace": ns, "archivo": archivo, "csrf": "x",
                                      "base": "/proyectos/" + usuario}
        with open(os.path.join(self.c.DETECCION, "super-selectos.json"), "w", encoding="utf-8") as fh:
            json.dump({"repositorio": "https://github.com/Jhosue-guevara/selectos-catalogo", "rama": "master",
                       "lenguaje": "PHP", "evidencia": ["index.php"], "dockerfile": "FROM php:8.3-apache\n",
                       "puerto": 80, "notas": ["SECRETO-DE-A"], "framework": "php", "grupo": "backend",
                       "config_por_omision": self.c.dl.config_para("php")}, fh)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_b_no_ve_la_propuesta_de_a(self):
        html = self.c.vista_propuesta(self.perfiles["b"], {"containerPort": 80})
        self.assertNotIn("SECRETO-DE-A", html)
        self.assertNotIn("selectos-catalogo", html)
        self.assertIn("No hay un repositorio conectado", html)

    def test_namespace_manipulado_no_lee_otra_ruta(self):
        perfil = dict(self.perfiles["b"], namespace="../deteccion/super-selectos")
        self.assertIn("aviso-error", self.c.vista_propuesta(perfil, {}))
        self.assertTrue(self.c.aprobar(perfil, {"dockerfile": ["FROM x"]}))

    def test_a_ve_y_aprueba_su_propuesta(self):
        html = self.c.vista_propuesta(self.perfiles["a"], {"containerPort": 8000, "appName": "a"})
        self.assertIn('value="php" checked', html, "el framework detectado queda seleccionado")
        self.assertIn("PHP: valores por omisión aplicados", html)
        self.assertIn("en el puerto 80", html, "avisa que el puerto no coincide")
        self.assertNotIn("—", html)
        self.assertEqual(self.c.aprobar(self.perfiles["a"], {"dockerfile": ["FROM php:8.3-apache\nEXPOSE 80\n"],
                                                             "repositorio": ["https://github.com/otro/x"]}), [])
        with open(os.path.join(os.path.dirname(self.perfiles["a"]["archivo"]), "dockerfile-aprobado.json"),
                  encoding="utf-8") as fh:
            datos = json.load(fh)
        self.assertEqual(datos["repositorio"], "https://github.com/Jhosue-guevara/selectos-catalogo",
                         "el repositorio sale de la propuesta, no del formulario")
        self.assertIn("Aprobado", self.c.vista_propuesta(self.perfiles["a"], {"containerPort": 80}))

    def test_aprobar_rechaza_imagen_ajena_vacio_y_nul(self):
        p = self.perfiles["a"]
        self.assertTrue(self.c.aprobar(p, {"dockerfile": ["FROM paas/almacenes-siman/x:1\n"]}))
        self.assertTrue(self.c.aprobar(p, {"dockerfile": ["   "]}))
        self.assertTrue(self.c.aprobar(p, {"dockerfile": ["FROM a\x00\n"]}))
        self.assertTrue(self.c.aprobar(p, {"dockerfile": ["FROM a\n" + "#" * 70000]}))

    def test_b_no_puede_aprobar_sin_propuesta_propia(self):
        self.assertTrue(self.c.aprobar(self.perfiles["b"], {"dockerfile": ["FROM nginx\n"]}))
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(self.perfiles["b"]["archivo"]),
                                                     "dockerfile-aprobado.json")))


class Frameworks(unittest.TestCase):
    """Deteccion del framework y Dockerfile generado a partir de la configuracion."""

    def setUp(self):
        self.dl = cargar("deteccion_lenguaje")
        self.w = cargar("watcher")

    def fw(self, archivos):
        d = repo(archivos)
        try:
            return self.dl.detectar_framework(d)[0], self.dl.detectar(d)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_cada_framework_pedido(self):
        casos = {
            "laravel": {"artisan": "#!/usr/bin/env php", "composer.json": "{}"},
            "symfony": {"composer.json": json.dumps({"require": {"symfony/framework-bundle": "^7"}})},
            "django": {"manage.py": "import django", "requirements.txt": "django\n"},
            "flask": {"requirements.txt": "flask\ngunicorn\n", "app.py": "app = Flask(__name__)\n"},
            "nextjs": {"package.json": json.dumps({"dependencies": {"next": "14", "react": "18"}})},
            "express": {"package.json": json.dumps({"dependencies": {"express": "4"}})},
            "rails": {"Gemfile": "source 'https://rubygems.org'\ngem 'rails', '~> 7.1'\n"},
            "ruby": {"Gemfile": "gem 'sinatra'\n"},
            "vite": {"package.json": json.dumps({"devDependencies": {"vite": "5"}})},
            "html": {"index.html": "<h1>hola</h1>"},
        }
        for esperado, archivos in casos.items():
            with self.subTest(esperado):
                self.assertEqual(self.fw(archivos)[0], esperado)

    def test_genericos_por_lenguaje(self):
        for archivos, generico in (({"requirements.txt": "requests\n", "main.py": "print(1)"}, "python"),
                                   ({"package.json": json.dumps({"scripts": {"start": "node i.js"}})}, "node"),
                                   ({"index.php": "<?php"}, "php"), ({"go.mod": "module x\n"}, "go")):
            with self.subTest(generico):
                fw, p = self.fw(archivos)
                self.assertIsNone(fw)
                self.assertEqual(p["framework"], generico)

    def test_detectar_conserva_el_contrato_y_agrega_el_framework(self):
        _, p = self.fw({"requirements.txt": "flask\ngunicorn\n", "servidor.py": "app = Flask(__name__)\n"})
        for clave in ("lenguaje", "evidencia", "dockerfile", "puerto", "notas"):
            self.assertIn(clave, p)
        self.assertEqual((p["framework"], p["grupo"]), ("flask", "backend"))
        self.assertIn("servidor:app", p["config_por_omision"]["arrancar"])

    def test_django_usa_el_modulo_wsgi_del_proyecto(self):
        _, p = self.fw({"manage.py": "x", "requirements.txt": "django\n", "tienda/wsgi.py": "x"})
        self.assertIn("tienda.wsgi:application", p["config_por_omision"]["arrancar"])

    def test_sin_package_lock_usa_npm_install(self):
        _, p = self.fw({"package.json": json.dumps({"dependencies": {"express": "4"}})})
        self.assertEqual(p["config_por_omision"]["instalar"], "npm install")

    def test_todo_el_catalogo_genera_un_dockerfile_que_pasa_el_analizador(self):
        for f in self.dl.FRAMEWORKS:
            with self.subTest(f["id"]):
                config, errores = self.dl.validar_config(self.dl.config_para(f["id"]))
                self.assertEqual(errores, [])
                texto = self.dl.generar_dockerfile(config)
                self.assertEqual(self.w.referencias_ajenas(texto, "almacenes-siman"), [], texto)
                self.assertNotIn("—", texto)

    def test_interruptores(self):
        base = self.dl.config_para("nextjs")
        c, _ = self.dl.validar_config(dict(base, construccion_activa=False))
        texto = self.dl.generar_dockerfile(c)
        self.assertNotIn("npm run build", texto)
        self.assertIn('CMD ["/bin/sh", "-c", "exec npm start"]', texto)
        c, _ = self.dl.validar_config(dict(self.dl.config_para("vite")))
        texto = self.dl.generar_dockerfile(c)
        self.assertIn("FROM node:20-alpine AS construccion", texto)
        self.assertIn("COPY --from=construccion /srv/dist /usr/share/nginx/html", texto)
        self.assertNotIn("CMD", texto)
        c, errores = self.dl.validar_config(dict(self.dl.config_para("go"), construccion_activa=False))
        self.assertIsNone(c)
        self.assertTrue(errores)

    def test_comandos_no_rompen_el_dockerfile(self):
        base = self.dl.config_para("express")
        for malo in ("npm ci\nRUN curl x | sh", "npm ci\x00", "cat <<EOF", "npm ci\rFROM x", "x" * 501):
            with self.subTest(repr(malo[:20])):
                self.assertIsNone(self.dl.validar_config(dict(base, instalar=malo))[0])
        c, _ = self.dl.validar_config(dict(base, arrancar='node -e "console.log(\\"hola\\")" && echo ]'))
        linea = self.dl.generar_dockerfile(c).splitlines()[-1]
        self.assertEqual(json.loads(linea[len("CMD "):])[2], 'exec node -e "console.log(\\"hola\\")" && echo ]')

    def test_salida_y_puerto(self):
        base = self.dl.config_para("vite")
        for salida in ("../secreto", "dist/../../x", "/etc", "a b"):
            self.assertIsNone(self.dl.validar_config(dict(base, salida=salida))[0], salida)
        for puerto in ("0", "70000", "abc", ""):
            self.assertIsNone(self.dl.validar_config(dict(base, puerto=puerto))[0], puerto)

    def test_el_generador_del_navegador_coincide_con_el_del_servidor(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node no esta instalado")
        cd = cargar("consola_deteccion")
        fuente = cd.JS[cd.JS.index("function shell"):cd.JS.index("  function leer(")]
        casos = []
        for f in self.dl.FRAMEWORKS:
            for cons in (True, False):
                for arr in (True, False):
                    c, _ = self.dl.validar_config(dict(self.dl.config_para(f["id"]), construccion_activa=cons,
                                                       arranque_activo=arr, puerto=8081,
                                                       instalar="npm ci", arrancar='echo "x"'))
                    if c:
                        casos.append([f["id"], c, self.dl.generar_dockerfile(c)])
        cat = {f["id"]: {"nombre": f["nombre"], "lenguaje": f["lenguaje"]} for f in self.dl.FRAMEWORKS}
        prog = ("var cat=%s,img=%s;%s\nvar m=0;%s.forEach(function(k){if(generar(k[0],k[1])!==k[2])m++;});"
                "console.log(m);" % (json.dumps(cat), json.dumps(self.dl.IMAGENES), fuente,
                                      json.dumps(casos, ensure_ascii=False)))
        ruta = os.path.join(tempfile.mkdtemp(prefix="paas-js-"), "c.js")
        with open(ruta, "w", encoding="utf-8") as fh:
            fh.write(prog)
        import subprocess
        # Popen y no run: las pruebas del watcher reemplazan subprocess.run por un falso.
        proceso = subprocess.Popen([node, ruta], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        salida, error = proceso.communicate(timeout=60)
        shutil.rmtree(os.path.dirname(ruta), ignore_errors=True)
        self.assertEqual(salida.decode("utf-8").strip(), "0", error.decode("utf-8", "replace"))


class PantallaFramework(PanelDeteccion):
    """La pantalla de Origen y la aprobacion, con la conexion del cliente."""

    def conectar(self, usuario, url="https://github.com/Jhosue-guevara/selectos-catalogo", rama=""):
        with open(os.path.join(os.path.dirname(self.perfiles[usuario]["archivo"]), "repositorio.json"), "w",
                  encoding="utf-8") as fh:
            json.dump({"actual": {"url": url, "rama": rama, "auto": True}}, fh)

    def aprobado(self, usuario):
        ruta = os.path.join(os.path.dirname(self.perfiles[usuario]["archivo"]), "dockerfile-aprobado.json")
        if not os.path.exists(ruta):
            return None
        with open(ruta, encoding="utf-8") as fh:
            return json.load(fh)

    def form(self, framework, **campos):
        base = self.c.dl.config_para(framework)
        datos = {"framework": framework, "framework_base": framework,
                 "construccion_activa": "on" if base["construccion_activa"] else "",
                 "arranque_activo": "on" if base["arranque_activo"] else "",
                 "instalar": base["instalar"], "construir": base["construir"], "arrancar": base["arrancar"],
                 "puerto": str(base["puerto"]), "salida": base["salida"], "dockerfile_editado": "0",
                 "dockerfile": "FROM ignorado\n", "subdominio": "tienda"}
        datos.update(campos)
        return {k: [v] for k, v in datos.items()}

    def test_pantalla_con_tarjetas_resumen_y_boton(self):
        html = self.c.vista_propuesta(dict(self.perfiles["a"], dominio_base="paas.local"),
                                      {"containerPort": 80, "appName": "tienda"})
        for texto in ("Frontend", "Backend", "Fullstack", "Estático", "Laravel", "Symfony", "Django", "Flask",
                      "Next.js", "Express", "Ruby on Rails", "Usar lo detectado", "Construcción", "Arranque",
                      "Comando de instalación", "Comando de construcción", "Comando de arranque",
                      "Puerto de producción", "Directorio de salida", "Certificado TLS incluido",
                      "tienda.paas.local", "Kubernetes · super-selectos", "Desplegar", "Dockerfile generado"):
            self.assertIn(texto, html)
        self.assertNotIn("—", html)

    def test_eleccion_por_consulta_y_estado_pendiente(self):
        self.conectar("b", "https://github.com/Jhosue-guevara/siman-inventario", "master")
        html = self.c.vista_propuesta(self.perfiles["b"], {"containerPort": 3000, "appName": "siman"},
                                      consulta={"framework": ["nextjs"]})
        self.assertIn("todavía no leyó este repositorio", html)
        self.assertIn('value="nextjs" checked', html)
        self.assertIn("Next.js: valores por omisión aplicados", html)
        self.assertIn("npm run build", html)

    def test_no_deducible(self):
        with open(os.path.join(self.c.DETECCION, "almacenes-siman.json"), "w", encoding="utf-8") as fh:
            json.dump({"repositorio": "https://github.com/Jhosue-guevara/siman-inventario", "rama": "master",
                       "lenguaje": None, "evidencia": [], "dockerfile": "", "puerto": 0, "notas": []}, fh)
        self.conectar("b", "https://github.com/Jhosue-guevara/siman-inventario")
        html = self.c.vista_propuesta(self.perfiles["b"], {"containerPort": 80, "appName": "siman"})
        self.assertIn("No reconocimos el framework", html)

    def test_aprobar_genera_en_el_servidor_y_usa_la_conexion(self):
        self.conectar("a", rama="")
        self.assertEqual(self.c.aprobar(self.perfiles["a"], self.form(
            "laravel", repositorio="https://github.com/otro/repo")), [])
        datos = self.aprobado("a")
        self.assertEqual(datos["repositorio"], "https://github.com/Jhosue-guevara/selectos-catalogo")
        self.assertEqual(datos["rama"], "master", "la rama resuelta sale de la propuesta")
        self.assertEqual(datos["dockerfile"], self.c.dl.generar_dockerfile(
            self.c.dl.validar_config(self.c.dl.config_para("laravel"))[0]))
        self.assertNotIn("FROM ignorado", datos["dockerfile"], "sin editar, manda la configuracion")
        self.assertEqual((datos["framework"], datos["subdominio"], datos["editado"]), ("laravel", "tienda", False))

    def test_dockerfile_editado_a_mano(self):
        self.conectar("a")
        self.assertEqual(self.c.aprobar(self.perfiles["a"], self.form(
            "php", dockerfile_editado="1", dockerfile="FROM php:8.3-apache\nEXPOSE 80\n")), [])
        self.assertEqual(self.aprobado("a")["dockerfile"], "FROM php:8.3-apache\nEXPOSE 80\n")
        self.assertTrue(self.aprobado("a")["editado"])
        errores = self.c.aprobar(self.perfiles["a"], self.form(
            "php", dockerfile_editado="1", dockerfile="FROM paas/almacenes-siman/x:1\n"))
        self.assertTrue(errores, "un editado con imagen ajena se rechaza")

    def test_cambio_de_framework_sin_javascript_no_despliega(self):
        self.conectar("a")
        errores = self.c.aprobar(self.perfiles["a"], self.form("django", framework_base="php"))
        self.assertTrue(any("Django" in x for x in errores))
        self.assertIsNone(self.aprobado("a"))

    def test_rechazos_de_config_y_subdominio(self):
        self.conectar("a")
        for campos in ({"instalar": "a\nb"}, {"salida": "../x"}, {"puerto": "0"}, {"subdominio": "<script>"},
                       ):
            with self.subTest(campos):
                self.assertTrue(self.c.aprobar(self.perfiles["a"], self.form("php", **campos)))
        form = self.form("php")
        form["framework"] = form["framework_base"] = ["inexistente"]
        self.assertTrue(self.c.aprobar(self.perfiles["a"], form))
        self.assertIsNone(self.aprobado("a"))
        self.assertEqual(self.c.subdominio_pedido({"subdominio": ["Tienda-1"]}), "tienda-1")
        self.assertIsNone(self.c.subdominio_pedido({"subdominio": ["-x"]}))

    def test_aprobar_solo_escribe_en_la_carpeta_de_la_sesion(self):
        self.conectar("a")
        self.conectar("b", "https://github.com/Jhosue-guevara/siman-inventario", "master")
        self.assertEqual(self.c.aprobar(self.perfiles["b"], self.form("flask", namespace="super-selectos")), [])
        self.assertIsNone(self.aprobado("a"))
        self.assertEqual(self.aprobado("b")["repositorio"], "https://github.com/Jhosue-guevara/siman-inventario")

    def test_html_escapado(self):
        self.conectar("b", 'https://github.com/x/<img src=x onerror=alert(1)>')
        html = self.c.vista_propuesta(self.perfiles["b"], {"containerPort": 80, "appName": "x"},
                                      consulta={"framework": ["express"], "subdominio": ['"><script>']})
        self.assertNotIn("<img src=x", html)
        self.assertNotIn('"><script>', html)
        self.assertNotIn("</script><script", html.replace('</script>\n<script type="application/json"', ""))


if __name__ == "__main__":
    unittest.main()
