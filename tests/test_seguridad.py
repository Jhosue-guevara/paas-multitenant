"""
Pruebas de seguridad de la plataforma.

Cada prueba describe un ataque y comprueba que la plataforma lo rechaza.
Contra el codigo vulnerable fallan (el ataque funciona); contra el codigo
corregido pasan.

Uso, desde la raiz del repositorio:

    python -m unittest tests.test_seguridad -v

Para demostrar el ataque contra otra version del codigo, apunte PAAS_CODIGO
a una carpeta con su panel.py, watcher.py y deteccion.py:

    git show e4e1c2e:panel/watcher.py   > /tmp/antes/watcher.py
    git show e4e1c2e:panel/panel.py     > /tmp/antes/panel.py
    git show e4e1c2e:panel/deteccion.py > /tmp/antes/deteccion.py
    PAAS_CODIGO=/tmp/antes python -m unittest tests.test_seguridad -v

Las pruebas que necesitan enlaces simbolicos o tuberias con nombre solo se
ejecutan donde el sistema los permite (Linux). En Windows sin privilegios de
administrador quedan omitidas y el motivo se muestra en la salida.
"""

import http.client
import importlib.util
import io
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import threading
import types
import unittest
import zipfile
from urllib.parse import urlencode

RAIZ_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CODIGO = os.environ.get("PAAS_CODIGO", os.path.join(RAIZ_REPO, "panel"))


def cargar(nombre):
    """Importa panel.py, watcher.py o deteccion.py desde la carpeta CODIGO."""
    if CODIGO not in sys.path:
        sys.path.insert(0, CODIGO)
    spec = importlib.util.spec_from_file_location("bajo_prueba_" + nombre,
                                                  os.path.join(CODIGO, nombre + ".py"))
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


def _puede_enlazar():
    d = tempfile.mkdtemp()
    try:
        os.symlink(os.path.join(d, "a"), os.path.join(d, "b"))
        return True
    except (OSError, NotImplementedError, AttributeError):
        return False
    finally:
        shutil.rmtree(d, ignore_errors=True)


PUEDE_ENLAZAR = _puede_enlazar()
SIN_ENLACES = ("el sistema no permite crear enlaces simbolicos "
               "(en Windows requiere modo desarrollador o administrador)")
SIN_FIFO = "el sistema no tiene tuberias con nombre (os.mkfifo solo existe en POSIX)"

DOCKERFILE = b"FROM nginx:alpine\nCOPY . /usr/share/nginx/html\n"


def values(app="tienda", propio="", base="paas.local", max_rep=2, repo="nginx", tag="alpine"):
    return ('appName: "%s"\n'
            'image:\n  repository: "%s"\n  tag: "%s"\n  pullPolicy: IfNotPresent\n\n'
            'replicaCount: 1\n\n'
            'autoscaling:\n  enabled: true\n  minReplicas: 1\n  maxReplicas: %d\n  targetCPU: 70\n\n'
            'env: []\n\ncontainerPort: 80\n\n'
            'dominio:\n  base: "%s"\n  propio: "%s"\n  tls: false\n  emisor: "letsencrypt-prod"\n\n'
            'rateLimit:\n  enabled: true\n  peticionesPorMinuto: 100\n  conexionesSimultaneas: 5\n'
            % (app, repo, tag, max_rep, base, propio))


def registro_con(ruta, hosts):
    os.makedirs(os.path.dirname(ruta), exist_ok=True)
    with open(ruta, "w", encoding="utf-8") as fh:
        json.dump({"hosts": {h: {"inquilino": ns} for h, ns in hosts.items()}}, fh)


def tar_con(miembros):
    """miembros: lista de (TarInfo, bytes o None)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for info, datos in miembros:
            if datos is not None:
                info.size = len(datos)
                t.addfile(info, io.BytesIO(datos))
            else:
                t.addfile(info)
    return buf.getvalue()


def archivo_tar(nombre, datos):
    return tarfile.TarInfo(nombre), datos


def enlace_tar(nombre, destino, duro=False):
    info = tarfile.TarInfo(nombre)
    info.type = tarfile.LNKTYPE if duro else tarfile.SYMTYPE
    info.linkname = destino
    return info, None


def zip_con_enlace():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("Dockerfile", DOCKERFILE)
        info = zipfile.ZipInfo("secreto")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        z.writestr(info, "/etc/shadow")
    return buf.getvalue()


class WatcherBase(unittest.TestCase):
    """Watcher aislado en una carpeta temporal y con docker, minikube y helm simulados."""

    def setUp(self):
        self.w = cargar("watcher")
        self.tmp = tempfile.mkdtemp(prefix="paas-prueba-")
        self.admin = os.path.join(self.tmp, "admin")
        os.makedirs(self.admin)
        self.w.RAIZ = os.path.join(self.tmp, "clientes")
        self.w.ESTADO = os.path.join(self.admin, "estado.json")
        self.w.BITACORA = os.path.join(self.admin, "despliegues.log")
        self.w.REGISTRO_DOMINIOS = os.path.join(self.admin, "dominios.json")
        self.w.CONSTRUCCIONES = os.path.join(self.admin, "construcciones.json")
        # Toda la zona del administrador queda en la carpeta temporal de la prueba.
        self.w.REPOSITORIOS = os.path.join(self.admin, "repositorios.json")
        if hasattr(self.w, "DETECCION"):
            self.w.DETECCION = os.path.join(self.admin, "deteccion")
        if hasattr(self.w, "BASES"):
            self.w.BASES = os.path.join(self.admin, "bases")
        self.w.DOMINIO_BASE = "paas.local"
        self.w.registrar = lambda mensaje: None
        self.llamadas = []
        self.ingress_del_cluster = {"items": []}
        self.al_construir = None
        # Docker simulado: imagenes locales del almacen y fallos a voluntad.
        self.almacen = set()
        self.minikube_falla = False
        self.rmi_falla = False
        # Nodos simulados: imagenes que llegaron de verdad con minikube image load.
        self.en_nodos = set()                  # (nodo, imagen)
        self.nodos = ["minikube", "minikube-m02", "minikube-m03"]
        self.nodos_rebeldes = {}
        self.carga_silenciosa_falla = False
        # Builder de buildx con driver docker-container: build termina en 0 sin dejar la imagen.
        self.build_sin_cargar = False
        self.buildx_tambien_falla = False
        self.w.subprocess.run = self._ejecutar

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    @staticmethod
    def _resultado(codigo=0, salida="", error=""):
        return types.SimpleNamespace(returncode=codigo, stdout=salida, stderr=error)

    def _ejecutar(self, cmd, **kw):
        llamada = {"cmd": list(cmd)}
        if cmd[:2] == ["docker", "build"]:
            contexto = cmd[-1]
            dockerfile = cmd[cmd.index("--file") + 1]
            with open(dockerfile, "rb") as fh:
                llamada["dockerfile"] = fh.read()
            llamada["archivos"] = sorted(os.listdir(contexto))
            if self.al_construir:
                self.al_construir()
            self.llamadas.append(llamada)
            # Una imagen paas/ solo existe si esta en el almacen local.
            for linea in llamada["dockerfile"].decode("utf-8", "replace").splitlines():
                partes = linea.split()
                if partes and partes[0].upper() == "FROM" and len(partes) > 1:
                    base = partes[1]
                    if base.startswith("paas/") and base not in self.almacen:
                        llamada["fallo"] = "pull access denied for %s" % base
                        return self._resultado(1, error=llamada["fallo"])
                    llamada.setdefault("bases", []).append(base)
            if not self.build_sin_cargar:
                self.almacen.add(cmd[cmd.index("--tag") + 1])
            return self._resultado()
        if cmd[:3] == ["docker", "image", "inspect"]:
            self.llamadas.append(llamada)
            presente = cmd[-1] in self.almacen
            return self._resultado(0 if presente else 1, salida="sha256:abc\n" if presente else "")
        if cmd[:3] == ["docker", "buildx", "build"]:
            self.llamadas.append(llamada)
            if self.buildx_tambien_falla:
                return self._resultado()
            self.almacen.add(cmd[cmd.index("--tag") + 1])
            return self._resultado()
        if cmd[:3] == ["docker", "image", "ls"]:
            self.llamadas.append(llamada)
            return self._resultado(salida="\n".join(sorted(self.almacen)) + "\n")
        if cmd[:2] == ["docker", "rmi"]:
            self.llamadas.append(llamada)
            if self.rmi_falla:
                return self._resultado(1, error="conflict: unable to remove")
            for nombre in cmd[2:]:
                if not nombre.startswith("-"):
                    self.almacen.discard(nombre)
            return self._resultado()
        if cmd[:2] == ["docker", "builder"]:
            self.llamadas.append(llamada)
            return self._resultado()
        if "image" in cmd and "load" in cmd:
            llamada["almacen"] = set(self.almacen)
            self.llamadas.append(llamada)
            if self.minikube_falla:
                return self._resultado(1, error="minikube no responde")
            imagen = cmd[-1]
            nodos = [cmd[cmd.index("--node") + 1]] if "--node" in cmd else list(self.nodos)
            for nodo in nodos:
                # Un nodo "rebelde" no recibe la imagen las primeras N veces, sin error.
                if self.nodos_rebeldes.get(nodo, 0) > 0:
                    self.nodos_rebeldes[nodo] -= 1
                elif not self.carga_silenciosa_falla:
                    self.en_nodos.add((nodo, imagen))
            return self._resultado()
        if len(cmd) > 2 and cmd[1:3] == ["node", "list"]:
            self.llamadas.append(llamada)
            return self._resultado(salida="".join("%s\t192.168.49.%d\n" % (n, i + 2)
                                                  for i, n in enumerate(self.nodos)))
        if "crictl" in cmd and "inspecti" in cmd:
            self.llamadas.append(llamada)
            ref = cmd[-1][len("docker.io/"):] if cmd[-1].startswith("docker.io/") else cmd[-1]
            nodo = cmd[cmd.index("-n") + 1]
            return self._resultado(0 if (nodo, ref) in self.en_nodos else 1)
        if cmd[0] == "helm":
            llamada["values_ruta"] = cmd[cmd.index("--values") + 1]
            with open(llamada["values_ruta"], encoding="utf-8") as fh:
                llamada["values"] = fh.read()
        self.llamadas.append(llamada)
        if cmd[0] == "kubectl":
            return types.SimpleNamespace(returncode=0, stdout=json.dumps(self.ingress_del_cluster), stderr="")
        salida = "NAME: x\nSTATUS: deployed\nREVISION: 1\n" if cmd[0] == "helm" else ""
        return types.SimpleNamespace(returncode=0, stdout=salida, stderr="")

    def helm_llamado(self):
        return any(c["cmd"][0] == "helm" for c in self.llamadas)

    def values_de_helm(self):
        return [c["values"] for c in self.llamadas if c["cmd"][0] == "helm"]

    def docker_llamado(self):
        """Solo las construcciones (docker build)."""
        return [c for c in self.llamadas if c["cmd"][:2] == ["docker", "build"]]

    def construir_para(self, cliente, dockerfile, app="app", etiqueta="b1"):
        carpeta = os.path.join(self.w.RAIZ, cliente, "build")
        os.makedirs(carpeta, exist_ok=True)
        with open(os.path.join(carpeta, "Dockerfile"), "wb") as fh:
            fh.write(dockerfile.encode("utf-8"))
        with open(os.path.join(carpeta, "solicitud.json"), "w", encoding="utf-8") as fh:
            json.dump({"archivo": "Dockerfile", "etiqueta": etiqueta, "etiqueta_app": app,
                       "nombre_original": "Dockerfile", "formato": "texto", "imagen_base": "nginx"}, fh)
        return self.w.construir_imagen(cliente, self.w.CLIENTES[cliente], carpeta, {})

    def cliente(self, nombre, texto_values):
        carpeta = os.path.join(self.w.RAIZ, nombre)
        os.makedirs(carpeta, exist_ok=True)
        ruta = os.path.join(carpeta, "values.yaml")
        with open(ruta, "w", encoding="utf-8") as fh:
            fh.write(texto_values)
        return ruta

    def desplegar(self, cliente, ruta):
        entrada = {}
        ok = self.w.desplegar(cliente, self.w.CLIENTES[cliente], ruta, entrada)
        return ok, entrada


# ============================================================ 1. colision de dominios
class ColisionDominiosWatcher(WatcherBase):
    """El watcher es la ultima barrera: el panel puede ser evadido."""

    def test_rechaza_subdominio_de_otro_inquilino(self):
        registro_con(self.w.REGISTRO_DOMINIOS, {"tienda.paas.local": "super-selectos"})
        ruta = self.cliente("almacenes-siman", values(app="tienda"))
        ok, entrada = self.desplegar("almacenes-siman", ruta)
        self.assertFalse(self.helm_llamado(), "helm se ejecuto con el subdominio de otro cliente")
        self.assertFalse(ok)
        self.assertIn("dominio", (entrada.get("motivo") or "").lower())

    def test_rechaza_variante_en_mayusculas(self):
        registro_con(self.w.REGISTRO_DOMINIOS, {"tienda.paas.local": "super-selectos"})
        ruta = self.cliente("almacenes-siman", values(app="Tienda"))
        ok, _ = self.desplegar("almacenes-siman", ruta)
        self.assertFalse(self.helm_llamado(), "'Tienda' produce el mismo host que 'tienda'")

    def test_rechaza_dominio_propio_de_otro_inquilino(self):
        registro_con(self.w.REGISTRO_DOMINIOS, {"tienda.ejemplo.com": "super-selectos"})
        ruta = self.cliente("almacenes-siman", values(app="siman", propio="tienda.ejemplo.com"))
        ok, _ = self.desplegar("almacenes-siman", ruta)
        self.assertFalse(self.helm_llamado(), "helm se ejecuto con el dominio propio de otro cliente")

    def test_rechaza_base_manipulada(self):
        ruta = self.cliente("almacenes-siman", values(app="siman", base="victima.com"))
        ok, _ = self.desplegar("almacenes-siman", ruta)
        self.assertFalse(self.helm_llamado(), "el cliente cambio el dominio base de la plataforma")

    def test_clave_duplicada_no_engana_al_watcher(self):
        """
        En YAML la ultima clave repetida gana. Si el watcher comprobara la primera,
        validaria 'siman' y Helm desplegaria 'tienda'.
        """
        registro_con(self.w.REGISTRO_DOMINIOS, {"tienda.paas.local": "super-selectos"})
        ruta = self.cliente("almacenes-siman", values(app="siman") + 'appName: "tienda"\n')
        self.desplegar("almacenes-siman", ruta)
        for texto in self.values_de_helm():
            self.assertNotIn("tienda", texto, "Helm recibio un nombre distinto del comprobado")

    def test_clave_anidada_no_engana_al_watcher(self):
        registro_con(self.w.REGISTRO_DOMINIOS, {"tienda.paas.local": "super-selectos"})
        texto = values(app="siman").replace('image:\n', 'image:\n  appName: "tienda"\n')
        ruta = self.cliente("almacenes-siman", texto)
        self.desplegar("almacenes-siman", ruta)
        for t in self.values_de_helm():
            self.assertNotIn("tienda", t)

    def test_tope_del_plan_duplicado_no_engana_al_watcher(self):
        texto = (values(app="siman", max_rep=2)
                 + "autoscaling:\n  enabled: true\n  minReplicas: 1\n  maxReplicas: 99\n  targetCPU: 70\n")
        ruta = self.cliente("almacenes-siman", texto)
        self.desplegar("almacenes-siman", ruta)
        for t in self.values_de_helm():
            self.assertNotIn("99", t, "Helm recibio 99 replicas aunque el plan permite 3")

    def test_cambio_durante_la_construccion_no_llega_a_helm(self):
        """TOCTOU: el cliente cambia values.yaml mientras se construye su imagen."""
        registro_con(self.w.REGISTRO_DOMINIOS, {"tienda.paas.local": "super-selectos"})
        ruta = self.cliente("almacenes-siman", values(app="siman"))
        build = os.path.join(os.path.dirname(ruta), "build")
        os.makedirs(build)
        with open(os.path.join(build, "Dockerfile"), "wb") as fh:
            fh.write(DOCKERFILE)
        with open(os.path.join(build, "solicitud.json"), "w", encoding="utf-8") as fh:
            json.dump({"archivo": "Dockerfile", "etiqueta": "b1", "etiqueta_app": "siman"}, fh)

        def cambiar_values():
            with open(ruta, "w", encoding="utf-8") as fh:
                fh.write(values(app="tienda"))
        self.al_construir = cambiar_values
        self.desplegar("almacenes-siman", ruta)
        helm = [c for c in self.llamadas if c["cmd"][0] == "helm"]
        self.assertTrue(helm, "el despliegue legitimo deberia haber llegado a Helm")
        self.assertNotEqual(os.path.abspath(helm[0]["values_ruta"]), os.path.abspath(ruta),
                            "Helm lee el archivo del cliente despues de la comprobacion")
        self.assertNotIn("tienda", helm[0]["values"])

    def test_el_registro_se_siembra_desde_el_cluster(self):
        """Al arrancar, el nombre que diga el archivo del cliente no debe reclamar un dominio ajeno."""
        self.cliente("almacenes-siman", values(app="tienda"))
        self.ingress_del_cluster = {"items": [
            {"metadata": {"namespace": "super-selectos"}, "spec": {"rules": [{"host": "tienda.paas.local"}]}},
            {"metadata": {"namespace": "almacenes-siman"}, "spec": {"rules": [{"host": "siman.paas.local"}]}},
        ]}
        self.w.sembrar_dominios()
        with open(self.w.REGISTRO_DOMINIOS, encoding="utf-8") as fh:
            hosts = json.load(fh)["hosts"]
        self.assertEqual(hosts.get("tienda.paas.local", {}).get("inquilino"), "super-selectos")
        self.assertEqual(hosts.get("siman.paas.local", {}).get("inquilino"), "almacenes-siman")

    def test_el_formato_del_panel_se_acepta(self):
        """Control: un values.yaml escrito por el panel (comentarios y variables) se despliega."""
        texto = ("# ====\n#  Generado desde el panel\n# ====\n\n"
                 + values(app="siman").replace("env: []", 'env:\n  - name: "API_URL"\n    value: "https://x.sv"'))
        ruta = self.cliente("almacenes-siman", texto)
        ok, entrada = self.desplegar("almacenes-siman", ruta)
        self.assertTrue(ok, entrada)
        self.assertIn("API_URL", self.values_de_helm()[0])

    def test_el_dueno_puede_redesplegar_y_queda_registrado(self):
        registro_con(self.w.REGISTRO_DOMINIOS, {"tienda.paas.local": "super-selectos"})
        ruta = self.cliente("super-selectos", values(app="tienda", propio="tienda.ejemplo.com"))
        ok, _ = self.desplegar("super-selectos", ruta)
        self.assertTrue(ok)
        with open(self.w.REGISTRO_DOMINIOS, encoding="utf-8") as fh:
            hosts = json.load(fh)["hosts"]
        self.assertEqual(hosts["tienda.ejemplo.com"]["inquilino"], "super-selectos")

    def test_cambiar_de_nombre_libera_el_anterior(self):
        registro_con(self.w.REGISTRO_DOMINIOS, {"tienda.paas.local": "super-selectos"})
        ruta = self.cliente("super-selectos", values(app="tienda2"))
        self.assertTrue(self.desplegar("super-selectos", ruta)[0])
        with open(self.w.REGISTRO_DOMINIOS, encoding="utf-8") as fh:
            hosts = json.load(fh)["hosts"]
        self.assertNotIn("tienda.paas.local", hosts)
        self.assertEqual(hosts["tienda2.paas.local"]["inquilino"], "super-selectos")


class FormatoDelPanel(WatcherBase):
    """Control: el analizador estricto del watcher acepta lo que escribe el panel de verdad."""

    def test_values_escrito_por_el_panel_se_despliega(self):
        p = cargar("panel")
        for env in ([], [{"name": "API_URL", "value": 'https://x.sv/?a=1&b="2"'},
                         {"name": "MODO", "value": "ñandú: sí"}]):
            d = p.valores_por_defecto()
            d.update(appName="siman", env=env, dominioPropio="siman.ejemplo.com", tls=True,
                     maxReplicas=3, rpm=300, conexiones=10)
            ruta = os.path.join(self.w.RAIZ, "almacenes-siman", "values.yaml")
            os.makedirs(os.path.dirname(ruta), exist_ok=True)
            p.escribir_valores(ruta, d, "Almacenes Siman")
            self.llamadas.clear()
            ok, entrada = self.desplegar("almacenes-siman", ruta)
            self.assertTrue(ok, entrada)
            values_helm = self.values_de_helm()[0]
            for v in env:
                self.assertIn(json.dumps(v["value"]), values_helm)
            self.assertIn('propio: "siman.ejemplo.com"', values_helm)


class ColisionDominiosPanel(unittest.TestCase):
    """Prueba de caja negra contra el servidor HTTP del panel."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="paas-panel-")
        os.environ["PAAS_BASE"] = cls.tmp
        cls.p = cargar("panel")
        cls.p.REGISTRO = os.path.join(cls.tmp, "clientes.json")
        cls.p.REGISTRO_DOMINIOS = os.path.join(cls.tmp, "admin", "dominios.json")
        cls.p.DOMINIO_BASE = "paas.local"
        registro_con(cls.p.REGISTRO_DOMINIOS, {"tienda.paas.local": "super-selectos",
                                               "tienda.ejemplo.com": "super-selectos"})
        clientes = {}
        for usuario, ns, app in (("a", "super-selectos", "tienda"), ("b", "almacenes-siman", "siman")):
            carpeta = os.path.join(cls.tmp, ns)
            os.makedirs(carpeta)
            ruta = os.path.join(carpeta, "values.yaml")
            with open(ruta, "w", encoding="utf-8") as fh:
                fh.write(values(app=app))
            sal, h = cls.p.hashear("clave-de-prueba")
            clientes[usuario] = {"nombre": usuario.upper(), "namespace": ns, "archivo": ruta,
                                 "sal": sal, "hash": h,
                                 "plan": {"maxReplicas": 3, "maxRpm": 300, "maxConexiones": 10}}
        cls.p.guardar_registro(clientes)
        cls.values_b = clientes["b"]["archivo"]
        cls.p.Manejador.log_message = lambda *a, **k: None
        cls.srv = cls.p.ThreadingHTTPServer(("127.0.0.1", 0), cls.p.Manejador)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.puerto = cls.srv.server_address[1]
        cls.cookie = cls._entrar("b")

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def _peticion(cls, metodo, ruta, campos=None, cookie=None):
        c = http.client.HTTPConnection("127.0.0.1", cls.puerto, timeout=10)
        cuerpo = urlencode(campos or {}, doseq=True)
        cab = {"Content-Type": "application/x-www-form-urlencoded"}
        if cookie:
            cab["Cookie"] = cookie
        c.request(metodo, ruta, cuerpo if metodo == "POST" else None, cab)
        r = c.getresponse()
        return r.status, r.getheader("Set-Cookie") or "", r.read().decode("utf-8", "replace")

    @classmethod
    def _entrar(cls, usuario):
        _, galleta, _ = cls._peticion("POST", "/acceder",
                                      {"usuario": usuario, "contrasena": "clave-de-prueba"})
        return galleta.split(";")[0]

    @classmethod
    def _seguir(cls, ruta, cookie=None, saltos=5):
        """GET siguiendo redirecciones. Devuelve (estado, ruta final, html)."""
        for _ in range(saltos):
            c = http.client.HTTPConnection("127.0.0.1", cls.puerto, timeout=10)
            c.request("GET", ruta, headers={"Cookie": cookie or cls.cookie})
            r = c.getresponse()
            cuerpo = r.read().decode("utf-8", "replace")
            if r.status in (301, 302, 303) and r.getheader("Location"):
                ruta = r.getheader("Location")
                continue
            return r.status, ruta, cuerpo
        raise AssertionError("demasiadas redirecciones desde %s" % ruta)

    def _csrf(self):
        # Ajustes > General siempre tiene un formulario con el csrf de la sesion.
        _, _, html = self._seguir("/despliegue")
        return re.search(r'name="csrf" value="([^"]+)"', html).group(1)

    def _values_b(self):
        with open(self.values_b, encoding="utf-8") as fh:
            return fh.read()

    def setUp(self):
        with open(self.values_b, "w", encoding="utf-8") as fh:
            fh.write(values(app="siman"))

    def test_no_acepta_el_nombre_de_otro_inquilino(self):
        self._peticion("POST", "/guardar/despliegue", {
            "csrf": self._csrf(), "seccion_escalado": "1", "appName": "tienda",
            "containerPort": "80", "replicaCount": "1", "minReplicas": "1",
            "maxReplicas": "2", "targetCPU": "70", "autoscaling": "on"}, self.cookie)
        self.assertNotIn('appName: "tienda"', self._values_b(),
                         "el panel guardo el nombre de aplicacion de otro cliente")

    def test_no_acepta_el_dominio_propio_de_otro_inquilino(self):
        self._peticion("POST", "/guardar/dominios", {
            "csrf": self._csrf(), "seccion_dominio": "1",
            "dominioPropio": "tienda.ejemplo.com"}, self.cookie)
        self.assertNotIn("tienda.ejemplo.com", self._values_b(),
                         "el panel guardo el dominio propio de otro cliente")

    def test_el_editor_yaml_tampoco_lo_acepta(self):
        self._peticion("POST", "/guardar/configuracion", {
            "csrf": self._csrf(), "contenido": values(app="tienda")}, self.cookie)
        self.assertNotIn('appName: "tienda"', self._values_b(),
                         "el editor YAML guardo el nombre de aplicacion de otro cliente")

    def test_no_acepta_el_dominio_base_como_propio(self):
        self._peticion("POST", "/guardar/dominios", {
            "csrf": self._csrf(), "seccion_dominio": "1", "dominioPropio": "paas.local"}, self.cookie)
        self.assertNotIn('propio: "paas.local"', self._values_b())

    def test_no_acepta_la_imagen_construida_de_otro(self):
        self._peticion("POST", "/guardar/imagen", {
            "csrf": self._csrf(), "modo": "enlace",
            "repository": "paas/super-selectos/tienda", "tag": "b1"}, self.cookie)
        self.assertNotIn("paas/super-selectos", self._values_b())

    def test_la_subida_queda_bajo_su_inquilino(self):
        limite = "----limite-de-prueba"
        partes = []
        for nombre, valor in (("csrf", self._csrf()), ("modo", "archivo")):
            partes.append('--%s\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n'
                          % (limite, nombre, valor))
        partes.append('--%s\r\nContent-Disposition: form-data; name="contexto"; filename="Dockerfile"\r\n'
                      'Content-Type: application/octet-stream\r\n\r\n' % limite)
        cuerpo = "".join(partes).encode() + DOCKERFILE + ("\r\n--%s--\r\n" % limite).encode()
        c = http.client.HTTPConnection("127.0.0.1", self.puerto, timeout=10)
        c.request("POST", "/guardar/imagen", cuerpo, {
            "Content-Type": "multipart/form-data; boundary=%s" % limite, "Cookie": self.cookie})
        c.getresponse().read()
        self.assertIn('repository: "paas/almacenes-siman/', self._values_b())

    def test_un_nombre_libre_se_guarda(self):
        self._peticion("POST", "/guardar/despliegue", {
            "csrf": self._csrf(), "seccion_escalado": "1", "appName": "siman-nueva",
            "containerPort": "80", "replicaCount": "1", "minReplicas": "1",
            "maxReplicas": "2", "targetCPU": "70", "autoscaling": "on"}, self.cookie)
        self.assertIn('appName: "siman-nueva"', self._values_b())


# ============================================================ 1c. imagenes construidas por otro inquilino
class ImagenesDeOtroInquilino(WatcherBase):
    """Las imagenes que construye la plataforma son privadas de cada inquilino."""

    def _desplegar_con(self, repo):
        ruta = self.cliente("almacenes-siman", values(app="siman", repo=repo, tag="b1"))
        return self.desplegar("almacenes-siman", ruta)[0]

    def test_no_usa_la_imagen_construida_de_otro(self):
        self._desplegar_con("paas/super-selectos/tienda")
        self.assertFalse(self.helm_llamado(), "se desplego la imagen privada de otro cliente")

    def test_no_usa_la_imagen_de_otro_con_prefijo_de_registro(self):
        self._desplegar_con("docker.io/paas/super-selectos/tienda")
        self.assertFalse(self.helm_llamado(), "docker.io/paas/... es la misma imagen local")

    def test_no_usa_nombres_sin_inquilino(self):
        self._desplegar_con("paas/tienda")
        self.assertFalse(self.helm_llamado(), "paas/<app> no indica a que inquilino pertenece")

    def test_usa_su_propia_imagen(self):
        self.assertTrue(self._desplegar_con("paas/almacenes-siman/siman"))

    def test_construye_bajo_su_inquilino(self):
        carpeta = os.path.join(self.w.RAIZ, "super-selectos", "build")
        os.makedirs(carpeta)
        with open(os.path.join(carpeta, "Dockerfile"), "wb") as fh:
            fh.write(DOCKERFILE)
        with open(os.path.join(carpeta, "solicitud.json"), "w", encoding="utf-8") as fh:
            json.dump({"archivo": "Dockerfile", "etiqueta": "b1", "etiqueta_app": "tienda"}, fh)
        self.w.construir_imagen("super-selectos", self.w.CLIENTES["super-selectos"], carpeta, {})
        etiquetas = [c["cmd"][c["cmd"].index("--tag") + 1] for c in self.docker_llamado()]
        self.assertEqual(etiquetas, ["paas/super-selectos/tienda:b1"])


class DockerfileQueUsaImagenesAjenas(WatcherBase):
    """
    Las imagenes de todos los inquilinos estan en el mismo Docker y la
    construccion usa --pull=false: un Dockerfile podria partir de la imagen
    privada de otro cliente o copiar archivos de ella.
    """

    def _construir_con(self, dockerfile):
        carpeta = os.path.join(self.w.RAIZ, "super-selectos", "build")
        os.makedirs(carpeta, exist_ok=True)
        with open(os.path.join(carpeta, "Dockerfile"), "wb") as fh:
            fh.write(dockerfile.encode("utf-8"))
        with open(os.path.join(carpeta, "solicitud.json"), "w", encoding="utf-8") as fh:
            json.dump({"archivo": "Dockerfile", "etiqueta": "b%d" % len(self.llamadas),
                       "etiqueta_app": "tienda", "nombre_original": "Dockerfile",
                       "formato": "texto", "imagen_base": "nginx"}, fh)
        self.w.construir_imagen("super-selectos", self.w.CLIENTES["super-selectos"], carpeta, {})
        return self.docker_llamado()

    def test_from_imagen_de_otro(self):
        self.assertEqual(self._construir_con("FROM paas/almacenes-siman/siman:b1\n"), [])

    def test_from_con_prefijo_de_registro(self):
        self.assertEqual(self._construir_con("FROM docker.io/paas/almacenes-siman/siman:b1\n"), [])

    def test_from_escondido_en_arg(self):
        self.assertEqual(self._construir_con(
            "ARG BASE=paas/almacenes-siman/siman\nFROM ${BASE}:b1\n"), [])

    def test_from_partido_en_dos_lineas(self):
        self.assertEqual(self._construir_con("FROM \\\n  paas/almacenes-siman/siman:b1\n"), [])

    def test_copy_from_imagen_de_otro(self):
        self.assertEqual(self._construir_con(
            "FROM nginx:alpine\nCOPY --from=paas/almacenes-siman/siman:b1 /app /app\n"), [])

    def test_run_mount_from_imagen_de_otro(self):
        self.assertEqual(self._construir_con(
            "FROM nginx:alpine\nRUN --mount=type=bind,from=paas/almacenes-siman/siman:b1,target=/x cat /x/app\n"), [])

    def test_variable_sin_resolver(self):
        self.assertEqual(self._construir_con("FROM ${IMAGEN}\n"), [])

    # --- diferencias entre la lectura del watcher y la de BuildKit ---
    def test_referencia_entre_comillas(self):
        self.assertEqual(self._construir_con(
            'FROM nginx:alpine\nCOPY --from="paas/almacenes-siman/siman:b1" /app /app\n'), [])

    def test_linea_vacia_dentro_de_una_continuacion(self):
        """BuildKit salta las lineas vacias dentro de una continuacion."""
        self.assertEqual(self._construir_con("FROM \\\n\n  paas/almacenes-siman/siman:b1\n"), [])

    def test_arg_global_no_existe_dentro_de_la_etapa(self):
        """Sin volver a declararlo, el ARG global no existe en la etapa: se usa el valor por defecto."""
        self.assertEqual(self._construir_con(
            "ARG X=nginx\nFROM nginx:alpine\nCOPY --from=${X:-paas/almacenes-siman/siman:b1} /a /a\n"), [])

    def test_arg_predefinido_con_valor_alternativo(self):
        """TARGETARCH lo define BuildKit: ${TARGETARCH:+x} vale x."""
        self.assertEqual(self._construir_con(
            "FROM nginx:alpine\nARG TARGETARCH\n"
            "COPY --from=${TARGETARCH:+paas/almacenes-siman/siman:b1} /a /a\n"), [])

    def test_mount_con_campo_entre_comillas(self):
        """--mount se lee como CSV: las comillas no ocultan la clave from."""
        self.assertEqual(self._construir_con(
            'FROM nginx:alpine\nRUN --mount=type=bind,"from=paas/almacenes-siman/siman:b1",target=/x cat /x/app\n'), [])

    def test_bom_con_directiva_escape(self):
        self.assertEqual(self._construir_con(
            "\ufeff# escape=`\nFROM `\n  paas/almacenes-siman/siman:b1\n"), [])

    def test_identificador_de_imagen(self):
        self.assertEqual(self._construir_con("FROM 0123456789ab\n"), [])
        self.assertEqual(self._construir_con("FROM sha256:%s\n" % ("a" * 64)), [])

    def test_arg_ambiguo_no_se_toma_como_vacio(self):
        """X vale paas/... cuando BuildKit define TARGETARCH; no puede tratarse como vacio."""
        self.assertEqual(self._construir_con(
            "ARG X=${TARGETARCH:+paas/almacenes-siman/siman:b1}\nFROM ${X:-nginx:alpine}\n"), [])

    def test_bandera_entre_comillas(self):
        """BuildKit quita las comillas de las banderas: "--from=..." sigue siendo --from."""
        self.assertEqual(self._construir_con(
            'FROM nginx:alpine\nCOPY "--from=paas/almacenes-siman/siman:b1" /app /app\n'), [])

    def test_mount_entre_comillas_completo(self):
        self.assertEqual(self._construir_con(
            "FROM nginx:alpine\nRUN '--mount=type=bind,from=paas/almacenes-siman/siman:b1,target=/x' cat /x/a\n"), [])

    def test_arg_con_varias_asignaciones_en_una_linea(self):
        """BuildKit expande B con el valor de A anterior a la linea, no con el nuevo."""
        self.assertEqual(self._construir_con(
            "ARG A=paas/almacenes-siman/siman:b1\nARG A=nginx:alpine B=${A}\nFROM ${B}\n"), [])

    def test_env_con_varias_asignaciones_en_una_linea(self):
        self.assertEqual(self._construir_con(
            "FROM nginx:alpine\nENV A=paas/almacenes-siman/siman:b1\nENV A=nginx B=$A\n"
            "COPY --from=${B} /a /a\n"), [])

    def test_continuacion_que_parte_la_bandera(self):
        """BuildKit une las lineas sin anadir espacio: --fr + om=... es --from=..."""
        self.assertEqual(self._construir_con(
            "FROM nginx:alpine\nCOPY --fr\\\nom=paas/almacenes-siman/siman:b1 /a /a\n"), [])

    def test_continuacion_que_parte_la_imagen(self):
        self.assertEqual(self._construir_con("FROM pa\\\nas/almacenes-siman/siman:b1\n"), [])

    def test_espacio_unicode_tras_el_escape(self):
        """
        Python toma \\f como espacio y une las lineas; BuildKit solo admite
        espacio y tabulador tras el escape, asi que para el son dos lineas.
        """
        self.assertEqual(self._construir_con(
            "FROM nginx:alpine \\\f\nFROM paas/almacenes-siman/siman:b1\n"), [])

    def test_espacio_duro_entre_palabras(self):
        self.assertEqual(self._construir_con(
            "FROM nginx:alpine\nCOPY\u00a0--from=paas/almacenes-siman/siman:b1 /a /a\n"), [])

    def test_retorno_de_carro_suelto(self):
        """
        BuildKit separa las lineas solo con \\n. Si el watcher tomara un \\r
        suelto como salto, la continuacion se tragaria el FROM siguiente.
        """
        self.assertEqual(self._construir_con(
            "FROM nginx:alpine\nRUN echo hola \\\r# x\nFROM paas/almacenes-siman/siman:b1\n"), [])

    def test_heredoc_se_rechaza(self):
        """
        Politica preventiva: el cuerpo de un heredoc no son instrucciones para
        BuildKit y el watcher no lo distingue, asi que no se admiten.
        """
        self.assertEqual(self._construir_con(
            "FROM nginx:alpine\nCOPY <<EOF /etc/app.conf\nmodo=produccion\nEOF\n"), [])

    def test_dockerfile_habitual_se_acepta(self):
        """Control: construccion en dos etapas con ARG, --platform, cache y syntax oficial."""
        llamadas = self._construir_con(
            "# syntax=docker/dockerfile:1\n"
            "ARG GO_VERSION=1.22\n"
            "FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine AS build\n"
            "WORKDIR /src\n"
            "COPY . .\n"
            "RUN --mount=type=cache,target=/root/.cache/go-build \\\n"
            "    go build -o /out/app .\n"
            "\n"
            "FROM gcr.io/distroless/static:nonroot\n"
            "COPY --from=build /out/app /app\n"
            'ENTRYPOINT ["/app"]\n')
        self.assertEqual(len(llamadas), 1)

    def test_etapas_propias_e_imagen_propia_se_aceptan(self):
        """Control: varias etapas, sus alias y una imagen del propio inquilino."""
        llamadas = self._construir_con(
            "ARG VERSION=alpine\n"
            "FROM nginx:${VERSION} AS base\n"
            "FROM paas/super-selectos/tienda:b0 AS anterior\n"
            "FROM base\n"
            "COPY --from=anterior /usr/share/nginx/html /usr/share/nginx/html\n"
            "COPY --from=0 /etc/nginx /etc/nginx\n")
        self.assertEqual(len(llamadas), 1)


class AlmacenDeImagenes(WatcherBase):
    """
    Defensa principal del aislamiento: las imagenes de los inquilinos no se
    quedan en el Docker donde se construye. Asi, aunque un Dockerfile engane
    al analizador, la imagen ajena no existe para la siguiente construccion.
    """

    def test_la_imagen_no_queda_en_el_almacen(self):
        self.assertTrue(self.construir_para("super-selectos", "FROM nginx:alpine\n", app="tienda"))
        self.assertEqual(self.almacen, set(), "la imagen sigue en el Docker de construccion")
        cargas = [c for c in self.llamadas if "load" in c["cmd"]]
        self.assertIn("paas/super-selectos/tienda:b1", cargas[0]["almacen"],
                      "la imagen debe borrarse despues de cargarla en el cluster, no antes")

    def test_tampoco_queda_si_falla_la_carga(self):
        self.minikube_falla = True
        self.assertFalse(self.construir_para("super-selectos", "FROM nginx:alpine\n", app="tienda"))
        self.assertEqual(self.almacen, set())

    def test_la_cache_de_construccion_se_vacia(self):
        """RUN --mount=type=cache se comparte por id entre construcciones del mismo Docker."""
        self.construir_para("super-selectos", "FROM nginx:alpine\n", app="tienda")
        posicion_build = max(i for i, c in enumerate(self.llamadas) if c["cmd"][:2] == ["docker", "build"])
        vaciados = [i for i, c in enumerate(self.llamadas) if c["cmd"][:3] == ["docker", "builder", "prune"]]
        self.assertTrue(any(i > posicion_build for i in vaciados), "la cache de BuildKit no se vacio")

    def test_aunque_el_analizador_falle_la_imagen_ajena_no_existe(self):
        """Se desactiva el analizador para simular una evasion que todavia no conocemos."""
        self.assertTrue(self.construir_para("super-selectos", "FROM nginx:alpine\n", app="tienda"))
        # La etiqueta exacta que recibio la imagen de la victima, sea cual sea el formato.
        victima = self.docker_llamado()[0]["cmd"][self.docker_llamado()[0]["cmd"].index("--tag") + 1]
        self.w.referencias_ajenas = lambda texto, namespace: []
        resultado = self.construir_para("almacenes-siman", "FROM %s\n" % victima, app="siman")
        heredadas = [c for c in self.docker_llamado() if victima in c.get("bases", [])]
        self.assertEqual(heredadas, [], "otro cliente construyo a partir de la imagen ajena")
        self.assertFalse(resultado)

    def test_no_construye_si_el_almacen_no_esta_limpio(self):
        self.almacen.add("paas/almacenes-siman/siman:b0")
        self.rmi_falla = True
        self.assertFalse(self.construir_para("super-selectos", "FROM nginx:alpine\n", app="tienda"))
        self.assertEqual(self.docker_llamado(), [], "construyo con imagenes de otro cliente en el almacen")

    def test_al_arrancar_se_vacia_el_almacen(self):
        """Las imagenes que ya estaban en el servidor antes de este cambio tambien se retiran."""
        self.almacen.update({"paas/super-selectos/tienda:b0", "paas/tienda:b20261009", "nginx:alpine"})
        self.assertTrue(self.w.vaciar_almacen())
        self.assertEqual(self.almacen, {"nginx:alpine"})


# ============================================================ 2. enlaces en el contexto
class EnlacesEnDeteccion(unittest.TestCase):
    def setUp(self):
        self.d = cargar("deteccion")

    def _tipo(self, nombre, datos):
        return self.d.inspeccionar(nombre, datos)["tipo"]

    def test_tar_con_enlace_simbolico_a_un_secreto(self):
        datos = tar_con([archivo_tar("Dockerfile", DOCKERFILE), enlace_tar("secreto", "/etc/shadow")])
        self.assertEqual(self._tipo("ctx.tar.gz", datos), "rechazado")

    def test_tar_con_enlace_simbolico_relativo(self):
        datos = tar_con([archivo_tar("Dockerfile", DOCKERFILE), enlace_tar("kube", "../../.kube/config")])
        self.assertEqual(self._tipo("ctx.tar.gz", datos), "rechazado")

    def test_tar_con_enlace_duro(self):
        datos = tar_con([archivo_tar("Dockerfile", DOCKERFILE), enlace_tar("copia", "/etc/passwd", duro=True)])
        self.assertEqual(self._tipo("ctx.tar.gz", datos), "rechazado")

    def test_tar_con_dispositivo(self):
        info = tarfile.TarInfo("disco")
        info.type = tarfile.BLKTYPE
        datos = tar_con([archivo_tar("Dockerfile", DOCKERFILE), (info, None)])
        self.assertEqual(self._tipo("ctx.tar.gz", datos), "rechazado")

    def test_zip_con_enlace_simbolico(self):
        self.assertEqual(self._tipo("ctx.zip", zip_con_enlace()), "rechazado")

    def test_contexto_normal_se_acepta(self):
        datos = tar_con([archivo_tar("Dockerfile", DOCKERFILE), archivo_tar("index.html", b"<h1>ok</h1>")])
        self.assertEqual(self._tipo("ctx.tar.gz", datos), "contexto")


class EnlacesEnWatcher(WatcherBase):
    """El watcher vuelve a comprobarlo: no confia en lo que dejo el panel."""

    def _extraer(self, nombre, datos):
        origen = os.path.join(self.tmp, nombre)
        with open(origen, "wb") as fh:
            fh.write(datos)
        destino = os.path.join(self.tmp, "destino")
        os.makedirs(destino, exist_ok=True)
        return self.w.extraer_contexto(origen, destino), destino

    def test_tar_con_enlace_simbolico(self):
        datos = tar_con([archivo_tar("Dockerfile", DOCKERFILE), enlace_tar("secreto", "/etc/shadow")])
        with self.assertRaises(ValueError):
            self._extraer("ctx.tar.gz", datos)

    def test_tar_con_enlace_duro(self):
        datos = tar_con([archivo_tar("Dockerfile", DOCKERFILE), enlace_tar("copia", "Dockerfile", duro=True)])
        with self.assertRaises(ValueError):
            self._extraer("ctx.tar.gz", datos)

    def test_zip_con_enlace_simbolico(self):
        with self.assertRaises(ValueError):
            self._extraer("ctx.zip", zip_con_enlace())

    @unittest.skipUnless(PUEDE_ENLAZAR, SIN_ENLACES)
    def test_posix_el_enlace_no_llega_al_contexto(self):
        """En Linux el codigo vulnerable crea el enlace dentro del contexto de construccion."""
        datos = tar_con([archivo_tar("Dockerfile", DOCKERFILE), enlace_tar("secreto", "/etc/hostname")])
        try:
            self._extraer("ctx.tar.gz", datos)
        except Exception:
            pass
        destino = os.path.join(self.tmp, "destino")
        enlaces = [n for n in os.listdir(destino) if os.path.islink(os.path.join(destino, n))]
        self.assertEqual(enlaces, [], "el contexto contiene enlaces: %s" % enlaces)


# ============================================================ 3. solicitud.json en build/
class SolicitudDeConstruccion(WatcherBase):

    def _preparar(self, solicitud, archivos=None):
        carpeta = os.path.join(self.w.RAIZ, "super-selectos", "build")
        os.makedirs(carpeta, exist_ok=True)
        for nombre, datos in (archivos or {"Dockerfile": DOCKERFILE}).items():
            with open(os.path.join(carpeta, nombre), "wb") as fh:
                fh.write(datos)
        base = {"archivo": "Dockerfile", "nombre_original": "Dockerfile", "tipo": "dockerfile",
                "formato": "texto", "imagen_base": "nginx:alpine", "etiqueta": "b1",
                "etiqueta_app": "tienda", "cliente": "a"}
        base.update(solicitud)
        with open(os.path.join(carpeta, "solicitud.json"), "w", encoding="utf-8") as fh:
            json.dump(base, fh)
        return carpeta

    def _construir(self, carpeta):
        return self.w.construir_imagen("super-selectos", self.w.CLIENTES["super-selectos"], carpeta, {})

    @staticmethod
    def _foto(carpeta):
        foto = {}
        for nombre in sorted(os.listdir(carpeta)):
            with open(os.path.join(carpeta, nombre), "rb") as fh:
                foto[nombre] = fh.read()
        return foto

    def test_archivo_fuera_de_build_no_llega_al_contexto(self):
        secreto = os.path.join(self.admin, "kubeconfig")
        with open(secreto, "wb") as fh:
            fh.write(b"FROM scratch\n# client-key-data: SECRETO-DEL-SERVIDOR\n")
        carpeta = self._preparar({"archivo": "../../../admin/kubeconfig"})
        self._construir(carpeta)
        filtrado = [c for c in self.docker_llamado() if b"SECRETO-DEL-SERVIDOR" in c["dockerfile"]]
        self.assertEqual(filtrado, [], "un archivo del servidor se uso como Dockerfile")

    def test_etiqueta_no_valida_no_llega_a_docker(self):
        carpeta = self._preparar({"etiqueta": "latest --network=host"})
        self._construir(carpeta)
        self.assertEqual(self.docker_llamado(), [], "docker recibio una etiqueta sin validar")

    def test_el_watcher_no_escribe_en_build(self):
        carpeta = self._preparar({})
        antes = self._foto(carpeta)
        self.assertTrue(self._construir(carpeta))
        self.assertEqual(self._foto(carpeta), antes,
                         "el watcher (paas-admin) escribio en build/, que controla el cliente")

    def test_no_reconstruye_la_misma_solicitud(self):
        carpeta = self._preparar({})
        self.assertTrue(self._construir(carpeta))
        self.assertIsNone(self._construir(carpeta))
        self.assertEqual(len(self.docker_llamado()), 1)

    @unittest.skipUnless(PUEDE_ENLAZAR, SIN_ENLACES)
    def test_posix_solicitud_enlazada_a_archivo_del_administrador(self):
        """Antes: tras construir, el watcher reescribia el destino del enlace con sus permisos."""
        carpeta = self._preparar({})
        objetivo = os.path.join(self.admin, "estado-ajeno.json")
        with open(os.path.join(carpeta, "solicitud.json"), "rb") as fh:
            contenido = fh.read()
        with open(objetivo, "wb") as fh:
            fh.write(contenido)
        os.remove(os.path.join(carpeta, "solicitud.json"))
        os.symlink(objetivo, os.path.join(carpeta, "solicitud.json"))
        self._construir(carpeta)
        with open(objetivo, "rb") as fh:
            self.assertEqual(fh.read(), contenido, "el watcher escribio a traves del enlace")

    @unittest.skipUnless(PUEDE_ENLAZAR, SIN_ENLACES)
    def test_posix_dockerfile_enlazado_a_un_secreto(self):
        secreto = os.path.join(self.admin, "kubeconfig")
        with open(secreto, "wb") as fh:
            fh.write(b"FROM scratch\n# SECRETO-DEL-SERVIDOR\n")
        carpeta = self._preparar({}, archivos={})
        os.symlink(secreto, os.path.join(carpeta, "Dockerfile"))
        self._construir(carpeta)
        filtrado = [c for c in self.docker_llamado() if b"SECRETO-DEL-SERVIDOR" in c["dockerfile"]]
        self.assertEqual(filtrado, [], "el watcher siguio el enlace hasta un archivo del servidor")

    @unittest.skipUnless(hasattr(os, "mkfifo"), SIN_FIFO)
    def test_posix_solicitud_como_tuberia_no_bloquea(self):
        carpeta = self._preparar({})
        os.remove(os.path.join(carpeta, "solicitud.json"))
        os.mkfifo(os.path.join(carpeta, "solicitud.json"))
        hilo = threading.Thread(target=self._construir, args=(carpeta,), daemon=True)
        hilo.start()
        hilo.join(5)
        self.assertFalse(hilo.is_alive(), "el watcher quedo bloqueado leyendo una tuberia")


if __name__ == "__main__":
    unittest.main(verbosity=2)
