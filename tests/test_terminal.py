"""
Pruebas de la consola web (kubectl exec por WebSocket).

El servicio (registros.atender_exec) se prueba con kubectl y un pty falsos;
el panel (consola_terminal.servir_websocket) con un socket falso que habla
RFC 6455. Las pruebas del pty real solo corren en Linux.

    python -m unittest tests.test_terminal -v
"""

import base64
import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import threading
import types
import unittest
from email.message import Message

from tests.test_seguridad import cargar

NS_B, APP_B = "almacenes-siman", "tienda-siman"
POD_B = "tienda-siman-6d9f7c-abcde"
POD_A = "tienda-selectos-5c8d-zzzzz"
EN_LINUX = sys.platform.startswith("linux")


# ------------------------------------------------------------ servicio
class FakeTerminal:
    def __init__(self, cmd):
        self.cmd = cmd
        self.escrito, self.tamanos = [], []
        self.salida = [b"$ "]
        self.fin = threading.Event()

    def leer(self, n=65536):
        if self.salida:
            return self.salida.pop(0)
        self.fin.wait(5)
        return b""

    def escribir(self, datos):
        self.escrito.append(datos)

    def tam(self, c, f):
        self.tamanos.append((c, f))

    def terminar(self):
        self.fin.set()


def kubectl_con_shells(existentes, otro_error=False):
    llamadas = []

    def ejecutar(cmd, **kw):
        llamadas.append(list(cmd))
        shell = cmd[cmd.index("--") + 1]
        if otro_error:
            return types.SimpleNamespace(returncode=1, stdout="", stderr="Unable to connect to the server")
        if shell in existentes:
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")
        return types.SimpleNamespace(returncode=126, stdout="", stderr=(
            'error: exec: "%s": stat %s: no such file or directory' % (shell, shell)))
    ejecutar.llamadas = llamadas
    return ejecutar


class ServicioExec(unittest.TestCase):
    def setUp(self):
        self.r = cargar("registros")
        self.r._consolas.clear()
        self.r.VIGILANCIA = 0.01
        self.r.print = lambda *a, **k: None
        self.pods_b = [{"nombre": POD_B, "listo": True}]
        self.salida = []
        self.terminales = []

    def _abrir(self, cmd):
        t = FakeTerminal(cmd)
        self.terminales.append(t)
        return t

    def _exec(self, mensajes, pod=POD_B, shells=("/bin/sh",), reloj=None, **extra):
        cola = [json.dumps(m).encode() + b"\n" for m in mensajes]

        def leer():
            if cola:
                return cola.pop(0)
            # sin mas entrada: el panel espera hasta que el servicio cierre
            if self.terminales:
                self.terminales[0].fin.wait(5)
            return b""
        p = {"op": "exec", "namespace": NS_B, "app": APP_B, "pod": pod}
        kw = {"ejecutar": kubectl_con_shells(shells), "abrir": self._abrir,
              "cerrar": lambda: self.terminales and self.terminales[0].terminar()}
        if reloj:
            kw["reloj"] = reloj
        kw.update(extra)
        self.r.atender_exec(p, self.pods_b, leer, self.salida.append, **kw)
        return [json.loads(x) for x in self.salida]

    def test_valida_namespace_y_pod(self):
        for p in ({"op": "exec", "namespace": "kube-system", "app": APP_B, "pod": POD_B},
                  {"op": "exec", "namespace": "ingress-nginx", "app": APP_B, "pod": POD_B},
                  {"op": "exec", "namespace": NS_B, "app": APP_B, "pod": "../etc"},
                  {"op": "exec", "namespace": NS_B, "app": APP_B}):
            with self.assertRaises(ValueError, msg=p):
                self.r.validar(p)

    def test_pod_de_otro_inquilino_rechazado(self):
        r = self._exec([], pod=POD_A)
        self.assertFalse(r[0]["ok"])
        self.assertFalse(self.terminales, "se abrio una consola en un pod ajeno")

    def test_atender_no_abre_exec(self):
        salida = []
        self.r.atender({"op": "exec", "namespace": NS_B, "app": APP_B, "pod": POD_B}, salida.append,
                       ejecutar=lambda *a, **k: self.fail("no debe llamar a kubectl"))
        self.assertFalse(json.loads(salida[0])["ok"])

    def test_bash_y_si_no_sh(self):
        ejecutar = kubectl_con_shells(("/bin/sh",))
        self.assertEqual(self.r.elegir_shell(NS_B, POD_B, ejecutar), "/bin/sh")
        self.assertEqual([c[c.index("--") + 1] for c in ejecutar.llamadas], ["/bin/bash", "/bin/sh"])
        self.assertEqual(self.r.elegir_shell(NS_B, POD_B, kubectl_con_shells(("/bin/bash", "/bin/sh"))),
                         "/bin/bash")

    def test_sin_shell_avisa_con_claridad(self):
        r = self._exec([], shells=())
        self.assertFalse(r[0]["ok"])
        self.assertIn("/bin/bash ni /bin/sh", r[0]["error"])
        self.assertFalse(self.terminales)

    def test_otro_error_no_se_confunde_con_sin_shell(self):
        with self.assertRaises(ValueError) as ctx:
            self.r.elegir_shell(NS_B, POD_B, kubectl_con_shells((), otro_error=True))
        self.assertNotIn("/bin/sh", str(ctx.exception))

    def test_sesion_entrada_tam_y_namespace_ignorado(self):
        r = self._exec([{"t": "in", "d": base64.b64encode(b"ls\r").decode()},
                        {"t": "tam", "c": 9999, "f": 1},
                        {"t": "tam", "c": "80", "f": 24},
                        {"t": "in", "d": base64.b64encode(b"x").decode(), "namespace": "kube-system"}])
        self.assertTrue(r[0]["ok"])
        self.assertEqual(r[0]["shell"], "/bin/sh")
        t = self.terminales[0]
        self.assertIn("--namespace", t.cmd)
        self.assertEqual(t.cmd[t.cmd.index("--namespace") + 1], NS_B)
        self.assertNotIn("kube-system", " ".join(t.cmd))
        self.assertEqual(t.escrito, [b"ls\r", b"x"])
        self.assertEqual(t.tamanos, [(400, 5)], "el tamano se acota y los no enteros se ignoran")
        self.assertTrue(any(m.get("t") == "out" for m in r))
        self.assertEqual(r[-1]["t"], "fin")

    def test_tope_de_dos_consolas(self):
        self.r._consolas[NS_B] = 2
        r = self._exec([])
        self.assertFalse(r[0]["ok"])
        self.assertIn("2 consolas", r[0]["error"])
        self.assertFalse(self.terminales)
        self.assertEqual(self.r._consolas[NS_B], 2)

    def test_inactividad_del_lado_del_servicio(self):
        reloj = [0.0]

        def avanzar():
            reloj[0] += 30
            return reloj[0]
        self.r.INACTIVIDAD = 60
        r = self._exec([], reloj=avanzar)
        self.assertEqual(r[-1], {"t": "fin", "motivo": "inactividad"})


# ------------------------------------------------------------ WebSocket del panel
def trama(datos, op=0x1, mascara=True, fin=True):
    if isinstance(datos, (dict, list)):
        datos = json.dumps(datos).encode()
    cab = bytes([(0x80 if fin else 0) | op])
    n = len(datos)
    m = 0x80 if mascara else 0
    cab += bytes([m | n]) if n < 126 else bytes([m | 126]) + struct.pack(">H", n)
    if not mascara:
        return cab + datos
    clave = b"\x01\x02\x03\x04"
    return cab + clave + bytes(b ^ clave[i % 4] for i, b in enumerate(datos))


def tramas_del_servidor(crudo):
    """Decodifica las tramas que mando el panel, despues del handshake."""
    if b"\r\n\r\n" in crudo:
        crudo = crudo.split(b"\r\n\r\n", 1)[1]
    salida, i = [], 0
    while i + 2 <= len(crudo):
        op, n = crudo[i] & 0x0F, crudo[i + 1] & 0x7F
        i += 2
        if n == 126:
            n = struct.unpack(">H", crudo[i:i + 2])[0]
            i += 2
        elif n == 127:
            n = struct.unpack(">Q", crudo[i:i + 8])[0]
            i += 8
        datos = crudo[i:i + n]
        i += n
        salida.append(json.loads(datos) if op == 0x1 else ("ctrl", op))
    return salida


class FakeConn:
    def __init__(self, entradas, al_agotar="cerrar"):
        self.entradas = list(entradas)
        self.al_agotar = al_agotar
        self.enviado = b""

    def recv(self, n):
        if self.entradas:
            return self.entradas.pop(0)
        if self.al_agotar == "esperar":
            raise socket.timeout()
        return b""

    def sendall(self, datos):
        self.enviado += datos

    def settimeout(self, t):
        pass


class FakeServicio:
    def __init__(self, cabecera, salidas=()):
        self.cola = [cabecera] + list(salidas)
        self.enviados = []
        self.cerrado = threading.Event()

    def recibir(self):
        if self.cola:
            return self.cola.pop(0)
        self.cerrado.wait(5)
        return None

    def enviar(self, obj):
        self.enviados.append(obj)

    def cerrar(self):
        self.cerrado.set()


class PanelWebSocket(unittest.TestCase):
    def setUp(self):
        self.t = cargar("consola_terminal")
        self.t._abiertas.clear()
        self.tmp = tempfile.mkdtemp(prefix="paas-consola-")
        for ns in (NS_B, "super-selectos"):
            os.makedirs(os.path.join(self.tmp, ns))
        self.perfil = {"usuario": "b", "namespace": NS_B, "base": "/proyectos/tienda-siman",
                       "archivo": os.path.join(self.tmp, NS_B, "values.yaml")}
        self.d = {"appName": APP_B}
        self.t.pods = lambda perfil, d: ([{"nombre": POD_B, "listo": True}], None) \
            if perfil["namespace"] == NS_B else ([{"nombre": POD_A, "listo": True}], None)
        self.peticiones = []
        self.servicio = FakeServicio({"ok": True, "shell": "/bin/sh", "pod": POD_B},
                                     [{"t": "out", "d": base64.b64encode(b"$ ").decode()}])

        def abrir(peticion):
            self.peticiones.append(peticion)
            return self.servicio
        self.t.abrir_servicio = abrir

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _manejador(self, entradas, al_agotar="cerrar", origen="http://panel.local:8088", **cab):
        h = Message()
        valores = {"Host": "panel.local:8088", "Upgrade": "websocket", "Connection": "keep-alive, Upgrade",
                   "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}
        if origen is not None:
            valores["Origin"] = origen
        valores.update(cab)
        for k, v in valores.items():
            if v is not None:
                h[k] = v
        return types.SimpleNamespace(headers=h, connection=FakeConn(entradas, al_agotar), close_connection=False)

    def _servir(self, consulta, entradas, **kw):
        reloj = kw.pop("reloj", None)
        m = self._manejador(entradas, **kw)
        args = {"reloj": reloj} if reloj else {}
        self.t.servir_websocket(m, self.perfil, self.d, consulta, **args)
        return m, tramas_del_servidor(m.connection.enviado)

    def test_handshake_correcto(self):
        m, _ = self._servir({"pod": [POD_B]}, [trama(b"\x03\xe8", op=0x8)])
        self.assertIn(b"101 Switching Protocols", m.connection.enviado)
        self.assertIn(b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", m.connection.enviado)

    def test_origen_distinto_rechazado(self):
        for origen in ("http://atacante.example", "null", None, "http://panel.local:8088.evil.com"):
            self.peticiones.clear()
            m, _ = self._servir({"pod": [POD_B]}, [], origen=origen)
            self.assertIn(b"403", m.connection.enviado.split(b"\r\n", 1)[0], origen)
            self.assertNotIn(b"101", m.connection.enviado)
            self.assertFalse(self.peticiones, "se abrio el servicio con origen %r" % origen)

    def test_sin_upgrade_es_400(self):
        m, _ = self._servir({"pod": [POD_B]}, [], Upgrade=None)
        self.assertTrue(m.connection.enviado.startswith(b"HTTP/1.1 400"))

    def test_pod_de_otro_inquilino_en_la_consulta(self):
        for pod in (POD_A, "coredns-5d78c9869d-abcde", "../" + POD_B):
            self.peticiones.clear()
            _, tramas = self._servir({"pod": [pod], "namespace": ["super-selectos"]}, [])
            self.assertEqual(tramas[0]["t"], "error")
            self.assertIn("no pertenece", tramas[0]["m"])
            self.assertFalse(self.peticiones, "se pidio una consola para %r" % pod)

    def test_namespace_de_la_consulta_se_ignora(self):
        self._servir({"pod": [POD_B], "namespace": ["kube-system"]}, [trama(b"\x03\xe8", op=0x8)])
        self.assertEqual(self.peticiones, [{"op": "exec", "namespace": NS_B, "app": APP_B, "pod": POD_B}])

    def test_mensajes_del_navegador(self):
        entradas = [trama({"t": "in", "d": "ls\r", "namespace": "kube-system", "pod": POD_A}),
                    trama({"t": "tam", "c": 9999, "f": 0}),
                    trama({"t": "tam", "c": True, "f": 20}),
                    trama(b"hola", op=0x9),
                    trama(b"\x03\xe8", op=0x8)]
        _, tramas = self._servir({"pod": [POD_B]}, entradas)
        self.assertEqual(self.servicio.enviados[0], {"t": "in", "d": base64.b64encode(b"ls\r").decode()})
        self.assertEqual(self.servicio.enviados[1], {"t": "tam", "c": 400, "f": 5})
        self.assertEqual(len(self.servicio.enviados), 2, "un tam con booleanos no debe pasar")
        self.assertIn(("ctrl", 0xA), tramas, "falta el pong")
        self.assertEqual(tramas[0]["t"], "listo")
        self.assertEqual(tramas[0]["pod"], POD_B)
        self.assertTrue(self.servicio.cerrado.is_set())

    def test_trama_sin_mascara_cierra(self):
        _, tramas = self._servir({"pod": [POD_B]}, [trama({"t": "in", "d": "x"}, mascara=False)])
        self.assertEqual([x for x in tramas if isinstance(x, dict)][-1], {"t": "fin", "motivo": "protocolo"})
        self.assertFalse(self.servicio.enviados)

    def test_trama_demasiado_grande(self):
        grande = bytes([0x81, 0x80 | 127]) + struct.pack(">Q", 10 ** 9)
        _, tramas = self._servir({"pod": [POD_B]}, [grande])
        self.assertEqual([x for x in tramas if isinstance(x, dict)][-1]["motivo"], "protocolo")

    def test_inactividad_avisa_y_cierra(self):
        reloj = [0.0]

        def avanzar():
            reloj[0] += 20
            return reloj[0]
        _, tramas = self._servir({"pod": [POD_B]}, [], al_agotar="esperar", reloj=avanzar)
        tipos = [x.get("t") for x in tramas if isinstance(x, dict)]
        self.assertIn("aviso", tipos)
        self.assertLess(tipos.index("aviso"), tipos.index("fin"))
        self.assertEqual([x for x in tramas if isinstance(x, dict)][-1], {"t": "fin", "motivo": "inactividad"})
        self.assertTrue(self.servicio.cerrado.is_set())

    def test_tope_de_dos_consolas(self):
        self.t._abiertas[NS_B] = 2
        _, tramas = self._servir({"pod": [POD_B]}, [])
        self.assertIn("2 consolas", tramas[0]["m"])
        self.assertFalse(self.peticiones)

    def test_error_del_servicio_sin_shell(self):
        self.servicio = FakeServicio({"ok": False, "error":
                                      "El contenedor no tiene /bin/bash ni /bin/sh: no se puede abrir una consola."})
        _, tramas = self._servir({"pod": [POD_B]}, [])
        self.assertEqual(tramas[0]["t"], "error")
        self.assertIn("/bin/bash ni /bin/sh", tramas[0]["m"])
        self.assertEqual(self.t.leer_accesos(self.perfil), [], "una consola que no se abrio no es un acceso")

    def test_el_rastro_queda_en_la_carpeta_de_la_sesion(self):
        self._servir({"pod": [POD_B], "namespace": ["super-selectos"]}, [trama(b"\x03\xe8", op=0x8)])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "super-selectos", "consola.jsonl")))
        accesos = self.t.leer_accesos(self.perfil)
        self.assertEqual(len(accesos), 1)
        a = accesos[0]
        self.assertEqual((a["tipo"], a["pod"], a["shell"], a["usuario"]), ("consola", POD_B, "/bin/sh", "b"))
        self.assertIn("inicio", a)
        self.assertIn("fin", a)
        self.assertEqual(a["motivo"], "cerrada")
        otro = dict(self.perfil, namespace="super-selectos",
                    archivo=os.path.join(self.tmp, "super-selectos", "values.yaml"))
        self.assertEqual(self.t.leer_accesos(otro), [])

    @unittest.skipUnless(hasattr(os, "symlink") and EN_LINUX, "enlaces simbolicos: solo en Linux")
    def test_rastro_no_sigue_enlaces(self):
        destino = os.path.join(self.tmp, "super-selectos", "secreto")
        open(destino, "w").close()
        os.symlink(destino, os.path.join(self.tmp, NS_B, "consola.jsonl"))
        self.t.registrar_acceso(self.perfil, {"id": "1", "pod": POD_B})
        self.assertEqual(os.path.getsize(destino), 0)


class Vista(unittest.TestCase):
    def setUp(self):
        self.t = cargar("consola_terminal")
        self.tmp = tempfile.mkdtemp(prefix="paas-consola-")
        self.perfil = {"usuario": "b", "namespace": NS_B, "base": "/proyectos/tienda-siman",
                       "archivo": os.path.join(self.tmp, "values.yaml")}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_vista_con_pods(self):
        self.t.pods = lambda p, d: ([{"nombre": POD_B, "listo": True},
                                     {"nombre": "tienda-siman-6d9f7c-fghij", "listo": False, "fase": "Pending"}], None)
        html = self.t.vista_consola(self.perfil, {"appName": APP_B}, {"pod": ["tienda-siman-6d9f7c-fghij"]})
        self.assertIn('data-ws="/proyectos/tienda-siman/consola/ws"', html)
        self.assertIn('value="tienda-siman-6d9f7c-fghij" selected', html)
        self.assertIn('integrity="sha384-', html)
        self.assertIn('crossorigin="anonymous"', html)
        self.assertNotIn("—", html + self.t.CSS + self.t.JS)

    def test_estados_vacio_y_error(self):
        self.t.pods = lambda p, d: ([], None)
        self.assertIn("no tiene pods en ejecución", self.t.vista_consola(self.perfil, {"appName": APP_B}, {}))
        self.t.pods = lambda p, d: (None, "El servicio de registros no está disponible <b>")
        html = self.t.vista_consola(self.perfil, {"appName": APP_B}, {})
        self.assertIn("aviso-error", html)
        self.assertIn("&lt;b&gt;", html)

    def test_rastro_visible_y_escapado(self):
        self.t.registrar_acceso(self.perfil, {"id": "1", "tipo": "consola", "pod": POD_B, "shell": "/bin/sh",
                                              "inicio": "2026-10-22T20:00:00"})
        self.t.registrar_acceso(self.perfil, {"id": "2", "pod": "<script>x</script>", "inicio": "2026-10-22T21:00:00"})
        self.t.pods = lambda p, d: ([{"nombre": POD_B, "listo": True}], None)
        html = self.t.vista_consola(self.perfil, {"appName": APP_B}, {})
        self.assertIn("Últimas aperturas", html)
        self.assertIn(POD_B, html)
        self.assertNotIn("<script>x", html)


@unittest.skipUnless(EN_LINUX, "el pty real solo existe en Linux")
class PtyReal(unittest.TestCase):
    def test_pty_ejecuta_y_redimensiona(self):
        r = cargar("registros")
        t = r.Pty(["/bin/sh", "-c", "stty size; echo listo"])
        t.tam(100, 30)
        salida = b""
        for _ in range(50):
            datos = t.leer()
            if not datos:
                break
            salida += datos
        t.terminar()
        self.assertIn(b"listo", salida)


class PtyEnWindows(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("win"), "solo aplica en Windows")
    def test_error_claro_sin_pty(self):
        r = cargar("registros")
        with self.assertRaises(ValueError) as ctx:
            r.abrir_pty(["kubectl"])
        self.assertIn("Linux", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
