"""
Consola web dentro del contenedor del cliente.

El panel no tiene credenciales del cluster. El navegador habla con el panel
por WebSocket (RFC 6455, implementado aqui con la biblioteca estandar) y el
panel lo une al servicio de registros (registros.py, op "exec"), que corre
como paas-lectura con permiso de pods/exec solo en los namespaces de los
inquilinos y abre `kubectl exec -i -t` bajo un pty.

El namespace y la aplicacion salen siempre de la sesion (perfil y d). De la
peticion solo se toma el pod, y solo como eleccion dentro de la lista de pods
de esa aplicacion; el servicio lo vuelve a comprobar. Cualquier "namespace"
que venga en la consulta o en los mensajes del navegador se ignora.

Cada apertura queda en consola.jsonl, en la carpeta del cliente de la sesion,
y en el registro del servicio (journald).
"""

import os
import re
import json
import html
import time
import base64
import socket
import struct
import hashlib
import datetime
import threading
from urllib.parse import urlparse

try:
    import consola_registros as _registros
except ImportError:            # el nucleo muestra el error si falta
    _registros = None

SOCKET = os.environ.get("PAAS_REGISTROS_SOCKET", "/run/paas-registros/registros.sock")
INACTIVIDAD = int(os.environ.get("PAAS_CONSOLA_INACTIVIDAD", "600"))    # 10 minutos sin escribir
AVISO_ANTES = 60
MAX_CONSOLAS = 2                   # por namespace, igual que el servicio
MAX_TRAMA = 64 * 1024
MAX_ENTRADA = 16 * 1024
COLUMNAS = (20, 400)
FILAS = (5, 200)
GUID_WS = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
SEGURO_POD = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")
MAX_ACCESOS = 1024 * 1024

# xterm.js fijado por version e integridad (SRI calculado sobre los archivos de jsdelivr).
XTERM_CSS = ("https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/css/xterm.css",
             "sha384-8Xk9wy/gzEDUKrXtrmCFa2bBuK3BpjpDuL/p0SeKQX19Khl/M+lHOgD/CyYf7efP")
XTERM_JS = ("https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/lib/xterm.js",
            "sha384-M169f14mRZOXm3hD/v2Ti0ThIT/RnAQagXA9nlE15yHAtrW19gdePJh/HaTzUOe/")
XTERM_FIT = ("https://cdn.jsdelivr.net/npm/@xterm/addon-fit@0.10.0/lib/addon-fit.js",
             "sha384-iF+jqbuti4XlB64clWgFWYEscb+UnSRv3VgVikGYZu+otNFnSHr7y7NcKfBnGizn")

_abiertas = {}
_candado = threading.Lock()


class ErrorConsola(Exception):
    """El servicio no esta disponible o rechazo la consola."""


class ProtocoloWS(Exception):
    """El navegador mando algo que no cumple RFC 6455 o los topes."""


class Cerrar(Exception):
    """Fin de la sesion; el argumento es el motivo."""


# ------------------------------------------------------------ servicio
def pods(perfil, d):
    """(lista, None) o (None, mensaje). Gancho que las pruebas reemplazan."""
    if _registros is None:
        return None, "El servicio de registros no está disponible en este servidor."
    return _registros.pods(perfil, d)


class Conexion:
    """Una consola abierta en el servicio: lineas JSON en los dos sentidos."""

    def __init__(self, s):
        self.s = s
        self.r = s.makefile("rb")
        self.candado = threading.Lock()

    def enviar(self, obj):
        with self.candado:
            self.s.sendall((json.dumps(obj) + "\n").encode("utf-8"))

    def recibir(self):
        """El siguiente mensaje (dict), o None si el servicio cerro."""
        try:
            linea = self.r.readline(256 * 1024)
        except OSError:
            return None
        if not linea:
            return None
        try:
            m = json.loads(linea.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {}
        return m if isinstance(m, dict) else {}

    def cerrar(self):
        try:
            self.s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.s.close()


def abrir_servicio(peticion):
    """Gancho que las pruebas reemplazan."""
    if not hasattr(socket, "AF_UNIX"):
        raise ErrorConsola("La consola solo funciona en el servidor Linux.")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(30)
    try:
        s.connect(SOCKET)
        s.sendall((json.dumps(peticion) + "\n").encode("utf-8"))
    except OSError:
        s.close()
        raise ErrorConsola("El servicio de consola no está disponible en este momento.")
    s.settimeout(None)
    return Conexion(s)


def _traducir(error):
    texto = str(error or "")
    if texto.startswith("ya hay "):
        return ("Ya hay %d consolas abiertas para su aplicación. Cierre una antes de abrir otra." % MAX_CONSOLAS)
    return {
        "el pod no pertenece a esta aplicacion": "Ese pod no pertenece a su aplicación.",
        "namespace no permitido": "Su espacio no está habilitado para la consola.",
        "no se pudo consultar el cluster": "No se pudo consultar el clúster.",
        "el cluster no respondio": "El clúster no respondió a tiempo.",
        "no se pudo abrir la consola en el pod": "No se pudo abrir la consola en el pod. Compruebe que esté en ejecución.",
        "la consola solo funciona en el servidor Linux": "La consola solo funciona en el servidor Linux.",
    }.get(texto, texto if texto.startswith("El contenedor no tiene") else
          "El servicio rechazó la consola (%s)." % texto[:120])


# ------------------------------------------------------------ rastro
def _carpeta(perfil):
    return os.path.dirname(perfil["archivo"])


def registrar_acceso(perfil, entrada):
    """Agrega una linea a consola.jsonl de la carpeta del cliente de la sesion."""
    ruta = os.path.join(_carpeta(perfil), "consola.jsonl")
    banderas = (os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_BINARY", 0))
    try:
        fd = os.open(ruta, banderas, 0o640)
    except OSError:
        return False
    try:
        os.write(fd, (json.dumps(entrada, ensure_ascii=False) + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    return True


def leer_accesos(perfil):
    """
    Las aperturas de consola del cliente de la sesion, la mas reciente primero:
    [{"id","tipo":"consola","pod","shell","usuario","inicio","fin","duracion","motivo"}].
    """
    ruta = os.path.join(_carpeta(perfil), "consola.jsonl")
    banderas = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(ruta, banderas)
    except OSError:
        return []
    try:
        import stat
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return []
        if info.st_size > MAX_ACCESOS:
            os.lseek(fd, info.st_size - MAX_ACCESOS, os.SEEK_SET)
        datos = os.read(fd, MAX_ACCESOS)
    finally:
        os.close(fd)
    por_id = {}
    for linea in datos.decode("utf-8", "replace").splitlines():
        try:
            x = json.loads(linea)
        except ValueError:
            continue
        if not isinstance(x, dict) or not isinstance(x.get("id"), str):
            continue
        if not SEGURO_POD.match(str(x.get("pod", ""))):
            continue
        por_id.setdefault(x["id"], {"tipo": "consola"}).update(
            {k: x[k] for k in ("id", "pod", "shell", "usuario", "inicio", "fin", "duracion", "motivo") if k in x})
    return sorted(por_id.values(), key=lambda x: str(x.get("inicio", "")), reverse=True)


# ------------------------------------------------------------ WebSocket (RFC 6455)
class CanalWS:
    """Tramas sobre el socket del navegador. al_esperar() se llama cada segundo sin datos."""

    def __init__(self, conn, al_esperar=None):
        self.conn = conn
        self.buf = b""
        self.al_esperar = al_esperar
        self.candado = threading.Lock()
        self.cerrado = False

    def _leer(self, n):
        while len(self.buf) < n:
            try:
                b = self.conn.recv(65536)
            except socket.timeout:
                if self.al_esperar:
                    self.al_esperar()
                continue
            if not b:
                raise Cerrar("cerrada")
            self.buf += b
        datos, self.buf = self.buf[:n], self.buf[n:]
        return datos

    def trama(self):
        """(opcode, datos) de un mensaje completo; une fragmentos."""
        mensaje, tipo = b"", None
        while True:
            c0, c1 = self._leer(2)
            fin, op = c0 & 0x80, c0 & 0x0F
            if not c1 & 0x80:
                raise ProtocoloWS("trama sin mascara")
            largo = c1 & 0x7F
            if largo == 126:
                largo = struct.unpack(">H", self._leer(2))[0]
            elif largo == 127:
                largo = struct.unpack(">Q", self._leer(8))[0]
            if largo > MAX_TRAMA or (op >= 8 and largo > 125):
                raise ProtocoloWS("trama demasiado grande")
            clave = self._leer(4)
            datos = bytes(b ^ clave[i % 4] for i, b in enumerate(self._leer(largo)))
            if op >= 8:
                return op, datos                # control: nunca fragmentado
            if op != 0:
                tipo = op
            elif tipo is None:
                raise ProtocoloWS("continuacion sin mensaje")
            mensaje += datos
            if len(mensaje) > MAX_TRAMA:
                raise ProtocoloWS("mensaje demasiado grande")
            if fin:
                return tipo, mensaje

    def _enviar(self, op, datos):
        cab = bytes([0x80 | op])
        n = len(datos)
        cab += bytes([n]) if n < 126 else (bytes([126]) + struct.pack(">H", n) if n < 65536
                                           else bytes([127]) + struct.pack(">Q", n))
        with self.candado:
            if self.cerrado:
                return
            self.conn.sendall(cab + datos)

    def texto(self, obj):
        self._enviar(0x1, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def pong(self, datos):
        self._enviar(0xA, datos)

    def cerrar(self, codigo=1000):
        try:
            self._enviar(0x8, struct.pack(">H", codigo))
        except OSError:
            pass
        with self.candado:
            self.cerrado = True


def _responder_http(manejador, codigo, texto):
    cuerpo = texto.encode("utf-8")
    manejador.connection.sendall(
        ("HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\n"
         "Connection: close\r\n\r\n" % (codigo, {400: "Bad Request", 403: "Forbidden"}.get(codigo, "Error"),
                                        len(cuerpo))).encode("ascii") + cuerpo)
    manejador.close_connection = True


def _cabecera(manejador, nombre):
    return str(manejador.headers.get(nombre) or "").strip()


def origen_valido(manejador):
    """El Origin debe ser el mismo sitio que el Host (contra CSWSH)."""
    origen, host = _cabecera(manejador, "Origin"), _cabecera(manejador, "Host").lower()
    if not origen or not host:
        return False
    partes = urlparse(origen)
    return partes.scheme in ("http", "https") and partes.netloc.lower() == host


def servir_websocket(manejador, perfil, d, consulta, reloj=time.monotonic):
    """
    GET base/consola/ws?pod=<pod>. El nucleo ya valido la sesion. Responde el
    handshake (o 400/403) y mantiene la sesion hasta que alguien la cierre.
    """
    if (_cabecera(manejador, "Upgrade").lower() != "websocket"
            or "upgrade" not in _cabecera(manejador, "Connection").lower()
            or _cabecera(manejador, "Sec-WebSocket-Version") != "13"
            or not _cabecera(manejador, "Sec-WebSocket-Key")):
        _responder_http(manejador, 400, "Se esperaba una conexion WebSocket.")
        return
    if not origen_valido(manejador):
        _responder_http(manejador, 403, "Origen no permitido.")
        return

    clave = _cabecera(manejador, "Sec-WebSocket-Key")
    aceptar = base64.b64encode(hashlib.sha1((clave + GUID_WS).encode("ascii")).digest()).decode("ascii")
    conn = manejador.connection
    conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                  "Sec-WebSocket-Accept: %s\r\n\r\n" % aceptar).encode("ascii"))
    manejador.close_connection = True

    ns, app = perfil["namespace"], str(d["appName"])
    ws = CanalWS(conn)

    def fallar(mensaje):
        try:
            ws.texto({"t": "error", "m": mensaje})
            ws.cerrar(1008)
        except OSError:
            pass

    # El pod solo se elige dentro de los de esta aplicacion en este namespace.
    pedido = (consulta.get("pod") or [""])[0]
    lista, error = pods(perfil, d)
    if error:
        fallar(error)
        return
    nombres = [p.get("nombre") for p in (lista or [])]
    if pedido not in nombres:
        fallar("Ese pod no pertenece a su aplicación.")
        return

    with _candado:
        if _abiertas.get(ns, 0) >= MAX_CONSOLAS:
            ocupado = True
        else:
            ocupado = False
            _abiertas[ns] = _abiertas.get(ns, 0) + 1
    if ocupado:
        fallar("Ya hay %d consolas abiertas para su aplicación. Cierre una antes de abrir otra." % MAX_CONSOLAS)
        return

    servicio, entrada, motivo = None, None, "cerrada"
    inicio = reloj()
    try:
        try:
            servicio = abrir_servicio({"op": "exec", "namespace": ns, "app": app, "pod": pedido})
            cab = servicio.recibir()
        except ErrorConsola as err:
            fallar(str(err))
            return
        if not cab or not cab.get("ok"):
            fallar(_traducir((cab or {}).get("error", "sin respuesta")))
            return
        shell = str(cab.get("shell", ""))[:40]
        entrada = {"id": datetime.datetime.now().strftime("%Y%m%d%H%M%S%f"), "tipo": "consola",
                   "pod": pedido, "shell": shell, "usuario": perfil.get("usuario", ""),
                   "inicio": datetime.datetime.now().isoformat(timespec="seconds")}
        registrar_acceso(perfil, entrada)
        ws.texto({"t": "listo", "pod": pedido, "shell": shell, "inactividad": INACTIVIDAD})

        fin = threading.Event()
        motivo_ref = ["cerrada"]

        def desde_servicio():
            try:
                while True:
                    m = servicio.recibir()
                    if m is None:
                        break
                    if m.get("t") == "out" and isinstance(m.get("d"), str):
                        ws.texto({"t": "out", "d": m["d"]})
                    elif m.get("t") == "fin":
                        if m.get("motivo") == "inactividad":
                            motivo_ref[0] = "inactividad"
                        break
            except OSError:
                pass
            finally:
                fin.set()

        hilo = threading.Thread(target=desde_servicio, daemon=True)
        hilo.start()

        ultima, avisado = [reloj()], [False]

        def al_esperar():
            if fin.is_set():
                raise Cerrar(motivo_ref[0])
            quieto = reloj() - ultima[0]
            if quieto >= INACTIVIDAD:
                raise Cerrar("inactividad")
            if quieto >= INACTIVIDAD - AVISO_ANTES and not avisado[0]:
                avisado[0] = True
                ws.texto({"t": "aviso", "m": "Sin actividad: la sesión se cerrará en un minuto. "
                                             "Escriba algo para mantenerla abierta."})

        ws.al_esperar = al_esperar
        conn.settimeout(1.0)
        try:
            while True:
                if fin.is_set():
                    raise Cerrar(motivo_ref[0])
                op, datos = ws.trama()
                if op == 0x8:
                    raise Cerrar("cerrada")
                if op == 0x9:
                    ws.pong(datos)
                    continue
                if op != 0x1:
                    continue
                try:
                    m = json.loads(datos.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    continue
                if not isinstance(m, dict):
                    continue
                if m.get("t") == "in" and isinstance(m.get("d"), str):
                    crudo = m["d"].encode("utf-8")
                    if 0 < len(crudo) <= MAX_ENTRADA:
                        ultima[0], avisado[0] = reloj(), False
                        servicio.enviar({"t": "in", "d": base64.b64encode(crudo).decode("ascii")})
                elif m.get("t") == "tam":
                    c, f = m.get("c"), m.get("f")
                    if all(isinstance(v, int) and not isinstance(v, bool) for v in (c, f)):
                        servicio.enviar({"t": "tam", "c": max(COLUMNAS[0], min(c, COLUMNAS[1])),
                                         "f": max(FILAS[0], min(f, FILAS[1]))})
                # cualquier otro campo, como un "namespace" o un "pod", se ignora
        except Cerrar as razon:
            motivo = str(razon) or "cerrada"
        except ProtocoloWS:
            motivo = "protocolo"
        except OSError:
            motivo = "cerrada"
    finally:
        if servicio is not None:
            servicio.cerrar()
        if entrada is not None:
            try:
                ws.texto({"t": "fin", "motivo": motivo})
                ws.cerrar(1000)
            except OSError:
                pass
            registrar_acceso(perfil, {"id": entrada["id"], "pod": entrada["pod"],
                                      "fin": datetime.datetime.now().isoformat(timespec="seconds"),
                                      "duracion": int(round(reloj() - inicio)), "motivo": motivo})
        with _candado:
            _abiertas[ns] = max(_abiertas.get(ns, 1) - 1, 0)


# ------------------------------------------------------------ vista
def _hace(iso):
    try:
        s = int((datetime.datetime.now() - datetime.datetime.fromisoformat(iso)).total_seconds())
    except (TypeError, ValueError):
        return ""
    if s < 60:
        return "hace %d s" % max(s, 0)
    if s < 3600:
        return "hace %d min" % (s // 60)
    if s < 86400:
        return "hace %d h" % (s // 3600)
    return "hace %d d" % (s // 86400)


MOTIVOS = {"cerrada": "cerrada", "inactividad": "cerrada por inactividad", "protocolo": "cortada por un error"}


def vista_consola(perfil, d, consulta):
    e = html.escape
    base = perfil.get("base", "")
    lista, error = pods(perfil, d)
    accesos = leer_accesos(perfil)[:5]
    if accesos:
        filas = "".join('<li><span class="con-pod">%s</span><span>%s</span><span>%s%s</span></li>'
                        % (e(x.get("pod", "")), e(_hace(x.get("inicio", ""))),
                           e("%s s" % x["duracion"]) if isinstance(x.get("duracion"), int) else "abierta",
                           (", " + e(MOTIVOS.get(x.get("motivo"), str(x.get("motivo"))))) if x.get("motivo") else "")
                        for x in accesos)
        rastro = ('<section class="tarjeta con-rastro"><h3>Últimas aperturas</h3>'
                  '<p class="con-nota">Cada consola abierta queda registrada con el pod y la hora.</p>'
                  '<ul>%s</ul></section>' % filas)
    else:
        rastro = ""

    if error:
        return '<div class="aviso-error" role="alert"><b>No se pudo preparar la consola</b>%s</div>%s' % (
            e(error), rastro)
    if not lista:
        return ('<div class="tarjeta vacio"><b>Su aplicación no tiene pods en ejecución</b>'
                '<p>Cuando haya una réplica en marcha podrá abrir una consola dentro de ella. '
                '<a href="%s/despliegues">Ver despliegues</a></p></div>%s' % (e(base), rastro))

    nombres = [p.get("nombre", "") for p in lista]
    listos = [p["nombre"] for p in lista if p.get("listo")]
    pedido = (consulta.get("pod") or [""])[0]
    pod = pedido if pedido in nombres else (listos or nombres)[0]
    opciones = "".join('<option value="%s"%s>%s%s</option>'
                       % (e(p["nombre"]), " selected" if p["nombre"] == pod else "", e(p["nombre"]),
                          "" if p.get("listo") else " (%s)" % e(p.get("fase") or "sin iniciar"))
                       for p in lista)
    return """<link rel="stylesheet" href="%(css_url)s" integrity="%(css_sri)s" crossorigin="anonymous">
<div class="con" id="con" data-ws="%(ws)s" data-inactividad="%(inactividad)d">
  <section class="tarjeta con-caja">
    <div class="con-controles" id="con-controles">
      <label class="con-oculto" for="con-pod">Pod</label>
      <select id="con-pod">%(opciones)s</select>
      <button class="btn btn-primario" type="button" id="con-conectar" disabled>Conectar</button>
      <span class="con-explica">Abre <code>/bin/bash</code> o, si no existe, <code>/bin/sh</code> dentro del contenedor.</span>
    </div>
    <div class="con-barra" id="con-barra" hidden>
      <span class="con-vivo"><i aria-hidden="true"></i>Conectado a <b id="con-actual"></b> · <code id="con-shell"></code></span>
      <span class="con-acciones">
        <button class="btn btn-linea btn-chico" type="button" id="con-copiar">Copiar selección</button>
        <button class="btn btn-linea btn-chico" type="button" id="con-pegar">Pegar</button>
        <button class="btn btn-linea btn-chico" type="button" id="con-desconectar">Desconectar</button>
      </span>
    </div>
    <div class="con-estado" id="con-estado" role="status">Cargando la terminal…</div>
    <div class="con-aviso" id="con-aviso" role="alert" hidden></div>
    <div class="con-terminal" id="con-terminal" hidden></div>
    <noscript><div class="aviso-error">La consola necesita JavaScript.</div></noscript>
  </section>
  <p class="con-nota">Copiar: seleccione el texto y pulse Ctrl+Shift+C. Pegar: Ctrl+Shift+V o el botón.
     La sesión se cierra tras %(minutos)d minutos sin escribir. Lo que haga aquí afecta solo a este pod:
     los cambios en archivos se pierden cuando el pod se reemplaza.</p>
</div>
%(rastro)s
<script src="%(js_url)s" integrity="%(js_sri)s" crossorigin="anonymous" defer></script>
<script src="%(fit_url)s" integrity="%(fit_sri)s" crossorigin="anonymous" defer></script>""" % {
        "css_url": XTERM_CSS[0], "css_sri": XTERM_CSS[1], "js_url": XTERM_JS[0], "js_sri": XTERM_JS[1],
        "fit_url": XTERM_FIT[0], "fit_sri": XTERM_FIT[1], "ws": e(base + "/consola/ws"),
        "inactividad": INACTIVIDAD, "minutos": INACTIVIDAD // 60, "opciones": opciones, "rastro": rastro}


# ------------------------------------------------------------ estilos y comportamiento
CSS = r"""
.con{display:flex;flex-direction:column;gap:12px}
.con-caja{padding:0;overflow:hidden}
.con-controles{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:12px;border-bottom:1px solid var(--borde)}
.con-controles select{height:36px;max-width:340px;min-width:0;border:1px solid var(--borde-fuerte);border-radius:var(--r-campo);
padding:0 10px;font:13px var(--mono);background:var(--canvas);color:var(--texto)}
.con-explica{font-size:13px;color:var(--suave)}
.con-barra{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;padding:10px 12px;
border-bottom:1px solid var(--borde);background:var(--papel)}
.con-vivo{display:inline-flex;align-items:center;gap:8px;font-size:13.5px;color:var(--texto);min-width:0;overflow-wrap:anywhere}
.con-vivo i{width:8px;height:8px;border-radius:50%;background:var(--verde);flex:none}
.con-vivo b{font-family:var(--mono);font-weight:500}
.con-acciones{display:flex;gap:6px;flex-wrap:wrap}
.con-estado{padding:10px 14px;font-size:13.5px;color:var(--suave);background:var(--papel)}
.con-estado.error{color:var(--rojo);background:var(--rojo-fondo)}
.con-aviso{padding:10px 14px;font-size:13.5px;color:var(--ambar);background:var(--ambar-fondo);border-top:1px solid var(--borde)}
/* Fondo claro como el resto de la consola (y como Registros). */
.con-terminal{height:min(62vh,620px);padding:8px 10px;background:#fafafa}
.con-terminal .xterm{height:100%}
.con-terminal .xterm-viewport{background:#fafafa!important}
.con-nota{font-size:13px;color:var(--suave);margin:0}
.con-oculto{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.con-rastro h3{font-size:15px;margin:0 0 4px}
.con-rastro ul{list-style:none;margin:12px 0 0;padding:0}
.con-rastro li{display:grid;grid-template-columns:minmax(0,1.6fr) minmax(0,1fr) minmax(0,1.2fr);gap:12px;padding:8px 0;
border-top:1px solid var(--borde);font-size:13.5px;color:var(--suave)}
.con-rastro .con-pod{font-family:var(--mono);color:var(--texto);overflow-wrap:anywhere}
@media (max-width:640px){
  .con-controles select,.con-controles .btn{width:100%;max-width:none;min-height:44px}
  .con-acciones .btn{min-height:44px}
  .con-terminal{height:60vh}
  .con-rastro li{grid-template-columns:1fr}
}
"""

JS = r"""
(function(){
'use strict';
var raiz=document.getElementById('con');if(!raiz)return;
var sel=document.getElementById('con-pod'),btn=document.getElementById('con-conectar'),
    estado=document.getElementById('con-estado'),barra=document.getElementById('con-barra'),
    aviso=document.getElementById('con-aviso'),caja=document.getElementById('con-terminal'),
    controles=document.getElementById('con-controles');
var ws=null,term=null,fit=null,obs=null,cerradoPorUsuario=false;
var TEMA={background:'#fafafa',foreground:'#171717',cursor:'#171717',cursorAccent:'#fafafa',
  selectionBackground:'#bfdbfe',black:'#171717',red:'#b91c1c',green:'#15803d',yellow:'#a16207',
  blue:'#1d4ed8',magenta:'#7e22ce',cyan:'#0e7490',white:'#525252',brightBlack:'#404040',
  brightRed:'#991b1b',brightGreen:'#166534',brightYellow:'#854d0e',brightBlue:'#1e40af',
  brightMagenta:'#6b21a8',brightCyan:'#155e75',brightWhite:'#262626'};
function mostrar(t,error){estado.hidden=!t;estado.textContent=t||'';estado.classList.toggle('error',!!error);}
function enviar(o){if(ws&&ws.readyState===1)ws.send(JSON.stringify(o));}
function bytes(b64){var s=atob(b64),u=new Uint8Array(s.length);for(var i=0;i<s.length;i++)u[i]=s.charCodeAt(i);return u;}
function copiar(){if(term&&term.hasSelection()&&navigator.clipboard){navigator.clipboard.writeText(term.getSelection());}}
function pegar(){
  if(!navigator.clipboard||!navigator.clipboard.readText){mostrar('El navegador no permite leer el portapapeles: use Ctrl+Shift+V.',true);return;}
  navigator.clipboard.readText().then(function(t){if(t)enviar({t:'in',d:t});}).catch(function(){
    mostrar('El navegador no dio permiso para pegar: use Ctrl+Shift+V.',true);});
}
function terminar(texto,error){
  if(obs){obs.disconnect();obs=null;}
  ws=null;barra.hidden=true;controles.hidden=false;btn.disabled=false;aviso.hidden=true;
  if(term)term.options.disableStdin=true;
  mostrar(texto,error);
}
function conectar(){
  if(ws)return;
  cerradoPorUsuario=false;btn.disabled=true;mostrar('Conectando…');
  if(term){term.dispose();term=null;}
  caja.hidden=false;
  term=new window.Terminal({scrollback:5000,cursorBlink:true,fontSize:13,theme:TEMA,
    fontFamily:'"Geist Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace',rightClickSelectsWord:true});
  fit=new window.FitAddon.FitAddon();term.loadAddon(fit);term.open(caja);
  try{fit.fit();}catch(x){}
  term.attachCustomKeyEventHandler(function(ev){
    if(ev.type==='keydown'&&ev.ctrlKey&&ev.shiftKey&&ev.code==='KeyC'){copiar();return false;}
    if(ev.type==='keydown'&&ev.ctrlKey&&ev.shiftKey&&ev.code==='KeyV'){pegar();return false;}
    return true;
  });
  term.onData(function(d){enviar({t:'in',d:d});aviso.hidden=true;});
  term.onResize(function(s){enviar({t:'tam',c:s.cols,f:s.rows});});
  obs=new ResizeObserver(function(){try{fit.fit();}catch(x){}});obs.observe(caja);
  var url=(location.protocol==='https:'?'wss://':'ws://')+location.host+raiz.dataset.ws+'?pod='+encodeURIComponent(sel.value);
  ws=new WebSocket(url);
  ws.onmessage=function(ev){
    var m;try{m=JSON.parse(ev.data);}catch(x){return;}
    if(m.t==='out'){term.write(bytes(m.d));}
    else if(m.t==='listo'){
      mostrar('');controles.hidden=true;barra.hidden=false;
      document.getElementById('con-actual').textContent=m.pod;document.getElementById('con-shell').textContent=m.shell;
      enviar({t:'tam',c:term.cols,f:term.rows});term.focus();
    }
    else if(m.t==='aviso'){aviso.textContent=m.m;aviso.hidden=false;}
    else if(m.t==='error'){terminar(m.m,true);}
    else if(m.t==='fin'){
      terminar(m.motivo==='inactividad'?'Sesión cerrada por inactividad: pasaron '+Math.round(raiz.dataset.inactividad/60)+' minutos sin escribir.'
        :cerradoPorUsuario?'Sesión cerrada.':'La sesión terminó.',m.motivo==='protocolo');
    }
  };
  ws.onclose=function(){if(ws)terminar(cerradoPorUsuario?'Sesión cerrada.':'Se perdió la conexión con la consola.',!cerradoPorUsuario);};
}
document.getElementById('con-desconectar').addEventListener('click',function(){
  cerradoPorUsuario=true;if(ws)ws.close(1000);});
document.getElementById('con-copiar').addEventListener('click',copiar);
document.getElementById('con-pegar').addEventListener('click',pegar);
btn.addEventListener('click',conectar);
// xterm.js llega con defer: se espera a la carga completa de la pagina.
window.addEventListener('load',function(){
  if(!window.Terminal||!window.FitAddon){
    mostrar('No se pudo cargar la terminal desde cdn.jsdelivr.net. Revise la conexión y recargue la página.',true);
    return;
  }
  mostrar('Elija el pod y pulse Conectar.');btn.disabled=false;
});
})();
"""
