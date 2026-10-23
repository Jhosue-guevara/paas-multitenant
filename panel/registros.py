#!/usr/bin/env python3
"""
Servicio de lectura de registros y de consola del PaaS.

Corre como paas-lectura con una cuenta de servicio de Kubernetes que solo
puede listar pods y leer sus registros en los namespaces de los inquilinos y
en el del controlador Ingress, y abrir una consola (pods/exec) solo en los
namespaces de los inquilinos (manifiestos/05-lectura-registros.yaml). No
puede crear, borrar ni modificar nada en el cluster.

El panel no tiene kubeconfig: le pide los registros a este servicio por un
socket Unix al que solo pueden conectarse los miembros del grupo
paas-registros (el usuario del panel). Cada peticion es una linea JSON:

    {"op": "pods", "namespace": "...", "app": "..."}
    {"op": "registros", "namespace": "...", "app": "...", "pod": "...",
     "lineas": 200, "seguir": false}
    {"op": "ingress", "namespace": "...", "app": "...", "lineas": 200, "seguir": false}
    {"op": "exec", "namespace": "...", "app": "...", "pod": "..."}

"exec" abre una consola interactiva (kubectl exec -i -t) bajo un pty. Tras
la linea {"ok": true, "shell": ..., "pod": ...} la conexion sigue abierta en
los dos sentidos, en lineas JSON:
    panel -> servicio   {"t": "in", "d": <base64>}   {"t": "tam", "c": columnas, "f": filas}
    servicio -> panel   {"t": "out", "d": <base64>}  {"t": "fin", "motivo": "..."}

La respuesta empieza con una linea JSON {"ok": true, ...} o {"ok": false,
"error": "..."}; para "registros" e "ingress" siguen las lineas, una por
linea JSON. El namespace lo pone el panel a partir de la sesion; aqui se
vuelve a comprobar que sea de un inquilino y que el pod pertenezca a esa
aplicacion.

Uso:  python3 registros.py
"""

import os
import re
import sys
import json
import time
import base64
import socket
import threading
import subprocess
import socketserver

SOCKET = os.environ.get("PAAS_REGISTROS_SOCKET", "/run/paas-registros/registros.sock")
KUBECTL = os.environ.get("PAAS_KUBECTL", "kubectl")
INQUILINOS = {n.strip() for n in os.environ.get("PAAS_INQUILINOS", "super-selectos,almacenes-siman").split(",")
              if n.strip()}
INGRESS_NS = os.environ.get("PAAS_INGRESS_NS", "ingress-nginx")
INGRESS_SELECTOR = os.environ.get("PAAS_INGRESS_SELECTOR", "app.kubernetes.io/component=controller")
MAX_LINEAS = 2000
MAX_LECTURA_INGRESS = 10000
MAX_SEGUIMIENTO = int(os.environ.get("PAAS_MAX_SEGUIMIENTO", "900"))     # 15 minutos
SEGURO_NOMBRE_K8S = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")
SEGURO_APP = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")

# Formato de registro por defecto de ingress-nginx:
#   ... "$http_user_agent" $request_length $request_time [$proxy_upstream_name] [...] ...
# nginx escapa las comillas dentro de los campos entre comillas, asi que el
# unico punto donde aparece  " <numero> <numero> [  es el cierre del agente
# de usuario: ahi empieza el upstream real, no un texto que el visitante
# pueda escribir en la ruta o en las cabeceras.
UPSTREAM = re.compile(r'" \d+ [\d.]+ \[([^\]\s]*)\] \[')

# Consola: shells que se prueban en orden. python:3.12-slim tiene sh pero no bash.
SHELLS = ("/bin/bash", "/bin/sh")
MAX_CONSOLAS = 2                   # consolas abiertas a la vez por namespace
INACTIVIDAD = int(os.environ.get("PAAS_CONSOLA_INACTIVIDAD", "600"))    # 10 minutos sin entrada
MAX_MENSAJE = 64 * 1024            # una linea JSON del panel
MAX_ENTRADA = 16 * 1024            # bytes de teclado por mensaje
COLUMNAS = (20, 400)
FILAS = (5, 200)
VIGILANCIA = 5                     # segundos entre comprobaciones de inactividad
SIN_SHELL = "El contenedor no tiene /bin/bash ni /bin/sh: no se puede abrir una consola."
_consolas = {}
_candado_consolas = threading.Lock()


def validar(p):
    """Devuelve la peticion normalizada o lanza ValueError con el motivo."""
    if not isinstance(p, dict):
        raise ValueError("peticion no valida")
    op = p.get("op")
    if op not in ("pods", "registros", "ingress", "exec"):
        raise ValueError("operacion no permitida")
    ns = p.get("namespace")
    if not isinstance(ns, str) or ns not in INQUILINOS:
        raise ValueError("namespace no permitido")
    app = p.get("app")
    if not isinstance(app, str) or not SEGURO_APP.match(app):
        raise ValueError("aplicacion no valida")
    limpia = {"op": op, "namespace": ns, "app": app}
    if op in ("registros", "exec"):
        pod = p.get("pod")
        if not isinstance(pod, str) or not SEGURO_NOMBRE_K8S.match(pod):
            raise ValueError("pod no valido")
        limpia["pod"] = pod
    if op in ("registros", "ingress"):
        lineas = p.get("lineas", 200)
        if not isinstance(lineas, int) or isinstance(lineas, bool) or not 0 <= lineas <= MAX_LINEAS:
            raise ValueError("cantidad de lineas fuera de rango")
        limpia.update(lineas=lineas, seguir=p.get("seguir") is True)
    return limpia


def upstream_de(namespace, app):
    """
    El upstream con el que ingress-nginx anota las peticiones del Service del
    cliente. Si otro inquilino pudiera producir el mismo texto (un namespace
    que es prefijo de otro: "a-b" + "c" frente a "a" + "b-c"), no se puede
    saber de quien es cada linea y se rechaza.
    """
    completo = "%s-%s" % (namespace, app)
    for otro in INQUILINOS:
        if otro != namespace and completo.startswith(otro + "-"):
            raise ValueError("el nombre de la aplicacion no permite separar sus registros de los de otro cliente")
    return "%s-80" % completo


def es_del_upstream(linea, upstream):
    m = UPSTREAM.search(linea)
    return bool(m) and m.group(1) == upstream


def listar_pods(ns, app, ejecutar=subprocess.run):
    r = ejecutar([KUBECTL, "get", "pods", "--namespace", ns, "--selector", "app=" + app,
                  "--output", "json"], capture_output=True, text=True, timeout=20)
    if r.returncode != 0:
        raise ValueError("no se pudo consultar el cluster")
    pods = []
    for item in (json.loads(r.stdout or "{}").get("items") or []):
        meta, estado = item.get("metadata") or {}, item.get("status") or {}
        if meta.get("namespace", ns) != ns:
            continue
        contenedores = estado.get("containerStatuses") or []
        pods.append({
            "nombre": meta.get("name", ""),
            "fase": estado.get("phase", ""),
            "listo": bool(contenedores) and all(c.get("ready") for c in contenedores),
            "reinicios": sum(int(c.get("restartCount") or 0) for c in contenedores),
            "inicio": estado.get("startTime", ""),
        })
    return sorted((p for p in pods if SEGURO_NOMBRE_K8S.match(p["nombre"])), key=lambda p: p["nombre"])


def _seguir(cmd, responder, filtro, popen):
    proceso = popen(cmd + ["--follow"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    limite = time.time() + MAX_SEGUIMIENTO
    try:
        responder({"ok": True, "seguimiento": MAX_SEGUIMIENTO})
        for linea in proceso.stdout:
            linea = linea.rstrip("\n")
            if filtro is None or filtro(linea):
                responder(linea)
            if time.time() > limite:
                break
    finally:
        proceso.kill()
        proceso.wait()


def atender(peticion, escribir, ejecutar=subprocess.run, popen=subprocess.Popen):
    """
    Resuelve una peticion y escribe la respuesta con escribir(linea).
    Separado del socket para poder probarlo sin uno.
    """
    def responder(obj):
        escribir(json.dumps(obj, ensure_ascii=False) + "\n")

    try:
        p = validar(peticion)
        if p["op"] == "exec":
            raise ValueError("la consola necesita una conexion propia")
        if p["op"] == "ingress":
            upstream = upstream_de(p["namespace"], p["app"])
        else:
            pods = listar_pods(p["namespace"], p["app"], ejecutar)
    except (ValueError, subprocess.TimeoutExpired) as err:
        responder({"ok": False, "error": str(err) if isinstance(err, ValueError) else "el cluster no respondio"})
        return
    if p["op"] == "pods":
        responder({"ok": True, "pods": pods})
        return

    if p["op"] == "ingress":
        # El controlador es compartido: se lee mas y se filtra por el upstream
        # exacto del cliente. Ninguna otra linea sale de este proceso.
        pedir = min(p["lineas"] * 20, MAX_LECTURA_INGRESS) if p["lineas"] else 0
        cmd = [KUBECTL, "logs", "--namespace", INGRESS_NS, "--selector", INGRESS_SELECTOR,
               "--prefix=false", "--max-log-requests", "4", "--timestamps", "--tail", str(pedir)]
        filtro = lambda linea: es_del_upstream(linea, upstream)
    else:
        # El pod tiene que ser de esta aplicacion y de este namespace, aunque el
        # nombre sea valido: asi no se leen pods del sistema ni de otro inquilino.
        if p["pod"] not in {x["nombre"] for x in pods}:
            responder({"ok": False, "error": "el pod no pertenece a esta aplicacion"})
            return
        cmd = [KUBECTL, "logs", "--namespace", p["namespace"], p["pod"], "--timestamps",
               "--tail", str(p["lineas"])]
        filtro = None

    if p["seguir"]:
        _seguir(cmd, responder, filtro, popen)
        return
    try:
        r = ejecutar(cmd, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        responder({"ok": False, "error": "el cluster no respondio"})
        return
    if r.returncode != 0:
        responder({"ok": False, "error": "no se pudieron leer los registros"})
        return
    lineas = r.stdout.splitlines()
    if filtro is not None:
        lineas = [x for x in lineas if filtro(x)]
    responder({"ok": True})
    for linea in (lineas[-p["lineas"]:] if p["lineas"] else []):
        responder(linea)


# ------------------------------------------------------------ consola (exec)
def tam_acotado(columnas, filas):
    """Columnas y filas validas para TIOCSWINSZ, o None."""
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in (columnas, filas)):
        return None
    return (max(COLUMNAS[0], min(columnas, COLUMNAS[1])), max(FILAS[0], min(filas, FILAS[1])))


def elegir_shell(ns, pod, ejecutar=subprocess.run):
    """La primera shell que existe en el contenedor, o ValueError con el motivo."""
    otro_error = False
    for shell in SHELLS:
        try:
            r = ejecutar([KUBECTL, "exec", "--namespace", ns, pod, "--", shell, "-c", "exit 0"],
                         capture_output=True, text=True, timeout=20)
        except subprocess.TimeoutExpired:
            otro_error = True
            continue
        if r.returncode == 0:
            return shell
        texto = (r.stderr or "").lower()
        if not any(x in texto for x in ("not found", "no such file", "executable file", "exit code 126",
                                        "exit code 127", "command terminated with exit code")):
            otro_error = True
    if otro_error:
        raise ValueError("no se pudo abrir la consola en el pod")
    raise ValueError(SIN_SHELL)


class Pty:
    """kubectl exec -i -t bajo un pseudoterminal (solo Linux)."""

    def __init__(self, cmd):
        import pty
        maestro, esclavo = pty.openpty()
        self.fd = maestro
        self.proceso = subprocess.Popen(cmd, stdin=esclavo, stdout=esclavo, stderr=esclavo,
                                        close_fds=True, start_new_session=True)
        os.close(esclavo)

    def leer(self, n=65536):
        try:
            return os.read(self.fd, n)
        except OSError:            # EIO cuando kubectl termina
            return b""

    def escribir(self, datos):
        os.write(self.fd, datos)

    def tam(self, columnas, filas):
        import fcntl
        import struct
        import termios
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", filas, columnas, 0, 0))

    def terminar(self):
        if self.proceso.poll() is None:
            self.proceso.kill()
        self.proceso.wait()
        try:
            os.close(self.fd)
        except OSError:
            pass


def abrir_pty(cmd):
    if sys.platform.startswith("win"):
        raise ValueError("la consola solo funciona en el servidor Linux")
    return Pty(cmd)


def atender_exec(p, pods, leer, escribir, ejecutar=subprocess.run, abrir=abrir_pty,
                 reloj=time.monotonic, cerrar=lambda: None):
    """
    Consola interactiva. p ya esta validada y pods es la lista de la app en el
    namespace de p: el pod tiene que estar en ella. leer() devuelve una linea
    del panel (bytes, b"" al cerrar); escribir(texto) le manda una linea.
    """
    def responder(obj):
        escribir(json.dumps(obj, ensure_ascii=False) + "\n")

    ns, pod = p["namespace"], p["pod"]
    if pod not in {x["nombre"] for x in pods}:
        responder({"ok": False, "error": "el pod no pertenece a esta aplicacion"})
        return
    with _candado_consolas:
        if _consolas.get(ns, 0) >= MAX_CONSOLAS:
            responder({"ok": False, "error": "ya hay %d consolas abiertas para esta aplicacion" % MAX_CONSOLAS})
            return
        _consolas[ns] = _consolas.get(ns, 0) + 1
    inicio, shell, terminal, motivo = reloj(), None, None, "cerrada"
    try:
        try:
            shell = elegir_shell(ns, pod, ejecutar)
            terminal = abrir([KUBECTL, "exec", "-i", "-t", "--namespace", ns, pod, "--", shell])
        except ValueError as err:
            responder({"ok": False, "error": str(err)})
            return
        responder({"ok": True, "shell": shell, "pod": pod})
        print("CONSOLA abierta   %s/%s (%s)" % (ns, pod, shell), flush=True)

        ultima = [reloj()]
        fin = threading.Event()

        def salida():
            # Del contenedor al panel. Al terminar kubectl, cierra la conexion
            # para que el bucle de entrada salga de su lectura.
            while not fin.is_set():
                datos = terminal.leer(65536)
                if not datos:
                    break
                responder({"t": "out", "d": base64.b64encode(datos).decode("ascii")})
            fin.set()
            cerrar()

        def vigilancia():
            # Defensa del lado del servicio: el panel ya corta por inactividad,
            # pero una consola sin entrada no queda abierta aunque el panel falle.
            while not fin.wait(VIGILANCIA):
                if reloj() - ultima[0] > INACTIVIDAD:
                    motivo_ref[0] = "inactividad"
                    fin.set()
                    terminal.terminar()
                    cerrar()

        motivo_ref = ["cerrada"]
        hilos = [threading.Thread(target=salida, daemon=True), threading.Thread(target=vigilancia, daemon=True)]
        for h in hilos:
            h.start()
        while not fin.is_set():
            linea = leer()
            if not linea:
                break
            if len(linea) > MAX_MENSAJE:
                continue
            try:
                m = json.loads(linea.decode("utf-8") if isinstance(linea, bytes) else linea)
            except (ValueError, UnicodeDecodeError):
                continue
            if not isinstance(m, dict):
                continue
            if m.get("t") == "in" and isinstance(m.get("d"), str):
                try:
                    datos = base64.b64decode(m["d"], validate=True)
                except ValueError:
                    continue
                if 0 < len(datos) <= MAX_ENTRADA:
                    ultima[0] = reloj()
                    terminal.escribir(datos)
            elif m.get("t") == "tam":
                medida = tam_acotado(m.get("c"), m.get("f"))
                if medida:
                    terminal.tam(*medida)
            # cualquier otro campo (un "namespace", un "pod") se ignora
        motivo = motivo_ref[0]
        fin.set()
    finally:
        if terminal is not None:
            terminal.terminar()
            try:
                responder({"t": "fin", "motivo": motivo})
            except OSError:
                pass
            print("CONSOLA cerrada   %s/%s (%s) tras %ds, %s"
                  % (ns, pod, shell, int(reloj() - inicio), motivo), flush=True)
        with _candado_consolas:
            _consolas[ns] = max(_consolas.get(ns, 1) - 1, 0)


class Manejador(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            peticion = json.loads(self.rfile.readline(4096).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            peticion = None

        candado = threading.Lock()

        def escribir(texto):
            with candado:
                self.wfile.write(texto.encode("utf-8"))
                self.wfile.flush()

        def cerrar():
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        try:
            if isinstance(peticion, dict) and peticion.get("op") == "exec":
                try:
                    p = validar(peticion)
                    pods = listar_pods(p["namespace"], p["app"])
                except (ValueError, subprocess.TimeoutExpired) as err:
                    escribir(json.dumps({"ok": False, "error": str(err) if isinstance(err, ValueError)
                                         else "el cluster no respondio"}) + "\n")
                    return
                atender_exec(p, pods, lambda: self.rfile.readline(MAX_MENSAJE + 1), escribir, cerrar=cerrar)
            else:
                atender(peticion, escribir)
        except (BrokenPipeError, ConnectionResetError):
            pass                       # el panel cerro la conexion: se corta kubectl


def main():
    if not hasattr(socket, "AF_UNIX"):
        sys.exit("Este servicio necesita sockets Unix (Linux).")
    try:
        os.remove(SOCKET)
    except FileNotFoundError:
        pass

    class Servidor(socketserver.ThreadingUnixStreamServer):
        daemon_threads = True

    servidor = Servidor(SOCKET, Manejador)
    os.chmod(SOCKET, 0o660)            # duenio paas-lectura, grupo paas-registros
    print("Servicio de registros escuchando en %s (inquilinos: %s)"
          % (SOCKET, ", ".join(sorted(INQUILINOS))), flush=True)
    servidor.serve_forever()


if __name__ == "__main__":
    main()
