#!/usr/bin/env python3
"""
Llaves de despliegue para repositorios privados de GitHub.

Corre como paas-admin (timer paas-llaves). Atiende las solicitudes que el
panel deja en la carpeta de cada cliente:

    llave-solicitud.json  {"repositorio": "https://github.com/dueno/repo"}  generar
    llave-comprobar.json  {"repositorio": "https://github.com/dueno/repo"}  comprobar

Por cada cliente y repositorio genera un par ed25519. La llave privada se
guarda solo como Secret en el namespace paas-plataforma (no en el del
inquilino, donde sus pods podrian leerla) y nunca se escribe en la zona del
cliente ni en la del panel. La publica y el estado quedan en
/opt/paas/llaves/<ns>/<id>.json (644) para que el panel la muestre.

El namespace sale siempre de CLIENTES por la carpeta en la que esta la
solicitud, nunca del archivo.

Por que no una GitHub App: ver docs/llaves.md.

Uso:  python3 llaves.py
"""

import os
import re
import sys
import json
import time
import base64
import shlex
import shutil
import hashlib
import tempfile
import subprocess
import contextlib
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import watcher as w                                    # noqa: E402  (solo funciones, sin arrancar)

LLAVES = os.environ.get("PAAS_LLAVES", "/opt/paas/llaves")
NS_SECRETOS = os.environ.get("PAAS_NS_SECRETOS", "paas-plataforma")
API_META = "https://api.github.com/meta"
CACHE_HOSTS = 24 * 3600            # se renueva a diario
CACHE_HOSTS_MAX = 7 * 24 * 3600    # si GitHub no responde, una copia de hasta 7 dias sigue valiendo
SEGURO_NS = re.compile(r"^[a-z0-9-]{1,63}$")
LLAVE_HOST = re.compile(r"^(ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa) [A-Za-z0-9+/]+={0,2}$")
PUBLICA = re.compile(r"^ssh-ed25519 [A-Za-z0-9+/]+={0,2}( [A-Za-z0-9._-]{1,120})?$")

# Solo SSH en este camino, sin enlaces ni ayudantes de credenciales.
OPCIONES_GIT_SSH = ["-c", "protocol.allow=never", "-c", "protocol.ssh.allow=always",
                    "-c", "credential.helper=", "-c", "core.symlinks=false",
                    "-c", "core.hooksPath=" + os.devnull]

MOTIVOS = [
    (("permission denied", "repository not found", "could not read from remote",
      "access denied", "does not appear to be a git repository"),
     "La llave no está agregada o no tiene acceso al repositorio."),
    (("host key verification failed", "remote host identification has changed"),
     "No se pudo verificar la identidad de GitHub; no se envió la llave."),
    (("timed out", "could not resolve", "connection refused", "network is unreachable",
      "connection reset"), "GitHub no respondió. Intente de nuevo en unos minutos."),
]


class ErrorLlave(Exception):
    pass


# ------------------------------------------------------------ nombres
def normalizar(url):
    return w.normalizar_url_github(url)


def id_llave(url):
    """Identificador estable por repositorio (sin mayusculas que cambien el resultado)."""
    u = normalizar(url)
    if not u:
        raise ErrorLlave("la direccion del repositorio no es de github.com")
    return hashlib.sha256(u.lower().encode()).hexdigest()[:12]


def nombre_secreto(ns, url):
    if not SEGURO_NS.match(ns or ""):
        raise ErrorLlave("namespace no valido")
    return "paas-deploykey-%s-%s" % (ns, id_llave(url))


def url_ssh(url):
    """git@github.com:dueno/repo.git, armada por la plataforma; None si la URL no es valida."""
    u = normalizar(url)
    if not u:
        return None
    return "git@github.com:%s.git" % u[len("https://github.com/"):]


def ruta_publica(ns, url):
    return os.path.join(LLAVES, ns, id_llave(url) + ".json")


# ------------------------------------------------------------ llaves de host de GitHub
def _abrir_api(url, limite=10):
    """HTTPS con el almacen de certificados del sistema (verificacion completa)."""
    pedido = urllib.request.Request(url, headers={"User-Agent": "paas-llaves",
                                                  "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(pedido, timeout=limite) as r:
        return r.read(256 * 1024)


abrir_api = _abrir_api          # gancho para las pruebas


def known_hosts(ahora=None):
    """
    Ruta a un known_hosts con las llaves que GitHub publica en /meta. No se
    aceptan llaves que no vengan de ahi: si la API no responde y no hay copia
    reciente, no se conecta.
    """
    ahora = time.time() if ahora is None else ahora
    ruta = os.path.join(LLAVES, "known_hosts")
    try:
        edad = ahora - os.stat(ruta).st_mtime
    except OSError:
        edad = None
    if edad is not None and edad < CACHE_HOSTS:
        return ruta
    try:
        meta = json.loads(abrir_api(API_META).decode("utf-8"))
        llaves = [k.strip() for k in meta.get("ssh_keys") or [] if isinstance(k, str)]
        llaves = [k for k in llaves if LLAVE_HOST.match(k)]
        if not llaves:
            raise ValueError("GitHub no publico llaves de host")
    except Exception as err:
        if edad is not None and edad < CACHE_HOSTS_MAX:
            w.registrar("AVISO  no se pudo renovar known_hosts de GitHub (%s); se usa la copia" % err)
            return ruta
        raise ErrorLlave("No se pudieron obtener las llaves de host de GitHub; no se conecta sin ellas.")
    os.makedirs(LLAVES, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".known_hosts-", dir=LLAVES)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write("".join("github.com %s\n" % k for k in llaves))
        os.chmod(tmp, 0o644)
        os.replace(tmp, ruta)
        tmp = None
    finally:
        if tmp:
            try:
                os.remove(tmp)
            except OSError:
                pass
    return ruta


# ------------------------------------------------------------ Secret
def _secreto(ns, url, privada, publica):
    return {
        "apiVersion": "v1", "kind": "Secret", "type": "Opaque",
        "metadata": {"name": nombre_secreto(ns, url), "namespace": NS_SECRETOS,
                     "labels": {"gestionado-por": "paas", "paas-inquilino": ns,
                                "paas-llave": id_llave(url)}},
        "data": {"llave": base64.b64encode(privada).decode(),
                 "publica": base64.b64encode(publica).decode()},
    }


def _leer_privada(ns, url, ejecutar=subprocess.run):
    r = ejecutar([w.KUBECTL, "get", "secret", nombre_secreto(ns, url), "--namespace", NS_SECRETOS,
                  "--output", "jsonpath={.data.llave}"], capture_output=True, text=True, timeout=30)
    if r.returncode != 0 or not (r.stdout or "").strip():
        raise ErrorLlave("No hay una llave de despliegue para este repositorio.")
    try:
        return base64.b64decode(r.stdout.strip(), validate=True)
    except ValueError:
        raise ErrorLlave("La llave de despliegue guardada no es valida.")


@contextlib.contextmanager
def entorno_ssh(ns, url, ejecutar=subprocess.run):
    """
    Entorno para git por SSH con la llave del cliente. La privada se escribe
    en un archivo 600 dentro de un directorio temporal propio (PrivateTmp del
    servicio) y se borra al salir, pase lo que pase.
    """
    hosts = known_hosts()
    hogar = tempfile.mkdtemp(prefix="paas-ssh-")
    try:
        os.chmod(hogar, 0o700)
        ruta = os.path.join(hogar, "llave")
        fd = os.open(ruta, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(_leer_privada(ns, url, ejecutar))
        entorno = w._entorno_git(hogar)
        entorno["GIT_SSH_COMMAND"] = " ".join(shlex.quote(x) for x in [
            "ssh", "-i", ruta, "-F", os.devnull, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + hosts,
            "-o", "ConnectTimeout=10"])
        yield entorno
    finally:
        shutil.rmtree(hogar, ignore_errors=True)


def traducir(salida):
    texto = (salida or "").lower()
    for claves, motivo in MOTIVOS:
        if any(k in texto for k in claves):
            return motivo
    return "No se pudo leer el repositorio con la llave de despliegue."


def ls_remote(ns, url, rama="", ejecutar=subprocess.run):
    """(sha, rama) del repositorio privado por SSH. Lanza ErrorLlave con un motivo claro."""
    remoto = url_ssh(url)
    if not remoto:
        raise ErrorLlave("la direccion del repositorio no es de github.com")
    if rama and not w.RAMA_GIT.match(rama):
        raise ErrorLlave("el nombre de la rama no es valido")
    with entorno_ssh(ns, url, ejecutar) as entorno:
        cmd = [w.GIT] + OPCIONES_GIT_SSH + ["ls-remote"]
        cmd += ["--symref", remoto, "HEAD"] if not rama else [remoto, "refs/heads/" + rama]
        try:
            r = ejecutar(cmd, capture_output=True, text=True, timeout=30, env=entorno)
        except subprocess.TimeoutExpired:
            raise ErrorLlave("GitHub no respondió. Intente de nuevo en unos minutos.")
    if r.returncode != 0:
        raise ErrorLlave(traducir(r.stderr))
    sha, resuelta = None, rama
    for linea in (r.stdout or "").splitlines():
        partes = linea.split("\t")
        if len(partes) != 2:
            continue
        if partes[0].startswith("ref: refs/heads/") and partes[1] == "HEAD":
            resuelta = partes[0][len("ref: refs/heads/"):]
        elif w.SHA_GIT.match(partes[0]):
            sha = partes[0]
    if not sha:
        raise ErrorLlave("la rama %s no existe en el repositorio" % (rama or "predeterminada"))
    if not w.RAMA_GIT.match(resuelta or ""):
        raise ErrorLlave("la rama predeterminada tiene un nombre no admitido")
    return sha, resuelta


# ------------------------------------------------------------ estado publico
def leer_estado(ns, url):
    datos = w.leer_json(ruta_publica(ns, url), 64 * 1024)
    return datos if isinstance(datos, dict) else None


def _guardar_estado(ns, url, datos):
    carpeta = os.path.join(LLAVES, ns)
    os.makedirs(carpeta, exist_ok=True)
    try:
        os.chmod(carpeta, 0o755)
    except OSError:
        pass
    w.escribir_json_admin(ruta_publica(ns, url), datos, modo=0o644)


def generar(cliente, conf, url, ejecutar=subprocess.run):
    """Genera (o reemplaza) la llave del cliente para ese repositorio."""
    ns = conf["namespace"]
    u = normalizar(url)
    if not u:
        raise ErrorLlave("la direccion del repositorio no es de github.com")
    temporal = tempfile.mkdtemp(prefix="paas-llave-")
    try:
        os.chmod(temporal, 0o700)
        ruta = os.path.join(temporal, "llave")
        comentario = "paas-%s-%s" % (ns, re.sub(r"[^A-Za-z0-9._-]", "-", u.rsplit("/", 1)[1])[:60])
        r = ejecutar(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comentario, "-f", ruta],
                     capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            raise ErrorLlave("No se pudo generar la llave.")
        with open(ruta, "rb") as fh:
            privada = fh.read()
        with open(ruta + ".pub", "rb") as fh:
            publica = fh.read().strip()
        if not PUBLICA.match(publica.decode("ascii", "replace")):
            raise ErrorLlave("La llave publica generada no tiene el formato esperado.")
        # El Secret viaja por stdin: la privada nunca aparece en la linea de comandos.
        r = ejecutar([w.KUBECTL, "apply", "-f", "-"], input=json.dumps(_secreto(ns, u, privada, publica)),
                     capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            raise ErrorLlave("No se pudo guardar la llave en el cluster.")
    finally:
        shutil.rmtree(temporal, ignore_errors=True)
    huella = "SHA256:" + base64.b64encode(hashlib.sha256(
        base64.b64decode(publica.split()[1])).digest()).decode().rstrip("=")
    _guardar_estado(ns, u, {"repositorio": u, "publica": publica.decode("ascii"), "huella": huella,
                            "creada": w.iso(), "estado": "pendiente", "comprobada": None, "motivo": None})
    w.registrar("LLAVE  %s -> generada para %s (%s)" % (cliente, u, huella))
    return huella


def comprobar(cliente, conf, url, ejecutar=subprocess.run):
    """Comprueba con git ls-remote por SSH y deja el resultado para el panel."""
    ns = conf["namespace"]
    u = normalizar(url)
    estado = leer_estado(ns, u) if u else None
    if not estado:
        raise ErrorLlave("No hay una llave de despliegue para este repositorio.")
    try:
        ls_remote(ns, u, "", ejecutar)
        estado.update(estado="verificada", motivo=None)
    except ErrorLlave as err:
        estado.update(estado="sin_acceso", motivo=str(err))
    estado["comprobada"] = w.iso()
    _guardar_estado(ns, u, estado)
    w.registrar("LLAVE  %s -> comprobacion de %s: %s" % (cliente, u, estado["estado"]))
    return estado["estado"]


# ------------------------------------------------------------ solicitudes del panel
def _tomar(ruta):
    """Lee y retira la solicitud; None si no hay o no es valida."""
    if not os.path.lexists(ruta):
        return None
    datos = w.leer_json(ruta, 4096)
    try:
        os.remove(ruta)
    except OSError as err:
        w.registrar("No se pudo retirar %s: %s" % (ruta, err))
        return None
    if not isinstance(datos, dict):
        return None
    return normalizar(datos.get("repositorio"))


def atender(cliente, conf, ejecutar=subprocess.run):
    carpeta = os.path.join(w.RAIZ, cliente)
    if not os.path.isdir(carpeta):
        return
    url = _tomar(os.path.join(carpeta, "llave-solicitud.json"))
    if url:
        try:
            generar(cliente, conf, url, ejecutar)
        except (ErrorLlave, subprocess.TimeoutExpired, OSError) as err:
            w.registrar("ERROR  %s -> llave para %s: %s" % (cliente, url, err))
    url = _tomar(os.path.join(carpeta, "llave-comprobar.json"))
    if url:
        try:
            comprobar(cliente, conf, url, ejecutar)
        except (ErrorLlave, subprocess.TimeoutExpired, OSError) as err:
            w.registrar("ERROR  %s -> comprobacion de %s: %s" % (cliente, url, err))


def main():
    for cliente, conf in w.CLIENTES.items():
        try:
            atender(cliente, conf)
        except Exception as err:
            w.registrar("ERROR  %s -> fallo inesperado de llaves: %s" % (cliente, err))


if __name__ == "__main__":
    main()
