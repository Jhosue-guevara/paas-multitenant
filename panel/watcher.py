#!/usr/bin/env python3
"""
Servicio de despliegue del PaaS.

Corre como paas-admin, el unico usuario con kubeconfig y acceso al chart.
Vigila el values.yaml de cada cliente y, cuando cambia, ejecuta helm upgrade.

El panel web NUNCA ejecuta helm: solo escribe el archivo. Esta separacion
es deliberada, para que una falla en el servidor web no entregue el cluster.

Uso:  python3 watcher.py
"""

import os
import re
import sys
import time
import json
import stat
import shutil
import hashlib
import tarfile
import zipfile
import tempfile
import subprocess
import datetime

CHART = os.environ.get("PAAS_CHART", "/opt/paas/charts/paas-app-chart")
RAIZ = os.environ.get("PAAS_CLIENTES", "/opt/paas/clientes")
ESTADO = os.environ.get("PAAS_ESTADO", "/opt/paas/estado.json")
BITACORA = os.environ.get("PAAS_BITACORA", "/opt/paas/despliegues.log")
INTERVALO = int(os.environ.get("PAAS_INTERVALO", "10"))

# Que cliente corresponde a que namespace y que release de Helm
CLIENTES = {
    "super-selectos": {"namespace": "super-selectos", "release": "tienda-selectos"},
    "almacenes-siman": {"namespace": "almacenes-siman", "release": "tienda-siman"},
}

# Construccion de imagenes
TIEMPO_BUILD = int(os.environ.get("PAAS_TIEMPO_BUILD", "600"))   # 10 minutos
MEMORIA_BUILD = os.environ.get("PAAS_MEMORIA_BUILD", "1g")
MINIKUBE = os.environ.get("PAAS_MINIKUBE", "/usr/local/bin/minikube")

# Topes del plan. El watcher vuelve a validarlos: nunca confia en el panel.
PLANES = {
    "super-selectos": {"maxReplicas": 5, "maxRpm": 600, "maxConexiones": 20},
    "almacenes-siman": {"maxReplicas": 3, "maxRpm": 300, "maxConexiones": 10},
}


def ahora():
    return datetime.datetime.now().strftime("%d/%m/%Y %H:%M:%S")


def registrar(mensaje):
    linea = "[%s] %s" % (ahora(), mensaje)
    print(linea, flush=True)
    try:
        with open(BITACORA, "a", encoding="utf-8") as fh:
            fh.write(linea + "\n")
    except Exception:
        pass


HISTORIAL_MAX = 30


def leer_historial(carpeta):
    """
    La carpeta del cliente tambien la escribe paas-cliente, asi que el archivo
    no es de fiar: no se siguen enlaces, se limita el tamano y solo se
    conservan entradas con forma de diccionario.
    """
    try:
        # O_NONBLOCK: si alguien pone una tuberia con ese nombre, abrirla no
        # bloquea al watcher, que atiende a todos los clientes en serie.
        fd = os.open(os.path.join(carpeta, "historial.json"),
                     os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 512 * 1024:
            os.close(fd)
            return []
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            texto = fh.read(512 * 1024 + 1)
        if len(texto) > 512 * 1024:
            return []
        h = json.loads(texto)
        return [x for x in h if isinstance(x, dict)] if isinstance(h, list) else []
    except Exception:
        return []


def anotar(carpeta, entrada):
    """
    Inserta o actualiza (por id) una entrada al inicio del historial del cliente.
    El archivo vive en la carpeta del cliente para que el panel lo lea sin
    acceder a la bitacora general, que mezcla a todos los clientes.
    """
    tmp = None
    try:
        h = [x for x in leer_historial(carpeta) if x.get("id") != entrada["id"]]
        h.insert(0, dict(entrada))
        # Nombre temporal aleatorio creado con O_EXCL: no se puede preparar de
        # antemano un enlace con ese nombre. os.replace sustituye el enlace
        # final si lo hubiera, nunca escribe a traves de el.
        fd, tmp = tempfile.mkstemp(prefix=".historial-", suffix=".json", dir=carpeta)
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o664)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(h[:HISTORIAL_MAX], fh, indent=2, ensure_ascii=False)
        os.replace(tmp, os.path.join(carpeta, "historial.json"))
        tmp = None
    except Exception as err:
        registrar("No se pudo guardar el historial de %s: %s" % (carpeta, err))
    finally:
        if tmp:
            try:
                os.remove(tmp)
            except Exception:
                pass


def imagen_de(ruta):
    """repository:tag tal como esta escrito en el values.yaml."""
    try:
        with open(ruta, "r", encoding="utf-8") as fh:
            texto = fh.read()
    except Exception:
        return ""
    repo = re.search(r'^\s*repository:\s*"?([^"\n#]+)', texto, re.M)
    tag = re.search(r'^\s*tag:\s*"?([^"\n#]+)', texto, re.M)
    if not repo:
        return ""
    return "%s:%s" % (repo.group(1).strip(), tag.group(1).strip() if tag else "latest")


def iso():
    return datetime.datetime.now().isoformat(timespec="seconds")


def huella(ruta):
    """Devuelve el hash del archivo, o None si no existe."""
    try:
        with open(ruta, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()
    except Exception:
        return None


def cargar_estado():
    try:
        with open(ESTADO, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {}


def guardar_estado(d):
    try:
        with open(ESTADO, "w", encoding="utf-8") as fh:
            json.dump(d, fh, indent=2)
    except Exception as err:
        registrar("No se pudo guardar el estado: %s" % err)


def revalidar(cliente, ruta):
    """
    Segunda barrera. Aunque el panel ya valido, aqui se comprueba otra vez
    contra el plan contratado. Si alguien edita el archivo por otra via,
    el despliegue se rechaza.
    """
    import re
    plan = PLANES.get(cliente, {"maxReplicas": 2, "maxRpm": 100, "maxConexiones": 5})
    try:
        with open(ruta, "r", encoding="utf-8") as fh:
            texto = fh.read()
    except Exception as err:
        return ["No se pudo leer el archivo: %s" % err]

    fallas = []

    def entero(clave):
        m = re.search(r"^\s*%s:\s*(\d+)" % re.escape(clave), texto, re.M)
        return int(m.group(1)) if m else None

    for clave, tope, etiqueta in (
        ("maxReplicas", plan["maxReplicas"], "replicas maximas"),
        ("replicaCount", plan["maxReplicas"], "replicas fijas"),
        ("peticionesPorMinuto", plan["maxRpm"], "peticiones por minuto"),
        ("conexionesSimultaneas", plan["maxConexiones"], "conexiones simultaneas"),
    ):
        v = entero(clave)
        if v is not None and v > tope:
            fallas.append("%s: %d supera el tope del plan (%d)" % (etiqueta, v, tope))

    if not re.search(r"^\s*appName:", texto, re.M):
        fallas.append("falta appName")
    if not re.search(r"^\s*dominio:", texto, re.M):
        fallas.append("falta el bloque dominio")
    return fallas


def extraer_contexto(origen, destino):
    """
    Descomprime el contexto del cliente en un directorio temporal.
    Vuelve a comprobar las rutas: el panel ya lo hizo, pero el watcher
    no se fia de nada que venga del lado del cliente.
    """
    def ruta_segura(nombre):
        return not (nombre.startswith("/") or ".." in nombre.split("/"))

    if origen.endswith((".tar.gz", ".tgz", ".tar", ".tar.bz2", ".tar.xz")):
        with tarfile.open(origen) as t:
            miembros = [m for m in t.getmembers() if ruta_segura(m.name)]
            if len(miembros) != len(t.getmembers()):
                raise ValueError("el contexto contiene rutas fuera del directorio")
            t.extractall(destino, members=miembros)
    elif origen.endswith(".zip"):
        with zipfile.ZipFile(origen) as z:
            nombres = z.namelist()
            if any(not ruta_segura(n) for n in nombres):
                raise ValueError("el contexto contiene rutas fuera del directorio")
            z.extractall(destino)
    else:
        shutil.copy(origen, os.path.join(destino, "Dockerfile"))

    # Si el comprimido traia una sola carpeta, usar su interior como contexto
    entradas = os.listdir(destino)
    if len(entradas) == 1:
        dentro = os.path.join(destino, entradas[0])
        if os.path.isdir(dentro) and os.path.exists(os.path.join(dentro, "Dockerfile")):
            return dentro
    if not os.path.exists(os.path.join(destino, "Dockerfile")):
        raise ValueError("no se encontro el Dockerfile en el contexto")
    return destino


def construir_imagen(cliente, conf, carpeta, entrada=None):
    """
    Construye la imagen del cliente y la carga en el cluster.

    El panel deposito el archivo y la solicitud; aqui es donde por fin
    se ejecuta docker. Este proceso corre como paas-admin, nunca como
    el usuario del servidor web.
    """
    entrada = entrada if entrada is not None else {}

    def fallo(motivo, detalle=None):
        entrada["motivo"] = motivo
        if detalle:
            entrada["detalle"] = [linea[:200] for linea in detalle[-12:]]
        return False

    solicitud_ruta = os.path.join(carpeta, "solicitud.json")
    if not os.path.exists(solicitud_ruta):
        return None
    try:
        with open(solicitud_ruta, "r", encoding="utf-8") as fh:
            sol = json.load(fh)
    except Exception as err:
        registrar("ERROR  %s -> solicitud ilegible: %s" % (cliente, err))
        return fallo("La solicitud de construccion esta danada.")

    if sol.get("construida"):
        return None                      # ya se atendio

    origen = os.path.join(carpeta, sol["archivo"])
    if not os.path.exists(origen):
        registrar("ERROR  %s -> falta el archivo %s" % (cliente, sol["archivo"]))
        return fallo("No se encontro el archivo enviado.")

    app = re.sub(r"[^a-z0-9._\-]", "", str(sol.get("etiqueta_app", cliente)).lower()) or cliente
    imagen = "paas/%s:%s" % (app, sol["etiqueta"])

    registrar("CONSTRUYENDO  %s -> %s" % (cliente, imagen))
    registrar("   origen: %s (%s, base %s)"
              % (sol["nombre_original"], sol["formato"], sol.get("imagen_base")))

    temporal = tempfile.mkdtemp(prefix="paas-build-")
    try:
        try:
            contexto = extraer_contexto(origen, temporal)
        except Exception as err:
            registrar("RECHAZADO  %s -> %s" % (cliente, err))
            return fallo("El contexto fue rechazado: %s." % err)

        cmd = ["docker", "build",
               "--tag", imagen,
               "--memory", MEMORIA_BUILD,
               "--pull=false",
               "--file", os.path.join(contexto, "Dockerfile"),
               contexto]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=TIEMPO_BUILD)
        except subprocess.TimeoutExpired:
            registrar("ERROR  %s -> la construccion excedio %ds" % (cliente, TIEMPO_BUILD))
            return fallo("La construccion excedio el tiempo maximo (%d s)." % TIEMPO_BUILD)
        if r.returncode != 0:
            detalle = (r.stderr or r.stdout).strip().splitlines()
            for linea in detalle[-4:]:
                registrar("   %s" % linea[:140])
            registrar("ERROR  %s -> docker build fallo" % cliente)
            return fallo("La construccion de la imagen fallo.", detalle)
        registrar("   imagen construida")

        # El cluster usa containerd, no el docker del anfitrion:
        # hay que inyectar la imagen en los nodos.
        cargar = [MINIKUBE, "image", "load", imagen]
        try:
            r2 = subprocess.run(cargar, capture_output=True, text=True, timeout=300)
        except subprocess.TimeoutExpired:
            registrar("ERROR  %s -> la carga en el cluster excedio el tiempo" % cliente)
            return fallo("La carga de la imagen en el cluster excedio el tiempo.")
        if r2.returncode != 0:
            registrar("ERROR  %s -> no se pudo cargar la imagen: %s"
                      % (cliente, (r2.stderr or "").strip()[:120]))
            return fallo("No se pudo cargar la imagen en el cluster.",
                         (r2.stderr or "").strip().splitlines())
        registrar("   imagen cargada en los nodos del cluster")

        sol["construida"] = datetime.datetime.now().isoformat(timespec="seconds")
        sol["imagen"] = imagen
        with open(solicitud_ruta, "w", encoding="utf-8") as fh:
            json.dump(sol, fh, indent=2, ensure_ascii=False)
        return True
    finally:
        shutil.rmtree(temporal, ignore_errors=True)


def desplegar(cliente, conf, ruta, entrada=None):
    ns = conf["namespace"]
    release = conf["release"]

    entrada = entrada if entrada is not None else {}
    fallas = revalidar(cliente, ruta)
    if fallas:
        registrar("RECHAZADO  %s -> %s" % (cliente, "; ".join(fallas)))
        entrada["motivo"] = "La configuracion no cumple el plan."
        entrada["detalle"] = fallas
        return False

    # Si el cliente envio un Dockerfile, construir la imagen antes de desplegar
    carpeta_build = os.path.join(os.path.dirname(ruta), "build")
    if os.path.isdir(carpeta_build):
        resultado = construir_imagen(cliente, conf, carpeta_build, entrada)
        if resultado is False:
            registrar("ABORTADO  %s -> no se desplegara sin imagen" % cliente)
            return False
        if resultado is True:
            entrada["origen"] = "Imagen construida desde su Dockerfile"

    cmd = [
        "helm", "upgrade", "--install", release, CHART,
        "--namespace", ns,
        "--values", ruta,
        "--atomic", "--timeout", "3m",
    ]
    registrar("DESPLEGANDO  %s  (release %s en %s)" % (cliente, release, ns))
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
    except subprocess.TimeoutExpired:
        registrar("ERROR  %s -> helm excedio el tiempo limite" % cliente)
        entrada["motivo"] = "El despliegue excedio el tiempo limite."
        return False

    if r.returncode == 0:
        for linea in r.stdout.splitlines():
            if linea.startswith(("NAME:", "STATUS:", "REVISION:")):
                registrar("   %s" % linea.strip())
            if linea.startswith("REVISION:"):
                entrada["revision"] = linea.split(":", 1)[1].strip()
        registrar("OK  %s desplegado" % cliente)
        return True

    detalle = (r.stderr or r.stdout).strip().splitlines()
    registrar("ERROR  %s -> %s" % (cliente, detalle[-1] if detalle else "fallo desconocido"))
    entrada["motivo"] = "Helm no pudo aplicar el despliegue."
    entrada["detalle"] = [linea[:200] for linea in detalle[-12:]]
    return False


def main():
    registrar("=" * 60)
    registrar("Servicio de despliegue del PaaS iniciado")
    registrar("  chart:     %s" % CHART)
    registrar("  clientes:  %s" % ", ".join(CLIENTES))
    registrar("  intervalo: %ds" % INTERVALO)
    registrar("=" * 60)

    estado = cargar_estado()

    while True:
        for cliente, conf in CLIENTES.items():
            try:
                atender(cliente, conf, estado)
            except Exception as err:
                registrar("ERROR  %s -> fallo inesperado del servicio: %s" % (cliente, err))
        time.sleep(INTERVALO)


def atender(cliente, conf, estado):
    """Revisa un cliente y lo despliega si cambio o pidio redesplegar."""
    ruta = os.path.join(RAIZ, cliente, "values.yaml")
    if not os.path.exists(ruta):
        return
    h = huella(ruta)
    if h is None:
        return

    # El panel deja esta marca cuando el cliente pulsa "Redesplegar".
    carpeta = os.path.dirname(ruta)
    marca = os.path.join(carpeta, "redesplegar")
    manual = os.path.exists(marca)
    if manual:
        try:
            os.remove(marca)
        except Exception as err:
            # Sin poder borrarla se redesplegaria en cada vuelta.
            registrar("No se pudo retirar la marca de %s: %s" % (cliente, err))
            manual = False

    if estado.get(cliente, {}).get("huella") == h and not manual:
        return

    primera = cliente not in estado
    if manual:
        registrar("REDESPLIEGUE solicitado por %s" % cliente)
    else:
        registrar("CAMBIO detectado en %s" % ruta if not primera
                  else "Primera lectura de %s" % ruta)

    entrada = {
        "id": datetime.datetime.now().strftime("%Y%m%d%H%M%S%f"),
        "inicio": iso(),
        "estado": "en_curso",
        "origen": ("Redespliegue manual" if manual
                   else "Primera lectura" if primera else "Cambio de configuracion"),
        "imagen": imagen_de(ruta),
    }
    anotar(carpeta, entrada)
    t0 = time.time()
    ok = desplegar(cliente, conf, ruta, entrada)
    entrada.update(estado="ok" if ok else "error", fin=iso(),
                   duracion=int(round(time.time() - t0)))
    anotar(carpeta, entrada)

    estado[cliente] = {
        "huella": h,
        "ultimo_intento": ahora(),
        "resultado": "ok" if ok else "error",
    }
    guardar_estado(estado)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        registrar("Servicio detenido")
        sys.exit(0)
