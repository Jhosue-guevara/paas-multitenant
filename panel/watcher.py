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

# Zona del administrador: solo paas-admin escribe aqui. El panel lee el
# registro de dominios para avisar antes, pero la decision la toma el watcher.
DOMINIO_BASE = os.environ.get("PAAS_DOMINIO_BASE", "paas.local")
REGISTRO_DOMINIOS = os.environ.get("PAAS_DOMINIOS", "/opt/paas/dominios.json")
CONSTRUCCIONES = os.environ.get("PAAS_CONSTRUCCIONES", "/opt/paas/construcciones.json")
SEGURO_DOMINIO = re.compile(r"^[a-z0-9]([a-z0-9.\-]{0,61}[a-z0-9])?$")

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


def leer_regular(ruta, maximo):
    """
    Lee un archivo que pudo haber preparado el cliente. No sigue enlaces, no
    se bloquea con tuberias, solo acepta archivos regulares y limita el tamano.
    Devuelve los bytes o lanza ValueError con el motivo.
    """
    nombre = os.path.basename(ruta)
    banderas = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    try:
        fd = os.open(ruta, banderas)
    except OSError as err:
        raise ValueError("no se pudo abrir %s (%s)" % (nombre, err.strerror or err))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("%s no es un archivo regular" % nombre)
        if info.st_size > maximo:
            raise ValueError("%s supera el tamano permitido" % nombre)
        partes, total = [], 0
        while True:
            bloque = os.read(fd, 65536)
            if not bloque:
                break
            total += len(bloque)
            if total > maximo:
                raise ValueError("%s supera el tamano permitido" % nombre)
            partes.append(bloque)
        return b"".join(partes)
    finally:
        os.close(fd)


def leer_json(ruta, maximo=512 * 1024):
    try:
        return json.loads(leer_regular(ruta, maximo).decode("utf-8"))
    except Exception:
        return None


def escribir_json_admin(ruta, datos, modo=0o644):
    """Escritura atomica en la zona del administrador."""
    carpeta = os.path.dirname(ruta) or "."
    fd, tmp = tempfile.mkstemp(prefix=".paas-", suffix=".json", dir=carpeta)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, modo)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(datos, fh, indent=2, ensure_ascii=False)
        os.replace(tmp, ruta)
        tmp = None
    finally:
        if tmp:
            try:
                os.remove(tmp)
            except Exception:
                pass


def leer_historial(carpeta):
    """La carpeta del cliente tambien la escribe paas-cliente: no es de fiar."""
    h = leer_json(os.path.join(carpeta, "historial.json"))
    return [x for x in h if isinstance(x, dict)] if isinstance(h, list) else []


# ------------------------------------------------------------ registro de dominios
def etiqueta_dns(app):
    """La misma regla que el panel y el chart: minusculas, solo letras, numeros y guion."""
    return re.sub(r"[^a-z0-9\-]", "", str(app).lower()) or "app"


def dominios_del_values(texto):
    """
    Devuelve (hosts, errores) a partir del values.yaml del cliente.
    Los hosts se calculan igual que en templates/ingress.yaml.
    """
    def valor(clave):
        m = re.search(r'^\s*%s:\s*"?([^"\n#]*)"?' % re.escape(clave), texto, re.M)
        return m.group(1).strip() if m else ""

    errores = []
    base = valor("base")
    if base != DOMINIO_BASE:
        errores.append("el dominio base debe ser %s, no '%s'" % (DOMINIO_BASE, base[:60]))
    hosts = ["%s.%s" % (etiqueta_dns(valor("appName")), DOMINIO_BASE)]
    propio = valor("propio").lower()
    if propio:
        if not SEGURO_DOMINIO.match(propio):
            errores.append("el dominio propio '%s' no es valido" % propio[:60])
        elif propio == DOMINIO_BASE or propio.endswith("." + DOMINIO_BASE):
            errores.append("el dominio propio no puede pertenecer a %s" % DOMINIO_BASE)
        else:
            hosts.append(propio)
    return hosts, errores


def leer_registro_dominios():
    reg = leer_json(REGISTRO_DOMINIOS, 1024 * 1024)
    hosts = reg.get("hosts") if isinstance(reg, dict) else None
    return {h: v for h, v in (hosts or {}).items() if isinstance(v, dict)}


def dominios_ajenos(hosts, inquilino):
    reg = leer_registro_dominios()
    return [h for h in hosts if reg.get(h, {}).get("inquilino") not in (None, inquilino)]


def reservar_dominios(hosts, inquilino, liberar=True):
    """
    Asigna los hosts al inquilino. Con liberar=True suelta los que tenia y ya
    no usa (por ejemplo, al cambiar el nombre de la aplicacion). Nunca quita
    un host a otro inquilino.
    """
    reg = leer_registro_dominios()
    if liberar:
        reg = {h: v for h, v in reg.items() if v.get("inquilino") != inquilino or h in hosts}
    for h in hosts:
        if reg.get(h, {}).get("inquilino") in (None, inquilino):
            reg.setdefault(h, {"inquilino": inquilino, "desde": iso()})
    try:
        escribir_json_admin(REGISTRO_DOMINIOS, {"hosts": reg})
    except Exception as err:
        registrar("No se pudo guardar el registro de dominios: %s" % err)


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
        partes = nombre.replace("\\", "/").split("/")
        return not (nombre.startswith(("/", "\\")) or ".." in partes or ":" in partes[0])

    if origen.endswith((".tar.gz", ".tgz", ".tar", ".tar.bz2", ".tar.xz")):
        with tarfile.open(origen) as t:
            miembros = t.getmembers()
            for m in miembros:
                if not ruta_segura(m.name):
                    raise ValueError("el contexto contiene rutas fuera del directorio (%s)" % m.name[:60])
                # Solo archivos y carpetas: un enlace (simbolico o duro), un
                # dispositivo o una tuberia expondrian ficheros del servidor.
                if not (m.isfile() or m.isdir()):
                    raise ValueError("el contexto contiene un enlace o archivo especial (%s)" % m.name[:60])
            try:
                t.extractall(destino, members=miembros, filter="data")
            except TypeError:                 # Python sin filtros de extraccion
                t.extractall(destino, members=miembros)
    elif origen.endswith(".zip"):
        with zipfile.ZipFile(origen) as z:
            for info in z.infolist():
                if not ruta_segura(info.filename):
                    raise ValueError("el contexto contiene rutas fuera del directorio (%s)" % info.filename[:60])
                if stat.S_IFMT(info.external_attr >> 16) not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise ValueError("el contexto contiene un enlace o archivo especial (%s)" % info.filename[:60])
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


# Nombres que el panel usa al depositar la subida (registrar_construccion).
ARCHIVOS_DE_SUBIDA = {"Dockerfile", "contexto.tar.gz", "contexto.tar", "contexto.zip",
                      "contexto.tar.bz2", "contexto.tar.xz"}
ETIQUETA_IMAGEN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,127}$")
MAX_SUBIDA = 24 * 1024 * 1024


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

    # build/ la escribe el panel (paas-cliente): todo lo que hay ahi es dato
    # del cliente. El watcher solo lee, y lo hace sin seguir enlaces. El estado
    # "ya construida" vive en la zona del administrador, no en build/.
    solicitud_ruta = os.path.join(carpeta, "solicitud.json")
    if not os.path.lexists(solicitud_ruta):
        return None
    try:
        crudo = leer_regular(solicitud_ruta, 64 * 1024)
        sol = json.loads(crudo.decode("utf-8"))
        if not isinstance(sol, dict):
            raise ValueError("la solicitud no es un objeto JSON")
    except Exception as err:
        registrar("ERROR  %s -> solicitud no valida: %s" % (cliente, err))
        return fallo("La solicitud de construccion no es valida.")

    huella_sol = hashlib.sha256(crudo).hexdigest()
    hechas = leer_json(CONSTRUCCIONES) or {}
    if not isinstance(hechas, dict):
        hechas = {}
    if hechas.get(cliente) == huella_sol:
        return None                      # ya se atendio

    archivo = sol.get("archivo")
    if archivo not in ARCHIVOS_DE_SUBIDA:
        registrar("RECHAZADO  %s -> la solicitud apunta a '%s'" % (cliente, str(archivo)[:80]))
        return fallo("La solicitud apunta a un archivo no permitido.")
    etiqueta = str(sol.get("etiqueta", ""))
    if not ETIQUETA_IMAGEN.match(etiqueta):
        registrar("RECHAZADO  %s -> etiqueta de imagen no valida: %r" % (cliente, etiqueta[:80]))
        return fallo("La etiqueta de la imagen no es valida.")

    app = re.sub(r"[^a-z0-9._\-]", "", str(sol.get("etiqueta_app", cliente)).lower()) or cliente
    imagen = "paas/%s:%s" % (app, etiqueta)

    registrar("CONSTRUYENDO  %s -> %s" % (cliente, imagen))
    registrar("   origen: %s (%s, base %s)"
              % (str(sol.get("nombre_original", ""))[:80], str(sol.get("formato", ""))[:20],
                 str(sol.get("imagen_base", ""))[:80]))

    temporal = tempfile.mkdtemp(prefix="paas-build-")
    try:
        # Se copia la subida a la carpeta temporal del watcher y se trabaja
        # sobre la copia: si el archivo de build/ fuera un enlace a un secreto
        # del servidor, leer_regular lo rechaza aqui.
        try:
            datos = leer_regular(os.path.join(carpeta, archivo), MAX_SUBIDA)
        except ValueError as err:
            registrar("RECHAZADO  %s -> %s" % (cliente, err))
            return fallo("El archivo enviado no es valido: %s." % err)
        copia = os.path.join(temporal, "subida-" + archivo)
        with open(copia, "wb") as fh:
            fh.write(datos)
        destino = os.path.join(temporal, "contexto")
        os.mkdir(destino)
        try:
            contexto = extraer_contexto(copia, destino)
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

        hechas[cliente] = huella_sol
        try:
            escribir_json_admin(CONSTRUCCIONES, hechas, modo=0o600)
        except Exception as err:
            registrar("No se pudo guardar el registro de construcciones: %s" % err)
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

    # Dominios: el panel ya aviso, pero puede ser evadido. Aqui se decide.
    try:
        texto = leer_regular(ruta, 64 * 1024).decode("utf-8", "replace")
    except ValueError as err:
        registrar("RECHAZADO  %s -> %s" % (cliente, err))
        entrada["motivo"] = "No se pudo leer la configuracion."
        return False
    hosts, errores = dominios_del_values(texto)
    ajenos = dominios_ajenos(hosts, ns)
    if errores or ajenos:
        detalle = errores + ["%s ya esta asignado a otro cliente" % h for h in ajenos]
        registrar("RECHAZADO  %s -> %s" % (cliente, "; ".join(detalle)))
        entrada["motivo"] = "Un dominio de la configuracion no esta disponible."
        entrada["detalle"] = detalle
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
        reservar_dominios(hosts, ns)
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
    sembrar_dominios()

    while True:
        for cliente, conf in CLIENTES.items():
            try:
                atender(cliente, conf, estado)
            except Exception as err:
                registrar("ERROR  %s -> fallo inesperado del servicio: %s" % (cliente, err))
        time.sleep(INTERVALO)


def sembrar_dominios():
    """
    Registra los dominios de los clientes ya desplegados, sin quitar ninguno a
    otro inquilino: si dos chocaban antes de existir el registro, el segundo
    queda rechazado en su proximo despliegue.
    """
    for cliente, conf in CLIENTES.items():
        try:
            texto = leer_regular(os.path.join(RAIZ, cliente, "values.yaml"), 64 * 1024).decode("utf-8", "replace")
        except ValueError:
            continue
        hosts, errores = dominios_del_values(texto)
        if not errores:
            reservar_dominios(hosts, conf["namespace"], liberar=False)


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
