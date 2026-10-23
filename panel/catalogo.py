"""
Catalogo de aplicaciones listas para desplegar.

Las definiciones son archivos JSON en la zona del administrador
(/opt/paas/catalogo/<id>.json): se agregan entradas sin desplegar la
plataforma. El repositorio trae las iniciales en catalogo/ y el sincronizador
las copia. Una definicion invalida se ignora y se anota en la bitacora.

Este modulo lo usan:
  - el panel (consola_catalogo.py, usuario paas-cliente): solo lee las
    definiciones y el estado, y escribe apps.json en la carpeta del cliente;
  - el servicio de despliegue (watcher.py, paas-admin): atender(w, cliente,
    conf) reconcilia apps.json con el cluster. El namespace sale de CLIENTES
    por la carpeta, nunca del archivo del cliente.

Cada aplicacion instalada es un release de Helm aparte (<release>-app-<nombre>)
con el chart de la plataforma: replica unica, los recursos de la definicion,
su volumen si lo pide y su subdominio reservado en el registro de dominios.
Si la definicion pide una base, se aprovisiona con el mismo mecanismo que las
bases administradas (manifiestos_base del watcher), pero fuera de bases.json:
no se inyecta en la aplicacion principal ni ocupa el cupo de bases del
cliente. Las contrasenas viajan por Secret y llegan a la app por
secretKeyRef; nunca en el values.
"""

import os
import sys
import re
import json
import stat
import time
import shutil
import secrets
import tempfile
import datetime

CATALOGO = os.environ.get("PAAS_CATALOGO", "/opt/paas/catalogo")
ESTADO = os.environ.get("PAAS_CATALOGO_ESTADO", "/opt/paas/catalogo-estado")
MAX_APPS = int(os.environ.get("PAAS_MAX_APPS", "4"))
REINTENTO = int(os.environ.get("PAAS_REINTENTO_CATALOGO", "600"))      # rechazadas: cada 10 min

CATEGORIAS = [("bases-de-datos", "Bases de datos"), ("herramientas", "Herramientas"),
              ("contenido", "Contenido"), ("analitica", "Analítica")]
MOTORES = {"postgresql": "PostgreSQL 16", "mysql": "MySQL 8.4", "mariadb": "MariaDB 11.4",
           "redis": "Redis 7.4"}
CLAVES_DESDE_BASE = ("HOST", "PORT", "NAME", "USER", "PASSWORD", "URL")

ID = re.compile(r"^[a-z][a-z0-9-]{1,30}[a-z0-9]$")
NOMBRE_APP = re.compile(r"^[a-z][a-z0-9-]{1,20}[a-z0-9]$")
SUBDOMINIO = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,40}[a-z0-9])?$")
SLUG_ICONO = re.compile(r"^[a-z0-9]{1,40}$")
VARIABLE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
# repositorio:etiqueta con version concreta; nada de latest ni de imagenes de la plataforma.
IMAGEN = re.compile(r"^(?!paas/)[a-z0-9]([a-z0-9._/-]{0,126}):([A-Za-z0-9_][A-Za-z0-9_.-]{0,127})$")
RUTA = re.compile(r"^/[A-Za-z0-9._~/-]{0,200}$")
TAMANO = re.compile(r"^([1-9][0-9]?)Gi$")
CPU = re.compile(r"^([1-9][0-9]{0,3})m$")
MEMORIA = re.compile(r"^([1-9][0-9]{0,4})Mi$")
TOPE_CPU_M, TOPE_MEMORIA_MI, TOPE_DISCO_GI = 1000, 1024, 10

# Recursos de una base aprovisionada (los mismos que manifiestos_base del watcher).
RECURSOS_BASE = {"requests.cpu": 0.05, "requests.memory": 128 * 2 ** 20,
                 "limits.cpu": 0.25, "limits.memory": 256 * 2 ** 20}


# ------------------------------------------------------------ lectura segura
def leer_regular(ruta, maximo):
    """Bytes de un archivo regular, sin seguir enlaces y con tope de tamano."""
    banderas = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_BINARY", 0))
    fd = os.open(ruta, banderas)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximo:
            raise ValueError("%s no es un archivo valido" % os.path.basename(ruta))
        datos = os.read(fd, maximo + 1)
        if len(datos) > maximo:
            raise ValueError("%s supera el tamano permitido" % os.path.basename(ruta))
        return datos
    finally:
        os.close(fd)


def leer_json(ruta, maximo=256 * 1024):
    try:
        return json.loads(leer_regular(ruta, maximo).decode("utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError, UnicodeDecodeError) as err:
        # Un archivo que existe pero no se puede leer no es lo mismo que uno que falta.
        print("[catalogo] %s: %s" % (ruta, getattr(err, "strerror", None) or err), file=sys.stderr, flush=True)
        return None


# ------------------------------------------------------------ definiciones
def _milicores(x):
    m = CPU.match(str(x))
    return int(m.group(1)) if m else None


def _megas(x):
    m = MEMORIA.match(str(x))
    return int(m.group(1)) if m else None


def validar_definicion(datos, id_archivo=None):
    """(definicion normalizada, None) o (None, motivo). Esquema estricto."""
    if not isinstance(datos, dict):
        return None, "no es un objeto JSON"
    permitidas = {"id", "nombre", "categoria", "descripcion", "icono", "imagen", "puerto", "env",
                  "volumen", "base", "recursos", "salud", "mostrar", "notas"}
    sobran = sorted(set(datos) - permitidas)
    if sobran:
        return None, "claves no permitidas: %s" % ", ".join(sobran[:5])
    d = {}
    ident = datos.get("id")
    if not isinstance(ident, str) or not ID.match(ident):
        return None, "id no valido"
    if id_archivo is not None and ident != id_archivo:
        return None, "el id no coincide con el nombre del archivo"
    d["id"] = ident
    for clave, tope in (("nombre", 40), ("descripcion", 240)):
        v = datos.get(clave)
        if not isinstance(v, str) or not v.strip() or len(v) > tope or "\u2014" in v:
            return None, "%s no valido" % clave
        d[clave] = v.strip()
    if datos.get("categoria") not in dict(CATEGORIAS):
        return None, "categoria no valida"
    d["categoria"] = datos["categoria"]
    icono = datos.get("icono", "")
    if not isinstance(icono, str) or (icono and not SLUG_ICONO.match(icono)):
        return None, "icono no valido"
    d["icono"] = icono
    imagen = datos.get("imagen")
    m = IMAGEN.match(imagen) if isinstance(imagen, str) else None
    if not m or m.group(2).lower() == "latest":
        return None, "imagen no valida: hace falta repositorio:version, sin latest"
    d["imagen"], d["repositorio"], d["etiqueta"] = imagen, imagen.rsplit(":", 1)[0], m.group(2)
    puerto = datos.get("puerto")
    if not isinstance(puerto, int) or isinstance(puerto, bool) or not 1 <= puerto <= 65535:
        return None, "puerto no valido"
    d["puerto"] = puerto
    salud = datos.get("salud", "/")
    if not isinstance(salud, str) or not RUTA.match(salud):
        return None, "ruta de salud no valida"
    d["salud"] = salud

    base = datos.get("base")
    if base is not None:
        if not isinstance(base, dict) or set(base) != {"motor"} or base["motor"] not in MOTORES:
            return None, "base no valida"
        d["base"] = {"motor": base["motor"]}
    else:
        d["base"] = None

    env = datos.get("env", [])
    if not isinstance(env, list) or len(env) > 20:
        return None, "env no valido"
    d["env"], vistos = [], set()
    for v in env:
        if not isinstance(v, dict) or not isinstance(v.get("nombre"), str) or not VARIABLE.match(v["nombre"]):
            return None, "variable de entorno no valida"
        if v["nombre"] in vistos:
            return None, "variable repetida: %s" % v["nombre"]
        vistos.add(v["nombre"])
        fuentes = [k for k in ("valor", "generar", "desde_base") if k in v]
        if len(fuentes) != 1 or set(v) - {"nombre", "valor", "generar", "desde_base"}:
            return None, "la variable %s necesita exactamente valor, generar o desde_base" % v["nombre"]
        f = fuentes[0]
        if f == "valor" and (not isinstance(v["valor"], str) or len(v["valor"]) > 512 or "\x00" in v["valor"]):
            return None, "valor no valido en %s" % v["nombre"]
        if f == "generar" and v["generar"] != "secreto":
            return None, "generar solo admite 'secreto'"
        if f == "desde_base" and (v["desde_base"] not in CLAVES_DESDE_BASE or d["base"] is None):
            return None, "desde_base no valido en %s (o la definicion no pide base)" % v["nombre"]
        d["env"].append({"nombre": v["nombre"], f: v[f]})

    vol = datos.get("volumen")
    if vol is not None:
        if not isinstance(vol, dict) or set(vol) - {"ruta", "tamano", "fsGroup"}:
            return None, "volumen no valido"
        tam = TAMANO.match(str(vol.get("tamano", "")))
        grupo = vol.get("fsGroup")
        if (not isinstance(vol.get("ruta"), str) or not RUTA.match(vol["ruta"]) or vol["ruta"] == "/"
                or not tam or int(tam.group(1)) > TOPE_DISCO_GI
                or (grupo is not None and (not isinstance(grupo, int) or isinstance(grupo, bool)
                                           or not 1 <= grupo <= 65535))):
            return None, "volumen no valido"
        d["volumen"] = {"ruta": vol["ruta"], "tamano": vol["tamano"]}
        if grupo:
            d["volumen"]["fsGroup"] = grupo
    else:
        d["volumen"] = None

    rec = datos.get("recursos")
    if not isinstance(rec, dict) or set(rec) != {"requests", "limits"}:
        return None, "recursos no validos"
    d["recursos"] = {}
    for tipo in ("requests", "limits"):
        r = rec[tipo]
        if not isinstance(r, dict) or set(r) != {"cpu", "memory"}:
            return None, "recursos no validos"
        cpu, mem = _milicores(r["cpu"]), _megas(r["memory"])
        if cpu is None or mem is None or cpu > TOPE_CPU_M or mem > TOPE_MEMORIA_MI:
            return None, "recursos fuera de rango (cpu en m hasta 1000m, memoria en Mi hasta 1024Mi)"
        d["recursos"][tipo] = {"cpu": r["cpu"], "memory": r["memory"]}
    if (_milicores(d["recursos"]["requests"]["cpu"]) > _milicores(d["recursos"]["limits"]["cpu"])
            or _megas(d["recursos"]["requests"]["memory"]) > _megas(d["recursos"]["limits"]["memory"])):
        return None, "requests mayores que limits"

    # Credenciales que el cliente ve en el detalle: solo variables generadas o con valor.
    mostrar = datos.get("mostrar", [])
    if not isinstance(mostrar, list) or len(mostrar) > 6:
        return None, "mostrar no valido"
    d["mostrar"] = []
    for x in mostrar:
        if (not isinstance(x, dict) or set(x) != {"etiqueta", "variable"}
                or not isinstance(x["etiqueta"], str) or not 0 < len(x["etiqueta"]) <= 40
                or not any(v["nombre"] == x["variable"] and "desde_base" not in v for v in d["env"])):
            return None, "mostrar no valido"
        d["mostrar"].append({"etiqueta": x["etiqueta"], "variable": x["variable"]})
    notas = datos.get("notas", "")
    if not isinstance(notas, str) or len(notas) > 400 or "\u2014" in notas:
        return None, "notas no validas"
    d["notas"] = notas
    return d, None


def leer_definiciones(carpeta=None, registrar=None):
    """{id: definicion} de las validas, en orden de nombre. Las invalidas se anotan y se ignoran."""
    carpeta = carpeta or CATALOGO
    try:
        archivos = sorted(f for f in os.listdir(carpeta) if f.endswith(".json"))
    except OSError:
        return {}
    defs = {}
    for f in archivos[:200]:
        ident = f[:-5]
        if not ID.match(ident):
            continue
        datos = leer_json(os.path.join(carpeta, f), 64 * 1024)
        d, motivo = validar_definicion(datos, ident) if datos is not None else (None, "JSON no legible")
        if d is None:
            if registrar:
                registrar("AVISO  catalogo -> se ignora %s: %s" % (f, motivo))
            continue
        defs[ident] = d
    return dict(sorted(defs.items(), key=lambda kv: kv[1]["nombre"].lower()))


# ------------------------------------------------------------ apps del cliente
def leer_apps_deseadas(carpeta):
    """
    [{id, nombre, subdominio, creada}] de apps.json, o None si el archivo no es
    valido (con None no se borra nada: un archivo roto no elimina aplicaciones).
    """
    ruta = os.path.join(carpeta, "apps.json")
    if not os.path.lexists(ruta):
        return []
    datos = leer_json(ruta, 32 * 1024)
    lista = datos.get("apps") if isinstance(datos, dict) else None
    if not isinstance(lista, list) or len(lista) > MAX_APPS:
        return None
    apps, nombres, subs = [], set(), set()
    for a in lista:
        if (not isinstance(a, dict) or not isinstance(a.get("id"), str) or not ID.match(a["id"])
                or not isinstance(a.get("nombre"), str) or not NOMBRE_APP.match(a["nombre"])
                or not isinstance(a.get("subdominio"), str) or not SUBDOMINIO.match(a["subdominio"])
                or a["nombre"] in nombres or a["subdominio"] in subs):
            return None
        nombres.add(a["nombre"])
        subs.add(a["subdominio"])
        apps.append({"id": a["id"], "nombre": a["nombre"], "subdominio": a["subdominio"],
                     "creada": str(a.get("creada", ""))[:32]})
    return apps


def ruta_estado(ns):
    return os.path.join(ESTADO, ns + ".json")


def ruta_credenciales(ns, nombre):
    return os.path.join(ESTADO, ns, nombre + ".json")


def leer_estado(ns):
    e = leer_json(ruta_estado(ns), 256 * 1024)
    apps = e.get("apps") if isinstance(e, dict) else None
    return {k: v for k, v in (apps or {}).items() if isinstance(v, dict) and NOMBRE_APP.match(k)}


def nombres_k8s(conf, nombre, subdominio):
    """Nombres de los objetos de una app. El de Kubernetes es el subdominio (lo usa el Ingress)."""
    return {"release": "%s-app-%s" % (conf["release"], nombre), "app": subdominio,
            "secreto": "cat-" + nombre, "base": "cat-" + nombre}


# ------------------------------------------------------------ cuota
_UNIDADES = {"Ki": 2 ** 10, "Mi": 2 ** 20, "Gi": 2 ** 30, "Ti": 2 ** 40,
             "k": 10 ** 3, "M": 10 ** 6, "G": 10 ** 9, "m": 0.001}


def cantidad(x):
    m = re.fullmatch(r"([0-9.]+)([A-Za-z]{0,2})", str(x).strip())
    if not m or (m.group(2) and m.group(2) not in _UNIDADES):
        raise ValueError("cantidad no reconocida: %s" % x)
    return float(m.group(1)) * _UNIDADES.get(m.group(2), 1)


def _legible(recurso, valor):
    if "memory" in recurso or "storage" in recurso:
        return "%.0f MiB" % (valor / 2 ** 20)
    if "cpu" in recurso:
        return "%.0f milinucleos" % (valor * 1000)
    return "%g" % valor


def consumo(defi):
    """Lo que suma una app (y su base) a la ResourceQuota del namespace."""
    r = defi["recursos"]
    extra = {"pods": 1, "services": 1, "persistentvolumeclaims": 0, "requests.storage": 0.0,
             "requests.cpu": cantidad(r["requests"]["cpu"]), "requests.memory": cantidad(r["requests"]["memory"]),
             "limits.cpu": cantidad(r["limits"]["cpu"]), "limits.memory": cantidad(r["limits"]["memory"])}
    if defi["volumen"]:
        extra["persistentvolumeclaims"] += 1
        extra["requests.storage"] += cantidad(defi["volumen"]["tamano"])
    if defi["base"]:
        extra["pods"] += 1
        extra["services"] += 1
        for k, v in RECURSOS_BASE.items():
            extra[k] += v
        if not (defi["base"]["motor"] == "redis"):
            extra["persistentvolumeclaims"] += 1
            extra["requests.storage"] += cantidad("1Gi")
    return extra


def falta_de_cuota(w, ns, extra):
    """None si cabe en la ResourceQuota; si no, el motivo exacto."""
    r = w._kubectl(["get", "resourcequota", "--namespace", ns, "--output", "json"], limite=30)
    if r is None or r.returncode != 0:
        return "No se pudo comprobar la cuota de su plan."
    try:
        items = json.loads(r.stdout or "{}").get("items") or []
    except ValueError:
        return "No se pudo comprobar la cuota de su plan."
    for item in items:
        st = (item or {}).get("status") or {}
        duro, usado = st.get("hard") or {}, st.get("used") or {}
        for recurso, mas in extra.items():
            if recurso not in duro or not mas:
                continue
            try:
                tope, actual = cantidad(duro[recurso]), cantidad(usado.get(recurso, "0"))
            except ValueError:
                return "No se pudo interpretar la cuota de su plan."
            if actual + mas > tope + 1e-9:
                return ("No cabe en la cuota de su plan: %s usaria %s de %s."
                        % (recurso, _legible(recurso, actual + mas), _legible(recurso, tope)))
    return None


# ------------------------------------------------------------ lado del watcher
def _guardar_estado(w, ns, apps):
    os.makedirs(ESTADO, exist_ok=True)
    try:
        w.escribir_json_admin(ruta_estado(ns), {"apps": apps}, modo=0o644)
    except Exception as err:
        w.registrar("No se pudo guardar el estado del catalogo de %s: %s" % (ns, err))


def _guardar_credenciales(w, ns, nombre, datos):
    carpeta = os.path.join(ESTADO, ns)
    if not os.path.isdir(carpeta):
        os.makedirs(carpeta, exist_ok=True)
        try:
            os.chmod(carpeta, 0o2750)
        except OSError:
            pass
    w.escribir_json_admin(ruta_credenciales(ns, nombre), datos, modo=0o640)


def _host(w, subdominio):
    return "%s.%s" % (subdominio, w.DOMINIO_BASE)


def _reservar_host(w, host, ns, nombre):
    reg = w.leer_registro_dominios()
    actual = reg.get(host)
    if actual is not None and (actual.get("inquilino") != ns or actual.get("app") != nombre):
        return False
    reg[host] = {"inquilino": ns, "desde": (actual or {}).get("desde") or w.iso(), "app": nombre}
    try:
        w.escribir_json_admin(w.REGISTRO_DOMINIOS, {"hosts": reg})
    except Exception as err:
        w.registrar("No se pudo guardar el registro de dominios: %s" % err)
    return True


def _liberar_host(w, host, ns, nombre):
    reg = w.leer_registro_dominios()
    v = reg.get(host)
    if v and v.get("inquilino") == ns and v.get("app") == nombre:
        del reg[host]
        try:
            w.escribir_json_admin(w.REGISTRO_DOMINIOS, {"hosts": reg})
        except Exception as err:
            w.registrar("No se pudo guardar el registro de dominios: %s" % err)


def _subdominio_ocupado(w, ns, d_cliente, subdominio, nombre):
    """Motivo si el subdominio no puede ser de esta app, o None."""
    host = _host(w, subdominio)
    if d_cliente is not None and w.etiqueta_dns(d_cliente["appName"]) == subdominio:
        return "El subdominio %s es el de su aplicacion principal." % host
    v = w.leer_registro_dominios().get(host)
    if v and v.get("inquilino") != ns:
        return "El subdominio %s ya pertenece a otro cliente." % host
    if v and v.get("inquilino") == ns and v.get("app") != nombre:
        return "El subdominio %s ya lo usa otro servicio de su proyecto." % host
    return None


def _d_cliente(w, carpeta):
    try:
        d, errores = w.interpretar_values(w.leer_regular(os.path.join(carpeta, "values.yaml"),
                                                         64 * 1024).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, OSError):
        return None
    return d if not errores else None


def values_de_app(w, defi, conf, cliente, nombre, subdominio):
    """El values de la app: solo lo de la definicion. Sin env ni bases de la app principal."""
    n = nombres_k8s(conf, nombre, subdominio)
    plan = w.PLANES.get(cliente, {"maxRpm": 100, "maxConexiones": 5})
    d = {"appName": n["app"],
         "image": {"repository": defi["repositorio"], "tag": defi["etiqueta"], "pullPolicy": "IfNotPresent"},
         "replicaCount": 1,
         "autoscaling": {"enabled": False, "minReplicas": 1, "maxReplicas": 1, "targetCPU": 80},
         "env": [{"name": v["nombre"], "value": v["valor"]} for v in defi["env"] if "valor" in v],
         "containerPort": defi["puerto"],
         "salud": {"ruta": defi["salud"], "puerto": 0},
         "dominio": {"base": w.DOMINIO_BASE, "propio": "", "tls": True, "emisor": ""},
         "rateLimit": {"enabled": True, "peticionesPorMinuto": min(300, plan["maxRpm"]),
                       "conexionesSimultaneas": min(10, plan["maxConexiones"])}}
    env_secretos = []
    for v in defi["env"]:
        if "generar" in v:
            env_secretos.append({"nombre": v["nombre"], "secreto": n["secreto"], "clave": v["nombre"]})
        elif "desde_base" in v:
            env_secretos.append({"nombre": v["nombre"], "secreto": "db-" + n["base"], "clave": v["desde_base"]})
    return w.generar_values(d, bases=[], recursos=defi["recursos"], env_secretos=env_secretos,
                            volumen=defi["volumen"])


def _secretos_generados(w, ns, defi, n, nombre):
    """Crea el Secret con las variables generadas (por stdin) y guarda las que se muestran."""
    generadas = {v["nombre"]: secrets.token_urlsafe(18) for v in defi["env"] if "generar" in v}
    if not generadas:
        return True
    manifiesto = {"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
                  "metadata": {"name": n["secreto"], "namespace": ns,
                               "labels": {"gestionado-por": "paas", "paas-app": nombre}},
                  "stringData": generadas}
    r = w._kubectl(["apply", "--namespace", ns, "-f", "-"], json.dumps(manifiesto))
    if r is None or r.returncode != 0:
        return False
    valores = dict(generadas, **{v["nombre"]: v["valor"] for v in defi["env"] if "valor" in v})
    _guardar_credenciales(w, ns, nombre, {"credenciales": [
        {"etiqueta": m["etiqueta"], "valor": valores.get(m["variable"], "")} for m in defi["mostrar"]]})
    return True


def _crear_base_de_app(w, ns, defi, n, info):
    motor = defi["base"]["motor"]
    nombre_base = n["base"]
    if nombre_base in w.leer_estado_bases(ns):
        info.update(estado="rechazada", motivo="Ya existe una base llamada %s en su proyecto." % nombre_base)
        return False
    m = w.MOTORES[motor]
    host = "db-%s.%s.svc.cluster.local" % (nombre_base, ns)
    base_logica, usuario = ("0", "default") if motor == "redis" else (nombre_base.replace("-", "_"), "app")
    clave = secrets.token_urlsafe(24)
    url = ("redis://:%s@%s:%d/0" % (clave, host, m["puerto"]) if motor == "redis"
           else "%s://app:%s@%s:%d/%s" % (m["esquema"], clave, host, m["puerto"], base_logica))
    cred = {"HOST": host, "PORT": m["puerto"], "NAME": base_logica, "USER": usuario, "PASSWORD": clave, "URL": url}
    if motor in ("mysql", "mariadb"):
        cred["ROOT_PASSWORD"] = secrets.token_urlsafe(24)
    manifiesto = w.manifiestos_base(ns, nombre_base, motor, cred, True)
    for item in manifiesto["items"]:
        item["metadata"].setdefault("labels", {})["paas-app"] = info["nombre"]
    # Con la contrasena dentro: por la entrada estandar, nunca en argv.
    r = w._kubectl(["apply", "--namespace", ns, "-f", "-"], json.dumps(manifiesto))
    if r is None or r.returncode != 0:
        info.update(estado="error", motivo="No se pudo crear la base de la aplicacion.")
        return False
    info.update(estado="creando_base", base=nombre_base, desde_base=w.iso())
    return True


def _base_lista(w, ns, nombre_base):
    r = w._kubectl(["get", "statefulset", "db-" + nombre_base, "--namespace", ns, "--output", "json"], limite=30)
    try:
        return int((json.loads(r.stdout).get("status") or {}).get("readyReplicas") or 0) >= 1 \
            if r is not None and r.returncode == 0 else False
    except (ValueError, TypeError, AttributeError):
        return False


def _desplegar(w, cliente, conf, carpeta, defi, info):
    ns = conf["namespace"]
    n = nombres_k8s(conf, info["nombre"], info["subdominio"])
    fd, ruta = tempfile.mkstemp(prefix="paas-app-", suffix=".yaml")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(values_de_app(w, defi, conf, cliente, info["nombre"], info["subdominio"]))
        w.registrar("CATALOGO  %s -> %s (%s) en %s" % (cliente, info["nombre"], defi["imagen"], n["release"]))
        try:
            r = w.subprocess.run(["helm", "upgrade", "--install", n["release"], w.CHART, "--namespace", ns,
                                  "--values", ruta, "--atomic", "--timeout", "5m"],
                                 capture_output=True, text=True, timeout=360)
        except w.subprocess.TimeoutExpired:
            info.update(estado="error", motivo="La instalacion excedio el tiempo limite.")
            return False
    finally:
        try:
            os.remove(ruta)
        except OSError:
            pass
    if r.returncode != 0:
        texto = (r.stderr or r.stdout or "").lower()
        info.update(estado="error", motivo=("La aplicacion no paso la comprobacion de salud a tiempo."
                                            if "timed out" in texto or "deadline" in texto
                                            else "Helm no pudo instalar la aplicacion."))
        return False
    info.update(estado="activa", motivo="", release=n["release"], app=n["app"],
                url="https://%s" % _host(w, info["subdominio"]), actualizado=w.iso())
    w.registrar("OK  catalogo %s/%s activa" % (ns, info["nombre"]))
    return True


def eliminar_app(w, conf, nombre, info):
    """Desinstala y comprueba que no quede nada. True si termino."""
    ns = conf["namespace"]
    n = nombres_k8s(conf, nombre, info.get("subdominio", ""))
    try:
        r = w.subprocess.run(["helm", "uninstall", n["release"], "--namespace", ns, "--wait", "--timeout", "2m"],
                             capture_output=True, text=True, timeout=180)
    except w.subprocess.TimeoutExpired:
        r = None
    if r is None or (r.returncode != 0 and "not found" not in (r.stderr or "").lower()):
        info["motivo"] = "No se pudo desinstalar el release; se reintentara."
        return False
    selector = "paas-app=" + nombre
    pasos = [["delete", "secret", "--namespace", ns, "--selector", selector, "--ignore-not-found"]]
    if info.get("base"):
        base_sel = "paas-base=" + info["base"]
        pasos += [["delete", "statefulset,service,secret", "--namespace", ns, "--selector", base_sel,
                   "--wait", "--timeout=120s", "--ignore-not-found"],
                  ["delete", "pvc", "--namespace", ns, "--selector", base_sel, "--wait", "--timeout=120s",
                   "--ignore-not-found"]]
    for p in pasos:
        rr = w._kubectl(p, limite=150)
        if rr is None or rr.returncode != 0:
            info["motivo"] = "Quedan recursos por borrar; se reintentara."
            return False
    comprobaciones = [["get", "deployment,service,ingress,pvc", "--namespace", ns, "--selector",
                       "app=" + n["app"], "--output", "name"],
                      ["get", "secret,statefulset,pvc", "--namespace", ns, "--selector", selector,
                       "--output", "name"]]
    if info.get("base"):
        comprobaciones.append(["get", "statefulset,service,secret,pvc", "--namespace", ns, "--selector",
                               "paas-base=" + info["base"], "--output", "name"])
    for cmd in comprobaciones:
        q = w._kubectl(cmd, limite=30)
        if q is None or q.returncode != 0 or q.stdout.strip():
            info["motivo"] = "Quedan recursos por borrar; se reintentara."
            return False
    if info.get("subdominio"):
        _liberar_host(w, _host(w, info["subdominio"]), ns, nombre)
    try:
        os.remove(ruta_credenciales(ns, nombre))
    except OSError:
        pass
    w.registrar("OK  catalogo %s/%s eliminada con su volumen, sus secretos y su base" % (ns, nombre))
    return True


def atender(w, cliente, conf):
    """Una vuelta de reconciliacion. Como mucho un helm upgrade por vuelta."""
    ns = conf["namespace"]
    carpeta = os.path.join(w.RAIZ, cliente)
    deseadas = leer_apps_deseadas(carpeta)
    apps = leer_estado(ns)
    if deseadas is None:
        w.registrar("AVISO  %s -> apps.json no es valido; no se cambia ninguna aplicacion" % cliente)
        return
    if not deseadas and not apps:
        return
    antes = json.dumps(apps, sort_keys=True)
    defs = leer_definiciones(registrar=w.registrar)
    por_nombre = {a["nombre"]: a for a in deseadas}
    desplegada = False

    # Se van primero: liberan cuota y subdominios.
    for nombre in list(apps):
        info = apps[nombre]
        pedido = por_nombre.get(nombre)
        if pedido is None or pedido["id"] != info.get("id") or pedido["subdominio"] != info.get("subdominio"):
            info["estado"] = "eliminando"
            if eliminar_app(w, conf, nombre, info):
                del apps[nombre]

    d_cliente = _d_cliente(w, carpeta)
    for pedido in deseadas:
        nombre = pedido["nombre"]
        info = apps.get(nombre)
        if info is not None and info.get("estado") in ("activa", "eliminando"):
            continue
        if info is not None and info.get("estado") in ("rechazada", "error"):
            if time.time() - float(info.get("intento") or 0) < REINTENTO:
                continue
        defi = defs.get(pedido["id"])
        if info is None or info.get("estado") in ("rechazada", "error"):
            # Un reintento conserva la base ya creada: volver a crearla cambiaria su contrasena.
            base_previa = (info or {}).get("base")
            info = {"id": pedido["id"], "nombre": nombre, "subdominio": pedido["subdominio"],
                    "estado": "pendiente", "motivo": "", "creada": pedido.get("creada") or w.iso(),
                    "intento": time.time()}
            if base_previa:
                info["base"] = base_previa
            apps[nombre] = info
        if defi is None:
            info.update(estado="error", motivo="La aplicacion %s ya no esta en el catalogo." % pedido["id"])
            continue
        n = nombres_k8s(conf, nombre, pedido["subdominio"])
        if info["estado"] == "pendiente":
            ocupado = _subdominio_ocupado(w, ns, d_cliente, pedido["subdominio"], nombre)
            if ocupado:
                info.update(estado="rechazada", motivo=ocupado)
                continue
            falta = falta_de_cuota(w, ns, consumo(defi))
            if falta:
                info.update(estado="rechazada", motivo=falta)
                continue
            if not _reservar_host(w, _host(w, pedido["subdominio"]), ns, nombre):
                info.update(estado="rechazada", motivo="El subdominio ya no esta disponible.")
                continue
            if not _secretos_generados(w, ns, defi, n, nombre):
                info.update(estado="error", motivo="No se pudieron crear los secretos de la aplicacion.")
                continue
            if defi["base"] and info.get("base"):
                info.update(estado="creando_base", desde_base=w.iso())
            elif defi["base"]:
                if not _crear_base_de_app(w, ns, defi, n, info):
                    continue
            else:
                info["estado"] = "desplegando"
        if info["estado"] == "creando_base":
            if not _base_lista(w, ns, info["base"]):
                try:
                    edad = (datetime.datetime.now()
                            - datetime.datetime.fromisoformat(info.get("desde_base", ""))).total_seconds()
                except ValueError:
                    edad = w.TIEMPO_BASE + 1
                if edad > w.TIEMPO_BASE:
                    info.update(estado="error", motivo="La base de la aplicacion no estuvo lista a tiempo.")
                continue
            info["estado"] = "desplegando"
        if info["estado"] == "desplegando" and not desplegada:
            desplegada = True
            _desplegar(w, cliente, conf, carpeta, defi, info)
    if json.dumps(apps, sort_keys=True) != antes:
        _guardar_estado(w, ns, apps)
