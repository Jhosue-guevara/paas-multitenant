"""
Vistas previas de los pull requests.

Lo usa el servicio de despliegue (watcher.py, usuario paas-admin): cuando un
cliente tiene un repositorio de GitHub conectado y las vistas previas
activadas, consulta los pull requests abiertos por la API publica de GitHub y
levanta por cada uno una copia de la aplicacion en un release de Helm aparte,
con su propio subdominio (<app>-pr-<n>.<dominio base>). Cuando el PR se cierra,
se fusiona o el cliente la elimina, se borran el release, su Ingress, el
subdominio y la imagen.

Reglas:
  - El repositorio sale de la conexion del cliente (repositorio.json validado
    por el watcher), nunca de lo que diga GitHub ni el panel. Los PR cuya rama
    vive en otro repositorio (forks) no se despliegan: correrian codigo de
    terceros con las variables de entorno del cliente.
  - Replica unica, sin escalado, recursos minimos, sin dominio propio ni TLS.
  - Sin bases de datos: no se inyectan las bases administradas y se quitan
    las variables de entorno que parecen de conexion a una base, para que una
    vista previa no escriba en la base de produccion.
  - Antes de crear, se comprueba que quepa en la ResourceQuota del namespace y
    en el tope de vistas previas simultaneas del plan (3 por omision).
  - La API publica permite 60 peticiones por hora sin token: se consulta cada
    5 minutos por cliente con If-None-Match (un 304 no gasta cuota) y se espera
    si quedan pocas peticiones.

Todas las funciones reciben el modulo del watcher (w) para reutilizar su
clonado, su revision del arbol, su construccion (mismo analizador del
Dockerfile y mismo almacen aislado) y su registro de dominios.
"""

import os
import re
import copy
import json
import time
import shutil
import tempfile
import subprocess
import urllib.error
import urllib.request

PREVIAS = os.environ.get("PAAS_PREVIAS", "/opt/paas/previas")
REVISION_PREVIAS = int(os.environ.get("PAAS_REVISION_PREVIAS", "300"))    # cada 5 minutos
MAX_PREVIAS = int(os.environ.get("PAAS_MAX_PREVIAS", "3"))
MINIMO_RESTANTE = 10              # peticiones a la API que se dejan de margen
API_GITHUB = "https://api.github.com"
AGENTE = "paas-laboratorio-previas"

# Recursos de cada vista previa: lo justo para comprobar un cambio.
RECURSOS = {"requests": {"cpu": "50m", "memory": "64Mi"},
            "limits": {"cpu": "200m", "memory": "256Mi"}}
EXTRA_CUOTA = {"pods": 1, "services": 1,
               "requests.cpu": 0.05, "requests.memory": 64 * 2 ** 20,
               "limits.cpu": 0.2, "limits.memory": 256 * 2 ** 20}
RPM_PREVIA, CONEXIONES_PREVIA = 60, 5

# Variables que no se heredan: parecen de conexion a una base de datos.
VARIABLE_DE_BASE = re.compile(r"^(DB|DATABASE|POSTGRES|POSTGRESQL|MYSQL|MARIADB|MONGO|MONGODB|REDIS)(_|$)"
                              r"|^PG[A-Z]*$|(_DB|_DATABASE)(_|$)|DATABASE_URL$", re.I)
AUTOR = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\[bot\])?$")
EN_CURSO = ("pendiente", "construyendo", "desplegando")


# ------------------------------------------------------------ estado
def _ruta_estado(ns):
    return os.path.join(PREVIAS, ns + ".json")


def leer_estado(w, ns):
    e = w.leer_json(_ruta_estado(ns), 1024 * 1024)
    if not isinstance(e, dict):
        return None
    e.setdefault("previas", {})
    e.setdefault("descartadas", {})
    return e


def guardar_estado(w, ns, e):
    os.makedirs(PREVIAS, exist_ok=True)
    try:
        w.escribir_json_admin(_ruta_estado(ns), e, modo=0o644)
    except Exception as err:
        w.registrar("No se pudo guardar el estado de las vistas previas de %s: %s" % (ns, err))


def _activadas(w, carpeta):
    datos = w.leer_json(os.path.join(carpeta, "previas.json"), 4096)
    return isinstance(datos, dict) and datos.get("activas") is True


def _pedidos_de_eliminar(w, carpeta):
    """previas-eliminar.json lo escribe el panel; se lee una vez y se retira."""
    ruta = os.path.join(carpeta, "previas-eliminar.json")
    if not os.path.lexists(ruta):
        return []
    datos = w.leer_json(ruta, 4096)
    try:
        os.remove(ruta)
    except OSError:
        return []
    numeros = datos.get("numeros") if isinstance(datos, dict) else None
    return [n for n in (numeros or []) if isinstance(n, int) and not isinstance(n, bool) and 1 <= n <= 10 ** 6]


# ------------------------------------------------------------ GitHub
def consultar_github(slug, etag):
    """
    GET /repos/<slug>/pulls?state=open. Devuelve (codigo, lista|None, etag,
    restantes, reinicio). Un 304 trae lista None: nada cambio.
    """
    url = "%s/repos/%s/pulls?state=open&per_page=20" % (API_GITHUB, slug)
    cabeceras = {"Accept": "application/vnd.github+json", "User-Agent": AGENTE,
                 "X-GitHub-Api-Version": "2022-11-28"}
    if etag:
        cabeceras["If-None-Match"] = etag
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=cabeceras), timeout=10) as r:
            cuerpo = r.read(2 * 1024 * 1024)
            return (r.status, json.loads(cuerpo.decode("utf-8")), r.headers.get("ETag"),
                    r.headers.get("X-RateLimit-Remaining"), r.headers.get("X-RateLimit-Reset"))
    except urllib.error.HTTPError as err:
        return (err.code, None, err.headers.get("ETag") if err.headers else None,
                err.headers.get("X-RateLimit-Remaining") if err.headers else None,
                err.headers.get("X-RateLimit-Reset") if err.headers else None)


def _entero(x, defecto=None):
    try:
        return int(x)
    except (TypeError, ValueError):
        return defecto


def _limpiar_texto(t, tope):
    t = re.sub(r"[\x00-\x1f\x7f]", " ", str(t or "")).strip()
    return t[:tope]


def _pull_valido(w, pr, slug):
    """Lo que se guarda de un PR de la API. Todo lo que viene de GitHub se valida."""
    if not isinstance(pr, dict):
        return None
    numero = pr.get("number")
    if not isinstance(numero, int) or isinstance(numero, bool) or not 1 <= numero <= 10 ** 6:
        return None
    head = pr.get("head") if isinstance(pr.get("head"), dict) else {}
    repo = head.get("repo") if isinstance(head.get("repo"), dict) else {}
    autor = str((pr.get("user") or {}).get("login") or "") if isinstance(pr.get("user"), dict) else ""
    rama = str(head.get("ref") or "")
    sha = str(head.get("sha") or "")
    return {
        "numero": numero,
        "titulo": _limpiar_texto(pr.get("title"), 200) or "(sin titulo)",
        "autor": autor if AUTOR.match(autor) else "desconocido",
        "rama": rama if w.RAMA_GIT.match(rama) else "",
        "sha": sha if w.SHA_GIT.match(sha) else "",
        # Un PR es "propio" solo si su rama vive en el repositorio conectado.
        "fork": str(repo.get("full_name") or "").lower() != slug.lower(),
        # La URL la arma la plataforma con el repositorio conectado, no la API.
        "url_pr": "https://github.com/%s/pull/%d" % (slug, numero),
    }


def actualizar_pulls(w, e, slug):
    """Consulta GitHub si toca. Devuelve True si la lista se pudo usar."""
    ahora = time.time()
    if e.get("repositorio") != slug:
        e.update(repositorio=slug, etag=None, pulls=None, consultado=0)
    if ahora < float(e.get("esperar_hasta") or 0):
        return e.get("pulls") is not None
    if e.get("pulls") is not None and ahora - float(e.get("consultado") or 0) < REVISION_PREVIAS:
        return True
    try:
        codigo, lista, etag, restantes, reinicio = consultar_github(slug, e.get("etag"))
    except Exception as err:
        e["error_github"] = "GitHub no respondio: %s" % _limpiar_texto(err, 120)
        return e.get("pulls") is not None
    e["consultado"] = ahora
    restantes, reinicio = _entero(restantes), _entero(reinicio)
    if restantes is not None and restantes < MINIMO_RESTANTE:
        # Se deja de consultar hasta que GitHub renueve el cupo de la hora.
        e["esperar_hasta"] = reinicio if reinicio and reinicio > ahora else ahora + 900
        w.registrar("AVISO  vistas previas -> quedan %d consultas a GitHub; se espera" % restantes)
    if codigo == 304 and e.get("pulls") is not None:
        e.pop("error_github", None)
        return True
    if codigo != 200 or not isinstance(lista, list):
        e["error_github"] = ("GitHub limito las consultas; se reintentara mas tarde." if codigo in (403, 429)
                             else "No se pudieron leer los pull requests (codigo %s)." % codigo)
        return e.get("pulls") is not None
    e["etag"] = etag
    e["pulls"] = [p for p in (_pull_valido(w, x, slug) for x in lista[:20]) if p]
    e.pop("error_github", None)
    return True


# ------------------------------------------------------------ cuota
_UNIDADES = {"Ki": 2 ** 10, "Mi": 2 ** 20, "Gi": 2 ** 30, "Ti": 2 ** 40,
             "k": 10 ** 3, "M": 10 ** 6, "G": 10 ** 9, "m": 0.001}


def cantidad(x):
    m = re.fullmatch(r"([0-9.]+)([A-Za-z]{0,2})", str(x).strip())
    if not m or (m.group(2) and m.group(2) not in _UNIDADES):
        raise ValueError("cantidad no reconocida: %s" % x)
    return float(m.group(1)) * _UNIDADES.get(m.group(2), 1)


def _legible(recurso, valor):
    if "memory" in recurso:
        return "%.0f MiB" % (valor / 2 ** 20)
    if "cpu" in recurso:
        return "%.0f milinucleos" % (valor * 1000)
    return "%g" % valor


def falta_de_cuota(w, ns, pods_extra=1, servicios_extra=1):
    """None si cabe una vista previa mas en la ResourceQuota; si no, el motivo."""
    r = w._kubectl(["get", "resourcequota", "--namespace", ns, "--output", "json"], limite=30)
    if r is None or r.returncode != 0:
        return "No se pudo comprobar la cuota de su plan."
    try:
        items = json.loads(r.stdout or "{}").get("items") or []
    except ValueError:
        return "No se pudo comprobar la cuota de su plan."
    extra = dict(EXTRA_CUOTA, pods=pods_extra, services=servicios_extra)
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


# ------------------------------------------------------------ dominios de las vistas previas
def _reservar_host(w, host, ns, numero):
    reg = w.leer_registro_dominios()
    if reg.get(host, {}).get("inquilino") not in (None, ns):
        return False
    reg[host] = {"inquilino": ns, "desde": reg.get(host, {}).get("desde") or w.iso(), "previa": numero}
    try:
        w.escribir_json_admin(w.REGISTRO_DOMINIOS, {"hosts": reg})
    except Exception as err:
        w.registrar("No se pudo guardar el registro de dominios: %s" % err)
    return True


def _liberar_host(w, host, ns):
    reg = w.leer_registro_dominios()
    if reg.get(host, {}).get("inquilino") == ns:
        del reg[host]
        try:
            w.escribir_json_admin(w.REGISTRO_DOMINIOS, {"hosts": reg})
        except Exception as err:
            w.registrar("No se pudo guardar el registro de dominios: %s" % err)


# ------------------------------------------------------------ desplegar y eliminar
def nombres(w, conf, d, numero):
    app = "%s-pr-%d" % (w.etiqueta_dns(d["appName"]), numero)
    return {"app": app, "release": "%s-pr-%d" % (conf["release"], numero),
            "host": "%s.%s" % (app, w.DOMINIO_BASE)}


def values_de_previa(w, d, app, imagen, etiqueta):
    """La configuracion de produccion reducida a una copia de prueba."""
    p = copy.deepcopy(d)
    p["appName"] = app
    p["image"] = {"repository": imagen, "tag": etiqueta, "pullPolicy": "IfNotPresent"}
    p["replicaCount"] = 1
    p["autoscaling"] = {"enabled": False, "minReplicas": 1, "maxReplicas": 1,
                        "targetCPU": d["autoscaling"]["targetCPU"]}
    p["dominio"] = dict(d["dominio"], propio="", tls=False)
    p["rateLimit"] = {"enabled": True,
                      "peticionesPorMinuto": min(RPM_PREVIA, d["rateLimit"]["peticionesPorMinuto"]),
                      "conexionesSimultaneas": min(CONEXIONES_PREVIA, d["rateLimit"]["conexionesSimultaneas"])}
    p["env"] = [v for v in d["env"] if not VARIABLE_DE_BASE.search(v["name"])]
    # Igual que produccion: el puerto sale del EXPOSE del Dockerfile de la rama.
    expuesto = w.puerto_de_imagen("%s:%s" % (imagen, etiqueta)) if hasattr(w, "puerto_de_imagen") else None
    if expuesto:
        p["containerPort"] = expuesto
    return w.generar_values(p, bases=[], recursos=RECURSOS)


def _quitar_imagen(w, imagen):
    if not imagen:
        return
    try:
        subprocess.run([w.MINIKUBE, "image", "rm", imagen], capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        w.registrar("AVISO  no se pudo quitar la imagen %s de los nodos a tiempo" % imagen)


def desplegar_previa(w, cliente, conf, carpeta, conexion, d, pr, previa):
    """Clona la rama del PR, construye y despliega. Actualiza previa (dict)."""
    ns = conf["namespace"]
    n = nombres(w, conf, d, pr["numero"])

    def fallo(motivo, detalle=None):
        previa["motivo"] = motivo
        if detalle:
            previa["detalle"] = [str(x)[:200] for x in detalle[-8:]]
        return False

    if len(n["app"]) > 63:
        previa["estado"] = "error"
        return fallo("El nombre de la aplicacion es demasiado largo para el subdominio de la vista previa.")
    if not _reservar_host(w, n["host"], ns, pr["numero"]):
        previa["estado"] = "rechazada"
        return fallo("El subdominio %s ya pertenece a otro cliente." % n["host"])
    previa.update(subdominio=n["host"], url="http://%s" % n["host"], estado="construyendo",
                  motivo="", actualizado=w.iso())
    previa.pop("detalle", None)
    imagen = "paas/%s/%s" % (ns, n["app"])
    temporal = tempfile.mkdtemp(prefix="paas-previa-")
    try:
        contexto = os.path.join(temporal, "contexto")
        try:
            sha, mensaje = w.clonar_conexion(conexion, ns, pr["rama"], contexto)
            w.revisar_arbol(contexto)
        except ValueError as err:
            previa["estado"] = "error"
            return fallo("La rama fue rechazada: %s." % err)
        etiqueta = "git-" + sha[:12]
        previa.update(sha=sha, mensaje=_limpiar_texto(mensaje, 120))
        if not w.construir_desde_contexto(cliente, conf, contexto, "%s:%s" % (imagen, etiqueta), fallo):
            previa["estado"] = "error"
            return False
    finally:
        shutil.rmtree(temporal, ignore_errors=True)

    previa["estado"] = "desplegando"
    fd, values = tempfile.mkstemp(prefix="paas-previa-", suffix=".yaml")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(values_de_previa(w, d, n["app"], imagen, etiqueta))
        w.registrar("VISTA PREVIA  %s -> PR #%d (%s) en %s" % (cliente, pr["numero"], sha[:7], n["release"]))
        try:
            r = subprocess.run(["helm", "upgrade", "--install", n["release"], w.CHART, "--namespace", ns,
                                "--values", values, "--atomic", "--timeout", "5m"],
                               capture_output=True, text=True, timeout=360)
        except subprocess.TimeoutExpired:
            previa["estado"] = "error"
            return fallo("El despliegue de la vista previa excedio el tiempo limite.")
    finally:
        try:
            os.remove(values)
        except OSError:
            pass
    if r.returncode != 0:
        previa["estado"] = "error"
        detalle = (r.stderr or r.stdout).strip().splitlines()
        texto = " ".join(detalle).lower()
        if "timed out" in texto or "deadline" in texto:
            return fallo("La vista previa no paso la comprobacion de salud a tiempo.", detalle)
        return fallo("Helm no pudo desplegar la vista previa.", detalle)
    anterior = previa.get("imagen")
    previa.update(estado="activa", imagen="%s:%s" % (imagen, etiqueta), release=n["release"],
                  app=n["app"], desplegada=True, actualizado=w.iso())
    if anterior and anterior != previa["imagen"]:
        _quitar_imagen(w, anterior)
    return True


def eliminar_previa(w, conf, previa):
    """helm uninstall, comprobar que no quede nada, liberar dominio e imagen. True si termino."""
    ns = conf["namespace"]
    release, app = previa.get("release"), previa.get("app")
    if release:
        try:
            r = subprocess.run(["helm", "uninstall", release, "--namespace", ns, "--wait", "--timeout", "2m"],
                               capture_output=True, text=True, timeout=180)
        except subprocess.TimeoutExpired:
            r = None
        if r is None or (r.returncode != 0 and "not found" not in (r.stderr or "").lower()):
            previa["motivo"] = "No se pudo desinstalar el release; se reintentara."
            return False
    if app:
        quedan = w._kubectl(["get", "deployment,service,ingress", "--namespace", ns,
                             "--selector", "app=" + app, "--output", "name"], limite=30)
        if quedan is None or quedan.returncode != 0 or quedan.stdout.strip():
            previa["motivo"] = "Quedan recursos por borrar; se reintentara."
            return False
    if previa.get("subdominio"):
        _liberar_host(w, previa["subdominio"], ns)
    _quitar_imagen(w, previa.get("imagen"))
    w.registrar("OK  vista previa %s eliminada" % (release or app or "?"))
    return True


# ------------------------------------------------------------ ciclo
def atender(w, cliente, conf):
    """Una vuelta para un cliente. No hace nada (ni escribe) si nunca uso vistas previas."""
    ns = conf["namespace"]
    carpeta = os.path.join(w.RAIZ, cliente)
    e = leer_estado(w, ns)
    activas = _activadas(w, carpeta)
    pedidos = _pedidos_de_eliminar(w, carpeta)
    if e is None:
        if not activas:
            return
        e = {"previas": {}, "descartadas": {}}
    maximo = w.PLANES.get(cliente, {}).get("maxPrevias", MAX_PREVIAS)
    e.update(activas=activas, maximo=maximo)
    previas = e["previas"]

    for numero in pedidos:
        p = previas.get(str(numero))
        if p and p.get("estado") not in ("eliminando", "descartada"):
            e["descartadas"][str(numero)] = p.get("pr_sha") or p.get("sha") or ""
            p.update(estado="eliminando", descartar=True, motivo="", actualizado=w.iso())

    conexion = None
    abiertos = None
    if activas:
        try:
            conexion = w.leer_conexion(carpeta)
        except ValueError as err:
            e["error_conexion"] = str(err)
        else:
            e.pop("error_conexion", None)
        if conexion is not None and conexion.get("privado"):
            # La API publica no lista los pull requests de un repositorio privado
            # sin un token, y la plataforma no guarda tokens de GitHub.
            e["error_conexion"] = ("Las vistas previas no están disponibles para repositorios privados: "
                                   "la API pública de GitHub no lista sus pull requests sin un token.")
            conexion = None
        if conexion is not None:
            slug = conexion["url"][len("https://github.com/"):]
            if actualizar_pulls(w, e, slug):
                abiertos = {p["numero"]: p for p in e.get("pulls") or []}
    # Sin interruptor o sin repositorio, todas se eliminan.
    if not activas or conexion is None:
        for p in previas.values():
            if p.get("estado") != "eliminando":
                p.update(estado="eliminando", motivo="", actualizado=w.iso())
        e["descartadas"] = {}
    elif abiertos is not None:
        for clave in list(previas):
            if int(clave) not in abiertos and previas[clave].get("estado") != "eliminando":
                previas[clave].update(estado="eliminando", cerrado=True, motivo="", actualizado=w.iso())
        for clave in list(e["descartadas"]):
            if int(clave) not in abiertos:
                del e["descartadas"][clave]

    # Eliminaciones pendientes (reintentan hasta que no quede nada).
    for clave in list(previas):
        p = previas[clave]
        if p.get("estado") != "eliminando":
            continue
        if eliminar_previa(w, conf, p):
            if p.get("descartar") and abiertos is not None and int(clave) in abiertos and activas:
                previas[clave] = {k: p[k] for k in ("numero", "titulo", "rama", "autor", "sha", "pr_sha",
                                                    "url_pr") if k in p}
                previas[clave].update(estado="descartada", actualizado=w.iso(),
                                      motivo="Eliminada a mano: vuelve con el proximo commit de la rama.")
            else:
                del previas[clave]

    if activas and conexion is not None and abiertos is not None:
        _reconciliar(w, cliente, conf, carpeta, conexion, e, abiertos)
    guardar_estado(w, ns, e)


def _reconciliar(w, cliente, conf, carpeta, conexion, e, abiertos):
    ns = conf["namespace"]
    previas, descartadas = e["previas"], e["descartadas"]
    # Las que ocupan (o van a ocupar) recursos, sin contar la que se esta decidiendo.
    vivas = lambda propia: sum(1 for k, p in previas.items() if k != propia
                               and (p.get("desplegada") or p.get("estado") in ("construyendo", "desplegando")))
    construidas = 0
    for numero, pr in sorted(abiertos.items()):
        clave = str(numero)
        p = previas.get(clave) or {}
        if p.get("estado") == "eliminando":
            continue
        base = {k: pr[k] for k in ("numero", "titulo", "rama", "autor", "url_pr")}
        if pr["fork"]:
            previas[clave] = dict(base, estado="fork", sha=pr["sha"], pr_sha=pr["sha"], actualizado=w.iso(),
                                  motivo="PR desde un fork: no se despliega.")
            continue
        if not pr["rama"] or not pr["sha"]:
            previas[clave] = dict(base, estado="error", sha=pr["sha"], actualizado=w.iso(),
                                  motivo="La rama o el commit del PR no tienen un formato valido.")
            continue
        if clave in descartadas:
            if descartadas[clave] == pr["sha"]:
                p.update(base)
                previas[clave] = p
                continue
            del descartadas[clave]           # commit nuevo: vuelve
        p.update(base)
        previas[clave] = p
        # Se decide por el commit que anuncia GitHub (pr_sha), no por el que se
        # clono: si la rama avanzo entre medio, no se reconstruye en cada vuelta.
        if p.get("pr_sha") == pr["sha"] and p.get("estado") in ("activa", "error"):
            continue
        if (p.get("pr_sha") == pr["sha"] and p.get("estado") == "rechazada"
                and time.time() - float(p.get("intento") or 0) < REVISION_PREVIAS):
            continue
        if construidas:
            if p.get("estado") != "activa":
                p["estado"] = "pendiente"
            continue
        p["pr_sha"] = pr["sha"]
        # Tope del plan y cuota del namespace, antes de crear nada.
        nueva = not p.get("desplegada")
        if nueva and vivas(clave) >= e["maximo"]:
            p.update(estado="rechazada", intento=time.time(), actualizado=w.iso(),
                     motivo="Se alcanzo el tope de %d vistas previas simultaneas de su plan." % e["maximo"])
            continue
        motivo = falta_de_cuota(w, ns, pods_extra=1, servicios_extra=1 if nueva else 0)
        if motivo:
            p.update(estado="rechazada", motivo=motivo, intento=time.time(), actualizado=w.iso())
            continue
        try:
            texto = w.leer_regular(os.path.join(carpeta, "values.yaml"), 64 * 1024).decode("utf-8")
        except (ValueError, UnicodeDecodeError) as err:
            p.update(estado="error", motivo="No se pudo leer la configuracion: %s" % err, actualizado=w.iso())
            continue
        d, errores = w.interpretar_values(texto)
        fallas = errores or w.validar_contra_plan(cliente, d)
        if fallas:
            p.update(estado="error", motivo="La configuracion de produccion no es valida.",
                     detalle=[str(x)[:200] for x in fallas[:8]], actualizado=w.iso())
            continue
        construidas += 1
        p["estado"] = "construyendo"
        guardar_estado(w, ns, e)              # el panel ve "Construyendo" mientras tanto
        desplegar_previa(w, cliente, conf, carpeta, conexion, d, pr, p)
        p["actualizado"] = w.iso()
