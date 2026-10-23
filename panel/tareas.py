#!/usr/bin/env python3
"""
Tareas programadas del PaaS.

Dos usos del mismo archivo:

- Como servicio (paas-tareas.timer, cada minuto, usuario paas-admin): lee el
  tareas.json que el panel deja en la carpeta de cada cliente, genera un
  CronJob por tarea en el namespace de ese cliente, borra los que sobran,
  atiende "ejecutar ahora" y guarda el estado y la salida de la ultima
  ejecucion en la zona del administrador (/opt/paas/tareas/<ns>/).

- Como biblioteca del panel (consola_tareas.py): el analizador de cron, la
  proxima ejecucion, la descripcion en espanol y la validacion de una tarea.
  Esa parte no importa el watcher ni toca el cluster.

El namespace sale siempre de CLIENTES segun la carpeta del cliente, nunca de
lo que escribe el panel: una tarea no puede crearse en otro inquilino.

Uso:  python3 tareas.py          (una pasada de reconciliacion)
"""

import os
import re
import sys
import json
import time
import calendar
import datetime
import subprocess

RAIZ = os.environ.get("PAAS_CLIENTES", "/opt/paas/clientes")
TAREAS = os.environ.get("PAAS_TAREAS", "/opt/paas/tareas")
KUBECTL = os.environ.get("PAAS_KUBECTL", "kubectl")
# Zona horaria explicita del CronJob (spec.timeZone, Kubernetes 1.27 o mayor).
# El Salvador no tiene horario de verano: si la base de zonas no esta, UTC-6.
ZONA = os.environ.get("PAAS_ZONA_TAREAS", "America/El_Salvador")

NOMBRE_TAREA = re.compile(r"^[a-z][a-z0-9-]{1,30}[a-z0-9]$")
SEGURO_REPO = re.compile(r"^[a-z0-9]([a-z0-9._/\-]{0,126})$")
SEGURO_TAG = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]{0,127}$")
MAX_COMANDO = 1000
INTERVALO_MINIMO = 5                 # minutos entre ejecuciones
MAX_TAREAS = 3                       # por omision, si el plan no dice otra cosa
MAX_SIMULTANEAS = 1
MAX_SALIDA = 64 * 1024
# Lo que pide cada ejecucion: lo minimo para un script, y lo que se descuenta
# de la cuota del namespace antes de crear o lanzar una tarea.
RECURSOS = {"requests": {"cpu": "50m", "memory": "64Mi"},
            "limits": {"cpu": "250m", "memory": "256Mi"}}
PLAZO_EJECUCION = 900                # 15 minutos por ejecucion


def zona():
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(ZONA)
    except Exception:
        return datetime.timezone(datetime.timedelta(hours=-6), "UTC-6")


# ============================================================ cron
NOMBRES_MES = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]
NOMBRES_DIA = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"]
CAMPOS = [("minuto", 0, 59, None), ("hora", 0, 23, None), ("día del mes", 1, 31, None),
          ("mes", 1, 12, NOMBRES_MES), ("día de la semana", 0, 7, NOMBRES_DIA)]
ARTICULO = {"minuto": "el minuto", "hora": "la hora", "día del mes": "el día del mes", "mes": "el mes",
            "día de la semana": "el día de la semana"}
MACROS = {"@hourly": "0 * * * *", "@daily": "0 0 * * *", "@midnight": "0 0 * * *",
          "@weekly": "0 0 * * 0", "@monthly": "0 0 1 * *", "@yearly": "0 0 1 1 *",
          "@annually": "0 0 1 1 *"}
MESES = ["enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto",
         "septiembre", "octubre", "noviembre", "diciembre"]
DIAS = ["domingo", "lunes", "martes", "miércoles", "jueves", "viernes", "sábado"]


class CronInvalido(ValueError):
    pass


def _valor(texto, campo, minimo, maximo, nombres):
    t = texto.lower()
    if nombres and t in nombres:
        return nombres.index(t) + (1 if campo == "mes" else 0)
    if not re.fullmatch(r"[0-9]{1,2}", t):
        raise CronInvalido("'%s' no es un valor válido para %s" % (texto[:12], ARTICULO[campo]))
    v = int(t)
    if not minimo <= v <= maximo:
        raise CronInvalido("%s debe estar entre %d y %d (tiene %d)" % (ARTICULO[campo], minimo, maximo, v))
    return v


def _campo(texto, campo, minimo, maximo, nombres):
    """Devuelve (valores, es_asterisco)."""
    if not texto or len(texto) > 60:
        raise CronInvalido("%s está vacío o es demasiado largo" % ARTICULO[campo])
    valores = set()
    for parte in texto.split(","):
        rango, _, paso = parte.partition("/")
        if paso:
            if not re.fullmatch(r"[0-9]{1,2}", paso) or int(paso) == 0:
                raise CronInvalido("el paso '/%s' de %s no es válido" % (paso[:6], ARTICULO[campo]))
            paso = int(paso)
        else:
            paso = 1
        if rango == "*":
            a, b = minimo, maximo
        elif "-" in rango:
            x, _, y = rango.partition("-")
            a, b = _valor(x, campo, minimo, maximo, nombres), _valor(y, campo, minimo, maximo, nombres)
            if a > b:
                raise CronInvalido("el rango %s de %s está al revés" % (rango[:12], ARTICULO[campo]))
        else:
            a = _valor(rango, campo, minimo, maximo, nombres)
            b = maximo if "/" in parte else a
        valores.update(range(a, b + 1, paso))
    if campo == "día de la semana" and 7 in valores:
        valores.discard(7)
        valores.add(0)
    return sorted(valores), texto == "*"


def analizar_cron(expresion):
    """Devuelve un dict con los conjuntos de cada campo o lanza CronInvalido."""
    e = " ".join(str(expresion or "").split())
    e = MACROS.get(e.lower(), e)
    partes = e.split(" ")
    if len(partes) != 5:
        raise CronInvalido("la expresión debe tener 5 campos: minuto, hora, día del mes, mes y día de la semana")
    r = {"expresion": e}
    for texto, (campo, minimo, maximo, nombres) in zip(partes, CAMPOS):
        r[campo] = _campo(texto, campo, minimo, maximo, nombres)
    return r


def _coincide_dia(c, fecha):
    dom, dom_todo = c["día del mes"]
    dow, dow_todo = c["día de la semana"]
    en_dom = fecha.day in dom
    en_dow = (fecha.isoweekday() % 7) in dow
    if dom_todo or dow_todo:
        return en_dom and en_dow
    return en_dom or en_dow                # como cron: si se restringen los dos, basta uno


def siguientes(expresion, desde=None, cantidad=1, limite_dias=366 * 4):
    """Las proximas ejecuciones (datetime con zona) a partir de 'desde'."""
    c = analizar_cron(expresion) if isinstance(expresion, str) else expresion
    z = zona()
    t = (desde or datetime.datetime.now(z)).astimezone(z).replace(second=0, microsecond=0)
    t += datetime.timedelta(minutes=1)
    resultado = []
    dia = t.date()
    fin = dia + datetime.timedelta(days=limite_dias)
    minutos, horas = c["minuto"][0], c["hora"][0]
    while dia <= fin and len(resultado) < cantidad:
        if dia.month in c["mes"][0] and _coincide_dia(c, dia):
            for h in horas:
                for m in minutos:
                    momento = datetime.datetime(dia.year, dia.month, dia.day, h, m, tzinfo=z)
                    if momento >= t:
                        resultado.append(momento)
                        if len(resultado) >= cantidad:
                            return resultado
        dia += datetime.timedelta(days=1)
    return resultado


def intervalo_minimo(expresion, desde=None):
    """Minutos minimos entre dos ejecuciones seguidas (sobre las proximas 300)."""
    corridas = siguientes(expresion, desde, cantidad=300)
    if len(corridas) < 2:
        return None
    return min((b - a).total_seconds() / 60 for a, b in zip(corridas, corridas[1:]))


def _lista(nombres):
    nombres = list(nombres)
    return nombres[0] if len(nombres) == 1 else "%s y %s" % (", ".join(nombres[:-1]), nombres[-1])


def _paso(valores, minimo, maximo):
    """Si los valores son minimo, minimo+n, ... hasta el maximo, devuelve n."""
    if len(valores) < 2 or valores[0] != minimo:
        return None
    n = valores[1] - valores[0]
    return n if valores == list(range(minimo, maximo + 1, n)) and n > 1 else None


def _seguidos(valores):
    return len(valores) > 2 and valores == list(range(valores[0], valores[-1] + 1))


def describir(expresion):
    """La expresion en espanol natural, por ejemplo 'todos los días a las 03:00'."""
    c = analizar_cron(expresion)
    minutos, m_todo = c["minuto"]
    horas, h_todo = c["hora"]
    dom, dom_todo = c["día del mes"]
    meses, mes_todo = c["mes"]
    dow, dow_todo = c["día de la semana"]

    # ---- cuando, dentro del dia
    frecuencia = None
    if not h_todo and len(minutos) * len(horas) <= 6:
        frecuencia = None                  # pocas horas fijas: se listan abajo
    elif m_todo and h_todo:
        frecuencia = "cada minuto"
    elif _paso(minutos, 0, 59) and h_todo:
        frecuencia = "cada %d minutos" % _paso(minutos, 0, 59)
    elif len(minutos) == 1 and h_todo:
        frecuencia = "cada hora, en el minuto %d" % minutos[0]
    elif len(minutos) == 1 and _paso(horas, 0, 23) and len(horas) > 6:
        frecuencia = "cada %d horas, en el minuto %d" % (_paso(horas, 0, 23), minutos[0])
    elif h_todo:
        frecuencia = "cada hora, en los minutos %s" % _lista(str(m) for m in minutos)
    horario = None
    if frecuencia is None:
        if len(minutos) * len(horas) <= 6:
            horario = "a las %s" % _lista("%02d:%02d" % (h, m) for h in horas for m in minutos)
        elif _seguidos(horas) and _paso(minutos, 0, 59):
            frecuencia = "cada %d minutos, de %02d:00 a %02d:59" % (_paso(minutos, 0, 59), horas[0], horas[-1])
        else:
            frecuencia = "en los minutos %s de las horas %s" % (
                _lista(str(m) for m in minutos), _lista(str(h) for h in horas))

    # ---- que dias
    if dom_todo and dow_todo:
        dias = "todos los días"
    elif not dow_todo and dom_todo:
        if dow == [1, 2, 3, 4, 5]:
            dias = "de lunes a viernes"
        elif dow == [0, 6]:
            dias = "los fines de semana"
        elif _seguidos(dow):
            dias = "de %s a %s" % (DIAS[dow[0]], DIAS[dow[-1]])
        else:
            dias = "los " + _lista(DIAS[d] + ("s" if not DIAS[d].endswith("s") else "") for d in dow)
    elif dow_todo:
        dias = ("el día %d de cada mes" % dom[0] if len(dom) == 1
                else "los días %s de cada mes" % _lista(str(d) for d in dom))
    else:
        dias = "los días %s de cada mes y los %s" % (
            _lista(str(d) for d in dom), _lista(DIAS[d] for d in dow))
    if not mes_todo:
        nombres = [MESES[m - 1] for m in meses]
        if _seguidos(meses):
            mes = "de %s a %s" % (nombres[0], nombres[-1])
        else:
            mes = "en " + _lista(nombres)
        de_mes = "de " + nombres[0] if len(nombres) == 1 else (mes if mes.startswith("de ") else "de " + _lista(nombres))
        if dias.endswith(" de cada mes"):
            dias = dias[:-len(" de cada mes")] + " " + de_mes
        elif dias == "todos los días":
            dias = "todos los días " + de_mes
        else:
            dias += ", " + mes

    if horario:
        return "%s %s" % (dias, horario)
    if dias == "todos los días":
        return frecuencia
    if dias.startswith("todos los días "):
        return "%s, %s" % (frecuencia, mes)
    return "%s, %s" % (frecuencia, dias)


# ============================================================ validacion de una tarea
def validar_imagen(imagen, namespace):
    """Una imagen escrita por el cliente: 'repo:tag' o 'repo' (latest)."""
    repo, _, tag = str(imagen or "").strip().rpartition(":")
    if not repo or "/" in tag:
        repo, tag = str(imagen or "").strip(), "latest"
    if not SEGURO_REPO.match(repo) or not SEGURO_TAG.match(tag):
        return None, "La imagen no es válida. Ejemplo: python:3.12-slim"
    r = repo.lower()
    for registro in ("docker.io/", "index.docker.io/", "registry-1.docker.io/"):
        if r.startswith(registro):
            r = r[len(registro):]
            break
    if (r == "paas" or r.startswith("paas/")) and not r.startswith("paas/%s/" % namespace):
        return None, "La imagen %s pertenece a otro cliente de la plataforma." % repo
    return "%s:%s" % (repo, tag), None


def validar_tarea(t, namespace, ahora=None):
    """Devuelve (tarea normalizada, lista de errores)."""
    errores = []
    if not isinstance(t, dict):
        return None, ["La tarea no es válida."]
    nombre = str(t.get("nombre", "")).strip()
    if not NOMBRE_TAREA.match(nombre):
        errores.append("El nombre debe tener de 3 a 32 caracteres: minúsculas, números y guion, "
                       "empezando por letra.")
    cron = " ".join(str(t.get("cron", "")).split())
    try:
        analizar_cron(cron)
        minimo = intervalo_minimo(cron, ahora)
        if minimo is not None and minimo < INTERVALO_MINIMO:
            errores.append("La tarea correría cada %d minuto(s); el mínimo es cada %d minutos."
                           % (minimo, INTERVALO_MINIMO))
        elif not siguientes(cron, ahora):
            errores.append("La expresión cron nunca se cumple (por ejemplo, 31 de febrero).")
    except CronInvalido as err:
        errores.append("La expresión cron no es válida: %s." % err)
    comando = str(t.get("comando", ""))
    if not comando.strip():
        errores.append("Indique el comando que se ejecutará.")
    elif len(comando) > MAX_COMANDO or "\x00" in comando:
        errores.append("El comando admite hasta %d caracteres." % MAX_COMANDO)
    propia = t.get("imagen_propia", True) is not False
    imagen = ""
    if not propia:
        imagen, error = validar_imagen(t.get("imagen", ""), namespace)
        if error:
            errores.append(error)
    if errores:
        return None, errores
    return {"nombre": nombre, "cron": cron, "comando": comando.strip(),
            "imagen_propia": propia, "imagen": imagen or ""}, []


# ============================================================ cantidades de Kubernetes
_SUFIJOS = {"Ki": 2 ** 10, "Mi": 2 ** 20, "Gi": 2 ** 30, "Ti": 2 ** 40,
            "k": 10 ** 3, "M": 10 ** 6, "G": 10 ** 9, "T": 10 ** 12, "m": 10 ** -3, "": 1}


def cantidad(texto):
    m = re.fullmatch(r"\s*([0-9.]+)\s*(Ki|Mi|Gi|Ti|k|M|G|T|m)?\s*", str(texto))
    if not m:
        raise ValueError("cantidad no reconocida: %r" % texto)
    return float(m.group(1)) * _SUFIJOS[m.group(2) or ""]


def falta_cuota(cuotas, pods=1):
    """
    Con la salida de `kubectl get resourcequota -o json`, devuelve el motivo
    por el que no cabe una ejecucion mas, o None si cabe.
    """
    pide = {"pods": pods,
            "requests.cpu": cantidad(RECURSOS["requests"]["cpu"]),
            "requests.memory": cantidad(RECURSOS["requests"]["memory"]),
            "limits.cpu": cantidad(RECURSOS["limits"]["cpu"]),
            "limits.memory": cantidad(RECURSOS["limits"]["memory"])}
    pide["cpu"], pide["memory"] = pide["requests.cpu"], pide["requests.memory"]
    for q in (cuotas or {}).get("items") or []:
        estado = q.get("status") or {}
        hard, used = estado.get("hard") or {}, estado.get("used") or {}
        for recurso, necesita in pide.items():
            if recurso not in hard:
                continue
            try:
                libre = cantidad(hard[recurso]) - cantidad(used.get(recurso, "0"))
            except ValueError:
                continue
            if necesita > libre + 1e-9:
                return ("No cabe en la cuota de su plan: %s ya usa %s de %s."
                        % (recurso, used.get(recurso, "0"), hard[recurso]))
    return None


# ============================================================ servicio (paas-admin)
_watcher = None


def watcher():
    """El watcher se importa solo en el servicio: el panel no lo tiene instalado."""
    global _watcher
    if _watcher is None:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import watcher as w
        _watcher = w
    return _watcher


def _kubectl(args, entrada=None, limite=60):
    try:
        return subprocess.run([KUBECTL] + args, input=entrada, capture_output=True, text=True,
                              timeout=limite)
    except subprocess.TimeoutExpired:
        return None


def registrar(mensaje):
    print("[%s] %s" % (datetime.datetime.now().strftime("%d/%m/%Y %H:%M:%S"), mensaje), flush=True)


def carpeta_estado(ns):
    return os.path.join(TAREAS, ns)


def leer_deseadas(carpeta, ns):
    """tareas.json del cliente, validado entero. Devuelve (tareas, errores)."""
    w = watcher()
    ruta = os.path.join(carpeta, "tareas.json")
    if not os.path.lexists(ruta):
        return [], []
    try:
        datos = json.loads(w.leer_regular(ruta, 128 * 1024).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as err:
        return None, ["tareas.json no es válido: %s" % err]
    lista = datos.get("tareas") if isinstance(datos, dict) else None
    if not isinstance(lista, list):
        return None, ["tareas.json no tiene la lista de tareas"]
    tareas, errores, vistos = [], [], set()
    for t in lista[:20]:
        limpia, err = validar_tarea(t, ns)
        if err:
            errores.append("%s: %s" % (str((t or {}).get("nombre", "?"))[:32] if isinstance(t, dict) else "?",
                                       "; ".join(err)))
            continue
        if limpia["nombre"] in vistos:
            continue
        vistos.add(limpia["nombre"])
        tareas.append(limpia)
    return tareas, errores


def imagen_de_la_app(cliente, conf, carpeta):
    """La imagen que la aplicacion tiene desplegada: el ultimo despliegue correcto."""
    w = watcher()
    ns = conf["namespace"]
    for x in w.leer_historial(carpeta):
        if x.get("estado") == "ok" and x.get("imagen") and x.get("tipo") != "reversion":
            imagen = str(x["imagen"])
            repo = imagen.rpartition(":")[0] or imagen
            if SEGURO_REPO.match(repo) and not w.imagen_de_otro_inquilino(repo, ns):
                return imagen
    r = _kubectl(["get", "deployment", "--namespace", ns, "--selector", "gestionado-por=paas",
                  "--output", "jsonpath={.items[0].spec.template.spec.containers[0].image}"])
    imagen = (r.stdout or "").strip() if r is not None and r.returncode == 0 else ""
    repo = imagen.rpartition(":")[0] or imagen
    if imagen and SEGURO_REPO.match(repo) and not w.imagen_de_otro_inquilino(repo, ns):
        return imagen
    return None


def entorno_de_la_app(carpeta, ns):
    """Las mismas variables que recibe la aplicacion: env del cliente y secretKeyRef de sus bases."""
    w = watcher()
    try:
        texto = w.leer_regular(os.path.join(carpeta, "values.yaml"), 64 * 1024).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    d, errores = w.interpretar_values(texto)
    if errores:
        return None
    env = [{"name": v["name"], "value": v["value"]} for v in d["env"]]
    for base in w.bases_inyectadas(ns):
        for clave in w.CLAVES_BASE:
            env.append({"name": "%s_%s" % (base["prefijo"], clave),
                        "valueFrom": {"secretKeyRef": {"name": base["secreto"], "key": clave}}})
    return env


def manifiesto_cronjob(ns, tarea, imagen, env):
    nombre = "tarea-" + tarea["nombre"]
    etiquetas = {"gestionado-por": "paas", "paas-tarea": tarea["nombre"]}
    # Sin la etiqueta "app": el Service de la aplicacion selecciona por app y
    # no debe mandarle trafico a una tarea.
    return {
        "apiVersion": "batch/v1", "kind": "CronJob",
        "metadata": {"name": nombre, "namespace": ns, "labels": etiquetas},
        "spec": {
            "schedule": tarea["cron"],
            "timeZone": ZONA,
            "concurrencyPolicy": "Forbid",
            "startingDeadlineSeconds": 300,
            "successfulJobsHistoryLimit": 3,
            "failedJobsHistoryLimit": 3,
            "jobTemplate": {
                "metadata": {"labels": etiquetas},
                "spec": {
                    "backoffLimit": 0,
                    "activeDeadlineSeconds": PLAZO_EJECUCION,
                    "ttlSecondsAfterFinished": 86400,
                    "template": {
                        "metadata": {"labels": etiquetas},
                        "spec": {
                            "restartPolicy": "Never",
                            "automountServiceAccountToken": False,
                            "containers": [{
                                "name": "tarea",
                                "image": imagen,
                                "imagePullPolicy": "IfNotPresent",
                                "command": ["/bin/sh", "-c", tarea["comando"]],
                                "env": env,
                                "resources": RECURSOS,
                            }],
                        },
                    },
                },
            },
        },
    }


def _json(r):
    try:
        return json.loads(r.stdout) if r is not None and r.returncode == 0 else None
    except ValueError:
        return None


def _jobs(ns):
    datos = _json(_kubectl(["get", "jobs", "--namespace", ns, "--selector", "gestionado-por=paas,paas-tarea",
                            "--output", "json"]))
    return [j for j in (datos or {}).get("items") or [] if isinstance(j, dict)]


def _iso(texto):
    try:
        return datetime.datetime.strptime(texto, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except (TypeError, ValueError):
        return None


def resumen_job(job):
    meta, estado = job.get("metadata") or {}, job.get("status") or {}
    inicio = _iso(estado.get("startTime") or meta.get("creationTimestamp"))
    fin = _iso(estado.get("completionTime"))
    if not fin:
        for cond in estado.get("conditions") or []:
            if cond.get("type") in ("Complete", "Failed") and cond.get("status") == "True":
                fin = _iso(cond.get("lastTransitionTime"))
    if estado.get("succeeded"):
        resultado = "ok"
    elif estado.get("failed"):
        resultado = "fallo"
    elif estado.get("active"):
        resultado = "en_curso"
    else:
        resultado = "pendiente"
    return {"job": meta.get("name", ""), "resultado": resultado,
            "inicio": inicio.isoformat() if inicio else "", "fin": fin.isoformat() if fin else "",
            "duracion": int((fin - inicio).total_seconds()) if inicio and fin else None,
            "manual": "-manual-" in meta.get("name", "")}


def _activos(jobs):
    return [j for j in jobs if (j.get("status") or {}).get("active")]


def _escribir_salida(ns, nombre, texto):
    carpeta = os.path.join(carpeta_estado(ns), "salidas")
    os.makedirs(carpeta, exist_ok=True)
    texto = texto[-MAX_SALIDA:]
    ruta = os.path.join(carpeta, nombre + ".log")
    tmp = ruta + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(texto)
    try:
        os.chmod(tmp, 0o640)
    except OSError:
        pass
    os.replace(tmp, ruta)


def _guardar_estado(ns, estado):
    w = watcher()
    carpeta = carpeta_estado(ns)
    if not os.path.isdir(carpeta):
        os.makedirs(carpeta, exist_ok=True)
        try:
            os.chmod(carpeta, 0o2750)     # grupo paas-cliente por setgid: solo el panel lee
        except OSError:
            pass
    w.escribir_json_admin(os.path.join(carpeta, "estado.json"), estado, modo=0o640)


def leer_estado(ns):
    try:
        with open(os.path.join(carpeta_estado(ns), "estado.json"), encoding="utf-8") as fh:
            datos = json.load(fh)
        return datos if isinstance(datos, dict) else {}
    except (OSError, ValueError):
        return {}


def reconciliar(cliente, conf, ahora=None):
    """Una pasada para un cliente. Devuelve el estado que deja para el panel."""
    w = watcher()
    ns = conf["namespace"]
    carpeta = os.path.join(RAIZ, cliente)
    plan = w.PLANES.get(cliente, {})
    tope = int(plan.get("maxTareas", MAX_TAREAS))
    tope_simultaneas = int(plan.get("maxTareasSimultaneas", MAX_SIMULTANEAS))
    anterior = leer_estado(ns)
    estado = {"actualizado": datetime.datetime.now(zona()).isoformat(timespec="seconds"),
              "zona": ZONA, "tope": tope, "tope_simultaneas": tope_simultaneas, "tareas": {},
              "errores": [], "manual": anterior.get("manual") or {}}

    deseadas, errores = leer_deseadas(carpeta, ns)
    if deseadas is None:
        # Un archivo roto no borra nada: se deja todo como estaba.
        estado["errores"] = errores
        estado["tareas"] = anterior.get("tareas") or {}
        _guardar_estado(ns, estado)
        return estado
    estado["errores"] = errores

    cuotas = _json(_kubectl(["get", "resourcequota", "--namespace", ns, "--output", "json"]))
    jobs = _jobs(ns)
    existentes = _json(_kubectl(["get", "cronjobs", "--namespace", ns, "--selector",
                                 "gestionado-por=paas,paas-tarea", "--output", "json"]))
    existentes = {((c.get("metadata") or {}).get("labels") or {}).get("paas-tarea")
                  for c in (existentes or {}).get("items") or []} - {None}

    imagen_app = None
    env = entorno_de_la_app(carpeta, ns)
    aplicadas = set()
    for i, t in enumerate(deseadas):
        info = {"cron": t["cron"], "descripcion": describir(t["cron"]), "comando": t["comando"],
                "imagen_propia": t["imagen_propia"], "imagen": t["imagen"], "estado": "activa", "motivo": ""}
        proxima = siguientes(t["cron"], ahora)
        info["proxima"] = proxima[0].isoformat() if proxima else ""
        if i >= tope:
            info.update(estado="rechazada", motivo="Su plan admite %d tareas programadas." % tope)
        elif env is None:
            info.update(estado="error", motivo="La configuración de la aplicación no es válida; "
                                               "corríjala antes de crear tareas.")
        else:
            imagen = t["imagen"]
            if t["imagen_propia"]:
                imagen_app = imagen_app or imagen_de_la_app(cliente, conf, carpeta)
                imagen = imagen_app
            falta = None if t["nombre"] in existentes else falta_cuota(cuotas)
            if not imagen:
                info.update(estado="error", motivo="Todavía no hay una imagen desplegada de su aplicación.")
            elif falta:
                info.update(estado="rechazada", motivo=falta)
            else:
                info["imagen_usada"] = imagen
                manifiesto = json.dumps(manifiesto_cronjob(ns, t, imagen, env))
                r = _kubectl(["apply", "--namespace", ns, "-f", "-"], entrada=manifiesto)
                if r is None or r.returncode != 0:
                    info.update(estado="error", motivo="Kubernetes no aceptó la tarea.")
                    registrar("ERROR  %s -> tarea %s: %s" % (cliente, t["nombre"],
                                                              ((r.stderr if r else "") or "")[:160]))
                else:
                    aplicadas.add(t["nombre"])
        propios = sorted((j for j in jobs if ((j.get("metadata") or {}).get("labels") or {})
                          .get("paas-tarea") == t["nombre"]),
                         key=lambda j: (j.get("metadata") or {}).get("creationTimestamp") or "")
        if propios:
            ultima = resumen_job(propios[-1])
            previa = ((anterior.get("tareas") or {}).get(t["nombre"]) or {}).get("ultima") or {}
            if ultima["resultado"] in ("ok", "fallo", "en_curso") and (
                    previa.get("job") != ultima["job"] or previa.get("resultado") != ultima["resultado"]
                    or ultima["resultado"] == "en_curso"):
                r = _kubectl(["logs", "job/" + ultima["job"], "--namespace", ns, "--tail", "500"])
                if r is not None and r.returncode == 0:
                    _escribir_salida(ns, t["nombre"], r.stdout or "")
            info["ultima"] = ultima
        estado["tareas"][t["nombre"]] = info

    # Las que ya no estan o quedaron fuera del plan se borran, y sus jobs con
    # ellas. Una que fallo por un problema pasajero (imagen, values) se conserva.
    for nombre in sorted(existentes - aplicadas):
        info = estado["tareas"].get(nombre)
        if info and info["estado"] != "rechazada":
            continue
        r = _kubectl(["delete", "cronjob", "tarea-" + nombre, "--namespace", ns, "--ignore-not-found"])
        if r is not None and r.returncode == 0:
            registrar("Tarea %s eliminada en %s" % (nombre, ns))
            try:
                os.remove(os.path.join(carpeta_estado(ns), "salidas", nombre + ".log"))
            except OSError:
                pass

    # Tope de simultaneas: concurrencyPolicy Forbid evita solapar una misma
    # tarea; entre tareas distintas, las ejecuciones que pasen del tope se
    # cortan (las mas nuevas) y quedan registradas como rechazadas.
    activos = sorted(_activos(jobs), key=lambda j: (j.get("metadata") or {}).get("creationTimestamp") or "")
    for job in activos[tope_simultaneas:]:
        nombre_job = (job.get("metadata") or {}).get("name", "")
        _kubectl(["delete", "job", nombre_job, "--namespace", ns, "--cascade=foreground", "--wait=false"])
        tarea = ((job.get("metadata") or {}).get("labels") or {}).get("paas-tarea")
        if tarea in estado["tareas"]:
            estado["tareas"][tarea]["ultima"] = dict(resumen_job(job), resultado="rechazada")
            estado["tareas"][tarea]["motivo"] = ("La ejecución se canceló: su plan admite %d tarea(s) "
                                                 "en ejecución a la vez." % tope_simultaneas)

    atender_ejecutar(cliente, ns, carpeta, estado, cuotas, activos[:tope_simultaneas], tope_simultaneas)
    _guardar_estado(ns, estado)
    return estado


def atender_ejecutar(cliente, ns, carpeta, estado, cuotas, activos, tope_simultaneas):
    """El panel deja ejecutar.json {"nombre"}: se lanza un job desde el CronJob."""
    w = watcher()
    ruta = os.path.join(carpeta, "ejecutar.json")
    if not os.path.lexists(ruta):
        return
    pedido = w.leer_json(ruta, 4096)
    try:
        os.remove(ruta)
    except OSError as err:
        registrar("No se pudo retirar la solicitud de %s: %s" % (cliente, err))
        return
    nombre = pedido.get("nombre") if isinstance(pedido, dict) else None
    resultado = {"nombre": str(nombre)[:40], "pedido": estado["actualizado"]}
    info = estado["tareas"].get(nombre) if isinstance(nombre, str) else None
    if not info or not NOMBRE_TAREA.match(nombre):
        resultado.update(estado="rechazada", motivo="La tarea no existe.")
    elif info["estado"] != "activa":
        resultado.update(estado="rechazada", motivo=info["motivo"] or "La tarea no está activa.")
    elif len(activos) >= tope_simultaneas:
        resultado.update(estado="rechazada", motivo="Ya hay %d tarea(s) en ejecución, el máximo de su plan."
                         % len(activos))
    elif falta_cuota(cuotas):
        resultado.update(estado="rechazada", motivo=falta_cuota(cuotas))
    else:
        job = "tarea-%s-manual-%d" % (nombre, int(time.time()))
        r = _kubectl(["create", "job", job, "--from=cronjob/tarea-" + nombre, "--namespace", ns])
        if r is not None and r.returncode == 0:
            resultado.update(estado="lanzada", motivo="", job=job)
            registrar("Tarea %s ejecutada a mano en %s (%s)" % (nombre, ns, job))
        else:
            resultado.update(estado="error", motivo="Kubernetes no pudo lanzar la ejecución.")
    estado["manual"] = resultado


def main():
    w = watcher()
    for cliente, conf in w.CLIENTES.items():
        try:
            reconciliar(cliente, conf)
        except Exception as err:
            registrar("ERROR  %s -> tareas: %s" % (cliente, err))


if __name__ == "__main__":
    main()
