#!/usr/bin/env python3
"""
Panel de autoservicio del PaaS  ·  v2 con autenticacion por cliente.

Corre como el usuario paas-cliente. No tiene kubeconfig ni acceso al chart.
Cada cliente inicia sesion y solo puede ver y editar su propio values.yaml.

Uso:
    python3 panel.py                      arranca el servidor
    python3 panel.py --crear-cliente      registra un cliente nuevo
    python3 panel.py --listar             muestra los clientes registrados
"""

import os
import re
import sys
import json
import html
import time
import hashlib
import secrets
import datetime
import shutil
import threading
from email.parser import BytesParser
from email.policy import default as politica_email
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import parse_qs

BASE = os.environ.get("PAAS_BASE", "/var/lib/paas-web")
REGISTRO = os.path.join(BASE, "clientes.json")
PUERTO = int(os.environ.get("PAAS_PUERTO", "8088"))

DURACION_SESION = 60 * 30          # 30 minutos
MAX_INTENTOS = 5                   # por IP antes del bloqueo
BLOQUEO = 300                      # 5 minutos

SEGURO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,62}$")
SEGURO_DOMINIO = re.compile(r"^[a-z0-9]([a-z0-9.\-]{0,61}[a-z0-9])?$")
SEGURO_IMAGEN = re.compile(r"^[a-z0-9]([a-z0-9._/\-]{0,126})$")
SEGURO_VAR = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")

_sesiones = {}
_intentos = {}
_candado = threading.Lock()

# Modulo de deteccion por magic bytes (vive junto a este archivo)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import deteccion
except ImportError:
    deteccion = None


def parsear_multipart(tipo_contenido, cuerpo):
    """
    Separa un envio multipart/form-data en campos de texto y archivos.
    Usa el analizador de correo de la biblioteca estandar: el formato
    multipart de HTTP y el de MIME son el mismo.
    Devuelve (campos, archivos) donde archivos = [(nombre, bytes)].
    """
    cabecera = ("Content-Type: %s\r\nMIME-Version: 1.0\r\n\r\n" % tipo_contenido).encode()
    mensaje = BytesParser(policy=politica_email).parsebytes(cabecera + cuerpo)
    campos, archivos = {}, []
    if not mensaje.is_multipart():
        return campos, archivos
    for parte in mensaje.iter_parts():
        nombre = parte.get_param("name", header="content-disposition")
        if not nombre:
            continue
        archivo = parte.get_filename()
        if archivo:
            datos = parte.get_payload(decode=True) or b""
            if datos:
                archivos.append((archivo, datos))
        else:
            valor = parte.get_payload(decode=True)
            valor = valor.decode("utf-8", "replace") if valor is not None else ""
            campos.setdefault(nombre, []).append(valor)
    return campos, archivos


def registrar_construccion(perfil, nombre_archivo, datos, informe, etiqueta):
    """
    Guarda el archivo del cliente y deja una solicitud de construccion.
    El panel NO ejecuta docker: solo deposita el archivo y la orden.
    El servicio de despliegue, que corre como otro usuario, la recoge.
    """
    destino = os.path.join(os.path.dirname(perfil["archivo"]), "build")
    os.makedirs(destino, exist_ok=True)
    for viejo in os.listdir(destino):
        if viejo != "solicitud.json":
            try:
                os.remove(os.path.join(destino, viejo))
            except Exception:
                pass

    if informe["tipo"] == "dockerfile":
        ruta = os.path.join(destino, "Dockerfile")
    else:
        extension = {"gzip": ".tar.gz", "tar": ".tar", "zip": ".zip",
                     "bzip2": ".tar.bz2", "xz": ".tar.xz"}.get(informe["formato"], ".bin")
        ruta = os.path.join(destino, "contexto" + extension)
    with open(ruta, "wb") as fh:
        fh.write(datos)

    solicitud = {
        "archivo": os.path.basename(ruta),
        "nombre_original": nombre_archivo,
        "tipo": informe["tipo"],
        "formato": informe["formato"],
        "imagen_base": informe["base"],
        "etiqueta": etiqueta,
        "solicitado": datetime.datetime.now().isoformat(timespec="seconds"),
        "cliente": perfil["usuario"],
    }
    with open(os.path.join(destino, "solicitud.json"), "w", encoding="utf-8") as fh:
        json.dump(solicitud, fh, indent=2, ensure_ascii=False)
    return solicitud


# ============================================================ credenciales
def hashear(contrasena, sal=None):
    sal = sal or secrets.token_hex(16)
    clave = hashlib.scrypt(contrasena.encode("utf-8"), salt=sal.encode("utf-8"),
                           n=16384, r=8, p=1, dklen=32)
    return sal, clave.hex()


def verificar(contrasena, sal, esperado):
    _, obtenido = hashear(contrasena, sal)
    return secrets.compare_digest(obtenido, esperado)


def cargar_registro():
    try:
        with open(REGISTRO, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {}


def guardar_registro(d):
    tmp = REGISTRO + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(d, fh, indent=2, ensure_ascii=False)
    os.replace(tmp, REGISTRO)
    try:
        os.chmod(REGISTRO, 0o600)
    except Exception:
        pass


# ============================================================ sesiones
def crear_sesion(usuario):
    token = secrets.token_urlsafe(32)
    with _candado:
        _sesiones[token] = {
            "usuario": usuario,
            "expira": time.time() + DURACION_SESION,
            "csrf": secrets.token_urlsafe(24),
        }
    return token


def leer_sesion(token):
    if not token:
        return None
    with _candado:
        s = _sesiones.get(token)
        if not s:
            return None
        if s["expira"] < time.time():
            _sesiones.pop(token, None)
            return None
        s["expira"] = time.time() + DURACION_SESION
        return dict(s)


def cerrar_sesion(token):
    with _candado:
        _sesiones.pop(token, None)


def bloqueado(ip):
    with _candado:
        d = _intentos.get(ip)
        if not d:
            return 0
        if d["hasta"] > time.time():
            return int(d["hasta"] - time.time())
        if d["hasta"] and d["hasta"] <= time.time():
            _intentos.pop(ip, None)
        return 0


def fallo_login(ip):
    with _candado:
        d = _intentos.setdefault(ip, {"n": 0, "hasta": 0})
        d["n"] += 1
        if d["n"] >= MAX_INTENTOS:
            d["hasta"] = time.time() + BLOQUEO
            d["n"] = 0


def exito_login(ip):
    with _candado:
        _intentos.pop(ip, None)


# ============================================================ values.yaml
def valores_por_defecto():
    return {
        "appName": "mi-web-service", "repository": "nginx", "tag": "alpine",
        "replicaCount": 2, "autoscaling": True, "minReplicas": 2,
        "maxReplicas": 3, "targetCPU": 70, "domain": "app.paas.local",
        "containerPort": 80, "rpm": 300, "conexiones": 10, "env": [],
    }


def leer_valores(ruta):
    d = valores_por_defecto()
    try:
        with open(ruta, "r", encoding="utf-8") as fh:
            texto = fh.read()
    except Exception:
        return d

    def buscar(clave, pd):
        m = re.search(r"^\s*%s:\s*\"?([^\"#\n]+)\"?" % re.escape(clave), texto, re.M)
        return m.group(1).strip() if m else pd

    d["appName"] = buscar("appName", d["appName"])
    d["repository"] = buscar("repository", d["repository"])
    d["tag"] = buscar("tag", d["tag"])
    d["domain"] = buscar("domain", d["domain"])
    for k in ("replicaCount", "minReplicas", "maxReplicas", "targetCPU", "containerPort"):
        try:
            d[k] = int(buscar(k, d[k]))
        except (TypeError, ValueError):
            pass
    try:
        d["rpm"] = int(buscar("peticionesPorMinuto", d["rpm"]))
        d["conexiones"] = int(buscar("conexionesSimultaneas", d["conexiones"]))
    except (TypeError, ValueError):
        pass
    d["autoscaling"] = "enabled: true" in texto
    pares = re.findall(r'-\s*name:\s*"?([A-Za-z_][A-Za-z0-9_]*)"?\s*\n\s*value:\s*"?([^"\n]*)"?', texto)
    d["env"] = [{"name": n, "value": v.strip()} for n, v in pares]
    return d


def escribir_valores(ruta, d, cliente):
    sello = datetime.datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    L = [
        "# ============================================================",
        "#  FORMULARIO DE DESPLIEGUE - PLATAFORMA PaaS",
        "#  Generado desde el panel de autoservicio",
        "#  Cliente: %s" % cliente,
        "#  Ultima modificacion: %s" % sello,
        "# ============================================================",
        "",
        "appName: %s" % json.dumps(d["appName"]), "",
        "image:",
        "  repository: %s" % json.dumps(d["repository"]),
        "  tag: %s" % json.dumps(d["tag"]),
        "  pullPolicy: IfNotPresent", "",
        "replicaCount: %d" % d["replicaCount"], "",
        "autoscaling:",
        "  enabled: %s" % ("true" if d["autoscaling"] else "false"),
        "  minReplicas: %d" % d["minReplicas"],
        "  maxReplicas: %d" % d["maxReplicas"],
        "  targetCPU: %d" % d["targetCPU"], "",
    ]
    if d["env"]:
        L.append("env:")
        for v in d["env"]:
            L.append("  - name: %s" % json.dumps(v["name"]))
            L.append("    value: %s" % json.dumps(v["value"]))
    else:
        L.append("env: []")
    L += ["", "domain: %s" % json.dumps(d["domain"]), "",
          "containerPort: %d" % d["containerPort"], "",
          "rateLimit:", "  enabled: true",
          "  peticionesPorMinuto: %d" % d["rpm"],
          "  conexionesSimultaneas: %d" % d["conexiones"], ""]
    contenido = "\n".join(L)
    with open(ruta, "w", encoding="utf-8") as fh:
        fh.write(contenido)
    return contenido


def validar(form, plan):
    errores, d = [], {}

    def texto(c, patron, pd, etq):
        v = (form.get(c, [""])[0] or "").strip()
        if not v:
            errores.append("%s no puede quedar vacio." % etq); return pd
        if not patron.match(v):
            errores.append("%s tiene caracteres no permitidos." % etq); return pd
        return v

    def numero(c, mn, mx, pd, etq):
        try:
            n = int((form.get(c, [""])[0] or "").strip())
        except ValueError:
            errores.append("%s debe ser un numero." % etq); return pd
        if n < mn or n > mx:
            errores.append("%s debe estar entre %d y %d." % (etq, mn, mx))
            return max(mn, min(n, mx))
        return n

    d["appName"] = texto("appName", SEGURO, "mi-web-service", "El nombre de la aplicacion")
    d["repository"] = texto("repository", SEGURO_IMAGEN, "nginx", "El repositorio de la imagen")
    d["tag"] = texto("tag", SEGURO, "latest", "La etiqueta de la imagen")
    d["domain"] = texto("domain", SEGURO_DOMINIO, "app.paas.local", "El dominio")
    d["autoscaling"] = form.get("autoscaling", ["off"])[0] == "on"
    d["replicaCount"] = numero("replicaCount", 1, plan["maxReplicas"], 2, "El numero de replicas")
    d["minReplicas"] = numero("minReplicas", 1, plan["maxReplicas"], 2, "El minimo de replicas")
    d["maxReplicas"] = numero("maxReplicas", 1, plan["maxReplicas"], 3, "El maximo de replicas")
    if d["minReplicas"] > d["maxReplicas"]:
        errores.append("El minimo de replicas no puede superar al maximo.")
        d["minReplicas"] = d["maxReplicas"]
    d["targetCPU"] = numero("targetCPU", 10, 95, 70, "El umbral de CPU")
    d["containerPort"] = numero("containerPort", 1, 65535, 80, "El puerto")
    d["rpm"] = numero("rpm", 1, plan["maxRpm"], plan["maxRpm"], "El limite de peticiones")
    d["conexiones"] = numero("conexiones", 1, plan["maxConexiones"], plan["maxConexiones"],
                             "El limite de conexiones")

    env, nombres, valores = [], form.get("envName", []), form.get("envValue", [])
    for i, n in enumerate(nombres):
        n = n.strip()
        if not n:
            continue
        if not SEGURO_VAR.match(n):
            errores.append("La variable '%s' tiene un nombre no permitido." % html.escape(n)[:30])
            continue
        v = valores[i].strip() if i < len(valores) else ""
        if len(v) > 512:
            errores.append("El valor de '%s' es demasiado largo." % n); continue
        env.append({"name": n, "value": v})
    d["env"] = env[:12]
    return d, errores


# ============================================================ estilos
CSS = """
:root{--blanco:#fff;--mist:#f5f5f7;--frost:#fafafc;--hairline:#d6d6d6;
--control:#e6e6e8;--ink:#1d1d1f;--slate:#707070;--steel:#86868b;
--azul:#0066cc;--azul-fuerte:#0071e3;--naranja:#b64400;--verde:#1d7a44;
--sfd:'SF Pro Display',ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
--sft:'SF Pro Text',ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
--lateral:252px}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--mist);color:var(--ink);font-family:var(--sft);
font-size:14px;line-height:1.43;letter-spacing:-0.224px;-webkit-font-smoothing:antialiased}
a{color:var(--azul);text-decoration:none}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.92em;
background:var(--mist);border-radius:6px;padding:1px 6px}

/* ---------- estructura ---------- */
.app{display:flex;min-height:100vh}
.lateral{width:var(--lateral);flex:none;background:var(--blanco);
border-right:1px solid var(--control);display:flex;flex-direction:column;
position:fixed;inset:0 auto 0 0;z-index:40}
.principal{margin-left:var(--lateral);flex:1;min-width:0;display:flex;flex-direction:column}

/* ---------- barra lateral ---------- */
.marca{padding:20px 24px 16px;border-bottom:1px solid var(--control)}
.marca .logo{font-family:var(--sfd);font-size:17px;font-weight:600;letter-spacing:.228px}
.marca .sub{font-size:11px;letter-spacing:-0.12px;color:var(--slate);margin-top:2px}
.cuenta{padding:16px 24px;border-bottom:1px solid var(--control)}
.cuenta .nombre{font-size:14px;font-weight:600;letter-spacing:-0.224px}
.cuenta .ns{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;
color:var(--slate);margin-top:3px}
.menu{padding:12px 12px;flex:1;overflow-y:auto}
.menu .grupo{font-size:10px;letter-spacing:.04em;text-transform:uppercase;color:var(--steel);
padding:14px 12px 6px;font-weight:600}
.menu button{display:flex;align-items:center;gap:10px;width:100%;background:none;border:none;
font-family:var(--sft);font-size:14px;letter-spacing:-0.224px;color:var(--ink);
padding:9px 12px;border-radius:10px;cursor:pointer;text-align:left}
.menu button:hover{background:var(--mist)}
.menu button[aria-current=page]{background:var(--mist);font-weight:600}
.menu button .punto{width:6px;height:6px;border-radius:50%;background:transparent;flex:none}
.menu button[aria-current=page] .punto{background:var(--azul-fuerte)}
.pie-lateral{padding:16px 24px;border-top:1px solid var(--control)}
.pie-lateral a{font-size:12px;letter-spacing:-0.12px;color:var(--slate)}
.pie-lateral a:hover{color:var(--ink)}

/* ---------- cabecera ---------- */
.cabecera{background:var(--blanco);border-bottom:1px solid var(--control);
padding:18px 32px;display:flex;align-items:center;justify-content:space-between;
gap:16px;position:sticky;top:0;z-index:30}
.cabecera h1{font-family:var(--sfd);font-size:21px;line-height:1.2;letter-spacing:.231px;
font-weight:600;margin:0}
.cabecera .ruta{font-size:12px;letter-spacing:-0.12px;color:var(--slate);margin-top:3px}
.acciones-cab{display:flex;align-items:center;gap:12px}

/* ---------- contenido ---------- */
.lienzo{padding:32px;flex:1}
.seccion{display:none;max-width:860px}
.seccion[data-activa]{display:block}
.seccion>h2{font-family:var(--sfd);font-size:24px;line-height:1.17;font-weight:600;margin:0 0 6px}
.seccion>.guia{font-size:14px;line-height:1.43;color:var(--slate);margin:0 0 24px;max-width:62ch}

.panel{background:var(--blanco);border:1px solid var(--control);border-radius:14px;
padding:24px;margin-bottom:16px}
.panel h3{font-size:15px;font-weight:600;letter-spacing:-0.224px;margin:0 0 4px}
.panel .ayuda{font-size:13px;line-height:1.38;color:var(--slate);margin:0 0 20px}

.rejilla{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px}
label{display:block}
.etiqueta{font-size:12px;letter-spacing:-0.12px;color:var(--slate);display:block;margin-bottom:6px}
input[type=text],input[type=password],input[type=number]{width:100%;background:var(--blanco);
color:var(--ink);border:1px solid var(--hairline);border-radius:9px;padding:9px 12px;
font-family:var(--sft);font-size:14px;letter-spacing:-0.224px}
input:focus{outline:none;border-color:var(--azul-fuerte);box-shadow:0 0 0 3px rgba(0,113,227,.15)}
input:disabled{background:var(--mist);color:var(--steel)}

/* ---------- estado ---------- */
.estados{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:16px;margin-bottom:16px}
.estado-caja{background:var(--blanco);border:1px solid var(--control);border-radius:14px;padding:20px}
.estado-caja .rotulo{font-size:11px;letter-spacing:.02em;text-transform:uppercase;
color:var(--steel);font-weight:600;margin-bottom:8px}
.estado-caja .dato{font-family:var(--sfd);font-size:26px;line-height:1.1;font-weight:600;
letter-spacing:-0.5px;word-break:break-word}
.estado-caja .dato.chico{font-size:15px;letter-spacing:-0.224px;font-family:var(--sft)}
.estado-caja .nota{font-size:12px;color:var(--slate);margin-top:6px}

.insignia{display:inline-flex;align-items:center;gap:6px;border-radius:9999px;
padding:5px 12px;font-size:12px;letter-spacing:-0.12px;font-weight:600}
.insignia .luz{width:7px;height:7px;border-radius:50%;flex:none}
.insignia.viva{background:rgba(29,122,68,.1);color:var(--verde)}
.insignia.viva .luz{background:var(--verde)}
.insignia.gris{background:var(--mist);color:var(--slate)}
.insignia.gris .luz{background:var(--steel)}

/* ---------- barras de cuota ---------- */
.cuota{margin-bottom:18px}
.cuota:last-child{margin-bottom:0}
.cuota .fila{display:flex;justify-content:space-between;font-size:13px;margin-bottom:7px}
.cuota .fila span:last-child{color:var(--slate);font-variant-numeric:tabular-nums}
.barra{height:6px;background:var(--control);border-radius:9999px;overflow:hidden}
.barra i{display:block;height:100%;background:var(--azul-fuerte);border-radius:9999px}
.barra i.alta{background:var(--naranja)}

/* ---------- botones ---------- */
.btn{border-radius:9999px;font-size:13px;line-height:1;letter-spacing:-0.12px;padding:10px 18px;
border:none;cursor:pointer;font-family:var(--sft);display:inline-flex;align-items:center;gap:8px}
.btn-azul{background:var(--azul-fuerte);color:#fff;font-weight:500}
.btn-azul:hover{background:#0077ed}
.btn-linea{background:transparent;color:var(--ink);border:1px solid var(--hairline)}
.btn-linea:hover{border-color:var(--steel)}
.btn-texto{background:none;border:none;color:var(--azul);cursor:pointer;font-size:13px;
font-family:var(--sft);padding:0}
.btn:focus-visible,.menu button:focus-visible{outline:2px solid var(--azul-fuerte);outline-offset:2px}

/* ---------- variables ---------- */
.fila-var{display:grid;grid-template-columns:1fr 1fr auto;gap:12px;align-items:end;margin-bottom:12px}
.quitar{background:none;border:none;color:var(--azul);cursor:pointer;font-size:13px;
font-family:var(--sft);padding:9px 2px}

/* ---------- opciones de imagen ---------- */
.opciones{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px;margin-bottom:20px}
.opcion{display:flex;gap:10px;align-items:flex-start;border:1px solid var(--hairline);
border-radius:12px;padding:14px 16px;cursor:pointer}
.opcion:hover{border-color:var(--steel)}
.opcion:has(input:checked){border-color:var(--azul-fuerte);background:rgba(0,113,227,.04)}
.opcion input{accent-color:var(--azul-fuerte);width:16px;height:16px;margin-top:2px;flex:none}
.opcion b{display:block;font-size:13px;font-weight:600}
.opcion em{display:block;font-style:normal;font-size:12px;color:var(--slate);margin-top:2px}
input[type=file]{width:100%;background:var(--mist);border:1px dashed var(--steel);
border-radius:12px;padding:18px;font-family:var(--sft);font-size:13px}
.nota-archivo{font-size:12px;line-height:1.4;color:var(--slate);margin:12px 0 0}

/* ---------- avisos ---------- */
.informe{border-radius:12px;padding:16px 18px;margin-top:18px;font-size:13px;line-height:1.4}
.informe p{margin:0 0 6px}.informe p:last-child{margin-bottom:0}
.informe ul{margin:8px 0 0;padding-left:18px}
.informe .destacado{font-weight:600}
.informe.aceptado{background:rgba(0,113,227,.06);border-left:3px solid var(--azul-fuerte)}
.informe.rechazado{background:rgba(182,68,0,.07);border-left:3px solid var(--naranja);color:var(--naranja)}
.errores{background:rgba(182,68,0,.07);border-left:3px solid var(--naranja);border-radius:12px;
padding:16px 18px;margin-bottom:16px}
.errores p{margin:0 0 6px;font-weight:600;color:var(--naranja);font-size:13px}
.errores ul{margin:0;padding-left:18px;font-size:13px;color:var(--ink)}
.exito{background:rgba(29,122,68,.08);border-left:3px solid var(--verde);border-radius:12px;
padding:14px 18px;margin-bottom:16px;font-size:13px;color:var(--verde);font-weight:500}
.limite{font-size:11px;color:var(--naranja);margin-top:6px;display:block}
.interruptor{display:flex;align-items:center;gap:10px;margin-bottom:18px}
.interruptor input{accent-color:var(--azul-fuerte);width:16px;height:16px}
.interruptor span{font-size:13px}

/* ---------- actividad ---------- */
.actividad{list-style:none;margin:0;padding:0}
.actividad li{display:flex;gap:12px;padding:12px 0;border-bottom:1px solid var(--control);font-size:13px}
.actividad li:last-child{border-bottom:none}
.actividad .hora{color:var(--slate);font-variant-numeric:tabular-nums;flex:none;width:112px;font-size:12px}

pre{background:#1d1d1f;color:#e8e8ed;border-radius:14px;padding:22px;overflow-x:auto;margin:0;
font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;line-height:1.65;letter-spacing:0}

/* ---------- acceso ---------- */
.acceso{min-height:100vh;display:flex;align-items:center;justify-content:center;
padding:40px 24px;background:var(--mist)}
.acceso-caja{width:100%;max-width:400px;background:var(--blanco);border:1px solid var(--control);
border-radius:18px;padding:40px}
.acceso-caja .logo{font-family:var(--sfd);font-size:17px;font-weight:600;letter-spacing:.228px;margin-bottom:28px}
.acceso-caja h1{font-family:var(--sfd);font-size:24px;line-height:1.2;letter-spacing:-0.4px;
font-weight:600;margin:0 0 6px}
.acceso-caja .sub{font-size:13px;color:var(--slate);margin:0 0 28px}
.acceso-campos{display:flex;flex-direction:column;gap:16px}
.acceso .btn-azul{width:100%;justify-content:center;padding:11px 18px;margin-top:20px}
.aviso{background:rgba(182,68,0,.07);border-left:3px solid var(--naranja);border-radius:10px;
padding:12px 14px;margin-bottom:22px;font-size:13px;line-height:1.4;color:var(--naranja)}
.acceso-pie{text-align:center;font-size:11px;color:var(--steel);margin-top:24px;line-height:1.5}

@media (max-width:860px){
  :root{--lateral:0px}
  .lateral{position:static;width:100%;border-right:none;border-bottom:1px solid var(--control)}
  .app{flex-direction:column}.principal{margin-left:0}
  .menu{display:flex;overflow-x:auto;padding:8px}
  .menu .grupo{display:none}.menu button{white-space:nowrap}
  .cabecera,.lienzo{padding:18px 20px}
  .fila-var{grid-template-columns:1fr}
}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
"""

JS = """
function nuevaVariable(){
  const c=document.getElementById('variables');const f=document.createElement('div');
  f.className='fila-var';
  f.innerHTML='<label><span class="etiqueta">Nombre</span><input type="text" name="envName" placeholder="API_URL"></label>'
   +'<label><span class="etiqueta">Valor</span><input type="text" name="envValue" placeholder="https://api.ejemplo.sv"></label>'
   +'<button type="button" class="quitar">Quitar</button>';
  f.querySelector('.quitar').addEventListener('click',function(){f.remove();});
  c.appendChild(f);
}
function irA(id){
  document.querySelectorAll('.seccion').forEach(function(s){
    if(s.id==='s-'+id){s.setAttribute('data-activa','');}else{s.removeAttribute('data-activa');}});
  document.querySelectorAll('.menu button').forEach(function(b){
    if(b.dataset.ir===id){b.setAttribute('aria-current','page');}else{b.removeAttribute('aria-current');}});
  document.getElementById('titulo-seccion').textContent=document.querySelector('#s-'+id+' h2').textContent;
  try{history.replaceState(null,'','#'+id);}catch(e){}
  window.scrollTo(0,0);
}
document.addEventListener('DOMContentLoaded',function(){
  document.querySelectorAll('.menu button').forEach(function(b){
    b.addEventListener('click',function(){irA(b.dataset.ir);});});
  document.querySelectorAll('.quitar').forEach(function(b){
    b.addEventListener('click',function(){b.closest('.fila-var').remove();});});
  const a=document.getElementById('agregar'); if(a)a.addEventListener('click',nuevaVariable);
  function modo(){
    const r=document.querySelector('input[name=modo][value=archivo]');
    if(!r)return; const archivo=r.checked;
    document.getElementById('bloque-enlace').style.display=archivo?'none':'grid';
    document.getElementById('bloque-archivo').style.display=archivo?'block':'none';
  }
  document.querySelectorAll('input[name=modo]').forEach(function(r){r.addEventListener('change',modo);});
  modo();
  const chk=document.getElementById('autoscaling'),esc=document.getElementById('bloque-escalado');
  function sync(){esc.style.opacity=chk.checked?'1':'.5';
    esc.querySelectorAll('input').forEach(function(i){i.disabled=!chk.checked;});}
  if(chk){chk.addEventListener('change',sync);sync();}
  const inicial=(location.hash||'#resumen').substring(1);
  irA(document.getElementById('s-'+inicial)?inicial:'resumen');
});
"""


def pagina_acceso(aviso=""):
    bloque = '<div class="aviso">%s</div>' % html.escape(aviso) if aviso else ""
    return """<!DOCTYPE html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Acceso — Consola PaaS</title><style>%s</style></head><body>
<div class="acceso"><div class="acceso-caja">
  <div class="logo">PaaS Console</div>
  <h1>Inicie sesion</h1>
  <p class="sub">Gestione el despliegue de su aplicacion.</p>
  %s
  <form method="post" action="/acceder">
    <div class="acceso-campos">
      <label><span class="etiqueta">Usuario</span>
        <input type="text" name="usuario" autocomplete="username" autofocus required></label>
      <label><span class="etiqueta">Contrasena</span>
        <input type="password" name="contrasena" autocomplete="current-password" required></label>
    </div>
    <button class="btn btn-azul" type="submit">Entrar</button>
  </form>
  <p class="acceso-pie">Cada cliente accede unicamente a su propio espacio.<br>
     Las contrasenas se almacenan cifradas con scrypt.</p>
</div></div>
</body></html>""" % (CSS, bloque)


def pagina_panel(perfil, d, csrf, errores=None, guardado=False, contenido="",
                 modo="enlace", informe=None):
    errores = errores or []
    e = html.escape
    plan = perfil["plan"]

    # ---------- variables de entorno ----------
    filas = ""
    for v in d["env"]:
        filas += ('<div class="fila-var">'
                  '<label><span class="etiqueta">Nombre</span><input type="text" name="envName" value="%s"></label>'
                  '<label><span class="etiqueta">Valor</span><input type="text" name="envValue" value="%s"></label>'
                  '<button type="button" class="quitar">Quitar</button></div>'
                  % (e(v["name"]), e(v["value"])))
    if not filas:
        filas = ('<div class="fila-var">'
                 '<label><span class="etiqueta">Nombre</span><input type="text" name="envName" placeholder="ENTORNO"></label>'
                 '<label><span class="etiqueta">Valor</span><input type="text" name="envValue" placeholder="produccion"></label>'
                 '<button type="button" class="quitar">Quitar</button></div>')

    # ---------- avisos ----------
    bloque_err = ""
    if errores:
        bloque_err = ('<div class="errores"><p>Revise estos campos</p><ul>'
                      + "".join("<li>%s</li>" % e(x) for x in errores) + "</ul></div>")
    bloque_ok = ""
    if guardado and not errores:
        bloque_ok = ('<div class="exito">Configuracion guardada a las %s. '
                     'El despliegue se aplica en segundos.</div>'
                     % datetime.datetime.now().strftime("%H:%M:%S"))

    bloque_informe = ""
    if informe:
        if informe["tipo"] == "rechazado":
            lineas = "".join("<li>%s</li>" % e(p) for p in informe["problemas"])
            aviso = ('<p class="destacado">%s</p>' % e(informe["aviso"])) if informe.get("aviso") else ""
            bloque_informe = ('<div class="informe rechazado">'
                              '<p><b>Archivo rechazado</b> &nbsp;·&nbsp; nombre declarado '
                              '<code>%s</code>, contenido real <code>%s</code></p>%s<ul>%s</ul></div>'
                              % (e(informe["nombre"]), e(str(informe["formato"])), aviso, lineas))
        else:
            clase = "Dockerfile" if informe["tipo"] == "dockerfile" else "contexto de construccion"
            bloque_informe = ('<div class="informe aceptado">'
                              '<p><b>Archivo aceptado</b> &nbsp;·&nbsp; identificado como %s '
                              '(formato real <code>%s</code>)</p>'
                              '<p>Imagen base detectada: <code>%s</code>. '
                              'La plataforma construira su imagen en los proximos segundos.</p></div>'
                              % (clase, e(str(informe["formato"])), e(str(informe["base"]))))

    # ---------- estado ----------
    try:
        marca = os.path.getmtime(perfil["archivo"])
        actualizado = datetime.datetime.fromtimestamp(marca).strftime("%d/%m/%Y %H:%M")
    except Exception:
        actualizado = "sin datos"

    if d["autoscaling"]:
        rep_txt = "%d – %d" % (d["minReplicas"], d["maxReplicas"])
        rep_nota = "escalado automatico al %d%% de CPU" % d["targetCPU"]
    else:
        rep_txt = str(d["replicaCount"])
        rep_nota = "replicas fijas"

    def barra(usado, tope, rotulo, unidad=""):
        pct = int(round(usado * 100.0 / tope)) if tope else 0
        pct = max(0, min(pct, 100))
        clase = " alta" if pct >= 80 else ""
        return ('<div class="cuota"><div class="fila"><span>%s</span>'
                '<span>%s%s de %s%s &nbsp;·&nbsp; %d%%</span></div>'
                '<div class="barra"><i class="%s" style="width:%d%%"></i></div></div>'
                % (rotulo, usado, unidad, tope, unidad, pct, clase.strip(), pct))

    cuotas = (barra(d["maxReplicas"] if d["autoscaling"] else d["replicaCount"],
                    plan["maxReplicas"], "Replicas")
              + barra(d["rpm"], plan["maxRpm"], "Peticiones por minuto")
              + barra(d["conexiones"], plan["maxConexiones"], "Conexiones simultaneas"))

    construccion = ""
    if str(d["repository"]).startswith("paas/"):
        construccion = ('<li><span class="hora">%s</span>'
                        '<span>Imagen construida por la plataforma a partir de su Dockerfile '
                        '(<code>%s:%s</code>)</span></li>'
                        % (e(actualizado), e(str(d["repository"])), e(str(d["tag"]))))

    return """<!DOCTYPE html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>%(app)s — Consola PaaS</title><style>%(css)s</style></head><body>
<form method="post" action="/guardar" enctype="multipart/form-data">
<input type="hidden" name="csrf" value="%(csrf)s">
<div class="app">

  <aside class="lateral">
    <div class="marca">
      <div class="logo">PaaS Console</div>
      <div class="sub">Plataforma como servicio</div>
    </div>
    <div class="cuenta">
      <div class="nombre">%(cliente)s</div>
      <div class="ns">%(ns)s</div>
    </div>
    <nav class="menu">
      <div class="grupo">Aplicacion</div>
      <button type="button" data-ir="resumen"><span class="punto"></span>Resumen</button>
      <button type="button" data-ir="despliegue"><span class="punto"></span>Despliegue</button>
      <button type="button" data-ir="imagen"><span class="punto"></span>Imagen</button>
      <div class="grupo">Ajustes</div>
      <button type="button" data-ir="variables"><span class="punto"></span>Variables de entorno</button>
      <button type="button" data-ir="limites"><span class="punto"></span>Red y limites</button>
      <div class="grupo">Registro</div>
      <button type="button" data-ir="configuracion"><span class="punto"></span>Configuracion</button>
    </nav>
    <div class="pie-lateral"><a href="/salir">Cerrar sesion (%(usuario)s)</a></div>
  </aside>

  <div class="principal">
    <header class="cabecera">
      <div>
        <h1 id="titulo-seccion">Resumen</h1>
        <div class="ruta">%(app)s &nbsp;·&nbsp; %(dominio)s</div>
      </div>
      <div class="acciones-cab">
        <span class="insignia viva"><span class="luz"></span>En linea</span>
        <button class="btn btn-azul" type="submit">Guardar y desplegar</button>
      </div>
    </header>

    <main class="lienzo">
      %(ok)s
      %(err)s

      <!-- ============ RESUMEN ============ -->
      <section class="seccion" id="s-resumen" data-activa>
        <h2>Resumen</h2>
        <p class="guia">Estado actual de su aplicacion en la plataforma.</p>
        <div class="estados">
          <div class="estado-caja"><div class="rotulo">Replicas</div>
            <div class="dato">%(rep)s</div><div class="nota">%(repnota)s</div></div>
          <div class="estado-caja"><div class="rotulo">Imagen</div>
            <div class="dato chico">%(repo)s:%(tag)s</div>
            <div class="nota">puerto %(puerto)d</div></div>
          <div class="estado-caja"><div class="rotulo">Dominio</div>
            <div class="dato chico">%(dominio)s</div>
            <div class="nota">enrutado por el balanceador</div></div>
          <div class="estado-caja"><div class="rotulo">Ultimo cambio</div>
            <div class="dato chico">%(actualizado)s</div>
            <div class="nota">%(nvars)d variables de entorno</div></div>
        </div>
        <div class="panel">
          <h3>Consumo de su plan</h3>
          <p class="ayuda">Lo que tiene contratado frente a los topes de su suscripcion.</p>
          %(cuotas)s
        </div>
        <div class="panel">
          <h3>Actividad reciente</h3>
          <ul class="actividad">
            <li><span class="hora">%(actualizado)s</span><span>Configuracion actualizada desde la consola</span></li>
            %(construccion)s
            <li><span class="hora">—</span><span>Aplicacion desplegada en el namespace <code>%(ns)s</code></span></li>
          </ul>
        </div>
      </section>

      <!-- ============ DESPLIEGUE ============ -->
      <section class="seccion" id="s-despliegue">
        <h2>Despliegue</h2>
        <p class="guia">Identidad de su aplicacion y comportamiento del escalado.</p>
        <div class="panel">
          <h3>Identidad</h3>
          <p class="ayuda">Como se llamara su aplicacion y en que direccion respondera.</p>
          <div class="rejilla">
            <label><span class="etiqueta">Nombre de la aplicacion</span>
              <input type="text" name="appName" value="%(app)s" required></label>
            <label><span class="etiqueta">Dominio de acceso</span>
              <input type="text" name="domain" value="%(dominio)s" required></label>
            <label><span class="etiqueta">Puerto de la aplicacion</span>
              <input type="number" name="containerPort" value="%(puerto)d" min="1" max="65535"></label>
          </div>
        </div>
        <div class="panel">
          <h3>Escalado</h3>
          <p class="ayuda">La plataforma ajusta las replicas segun la carga, dentro de los topes de su plan.</p>
          <div class="interruptor">
            <input type="checkbox" id="autoscaling" name="autoscaling" %(auto)s>
            <span>Activar escalado automatico</span></div>
          <div class="rejilla" id="bloque-escalado">
            <label><span class="etiqueta">Replicas fijas</span>
              <input type="number" name="replicaCount" value="%(replicas)d" min="1" max="%(maxrep)d"></label>
            <label><span class="etiqueta">Minimo</span>
              <input type="number" name="minReplicas" value="%(minrep)d" min="1" max="%(maxrep)d"></label>
            <label><span class="etiqueta">Maximo</span>
              <input type="number" name="maxReplicas" value="%(maxcfg)d" min="1" max="%(maxrep)d">
              <span class="limite">Su plan permite hasta %(maxrep)d</span></label>
            <label><span class="etiqueta">Umbral de CPU (%%)</span>
              <input type="number" name="targetCPU" value="%(cpu)d" min="10" max="95"></label>
          </div>
        </div>
      </section>

      <!-- ============ IMAGEN ============ -->
      <section class="seccion" id="s-imagen">
        <h2>Imagen</h2>
        <p class="guia">Indique una imagen publicada en un registro, o envie su Dockerfile
           y la plataforma construye la imagen por usted.</p>
        <div class="panel">
          <h3>Origen de la imagen</h3>
          <div class="opciones">
            <label class="opcion"><input type="radio" name="modo" value="enlace" %(m_enlace)s>
              <span><b>Tengo la imagen publicada</b><em>Docker Hub u otro registro</em></span></label>
            <label class="opcion"><input type="radio" name="modo" value="archivo" %(m_archivo)s>
              <span><b>Quiero enviar mi Dockerfile</b><em>La plataforma construye la imagen</em></span></label>
          </div>
          <div id="bloque-enlace" class="rejilla">
            <label><span class="etiqueta">Repositorio</span>
              <input type="text" name="repository" value="%(repo)s"></label>
            <label><span class="etiqueta">Etiqueta</span>
              <input type="text" name="tag" value="%(tag)s"></label>
          </div>
          <div id="bloque-archivo">
            <label><span class="etiqueta">Dockerfile o contexto comprimido</span>
              <input type="file" name="contexto"></label>
            <p class="nota-archivo">Admitimos un Dockerfile suelto o un comprimido
               (<code>.tar.gz</code>, <code>.zip</code>) con su codigo y el Dockerfile en la raiz.
               La plataforma verifica el contenido real del archivo, no su nombre.</p>
            %(informe)s
          </div>
        </div>
      </section>

      <!-- ============ VARIABLES ============ -->
      <section class="seccion" id="s-variables">
        <h2>Variables de entorno</h2>
        <p class="guia">Credenciales de base de datos, claves de API y cualquier parametro
           que su aplicacion lea del entorno.</p>
        <div class="panel">
          <div id="variables">%(vars)s</div>
          <button type="button" id="agregar" class="btn btn-linea">Agregar variable</button>
        </div>
      </section>

      <!-- ============ LIMITES ============ -->
      <section class="seccion" id="s-limites">
        <h2>Red y limites</h2>
        <p class="guia">Protegen su aplicacion de picos de trafico. Los topes dependen de su plan.</p>
        <div class="panel">
          <h3>Limites de trafico</h3>
          <div class="rejilla">
            <label><span class="etiqueta">Peticiones por minuto</span>
              <input type="number" name="rpm" value="%(rpm)d" min="1" max="%(maxrpm)d">
              <span class="limite">Maximo %(maxrpm)d</span></label>
            <label><span class="etiqueta">Conexiones simultaneas</span>
              <input type="number" name="conexiones" value="%(con)d" min="1" max="%(maxcon)d">
              <span class="limite">Maximo %(maxcon)d</span></label>
          </div>
        </div>
      </section>

      <!-- ============ CONFIGURACION ============ -->
      <section class="seccion" id="s-configuracion">
        <h2>Configuracion</h2>
        <p class="guia">Asi queda registrada su aplicacion en la plataforma.
           Es el unico archivo que usted controla.</p>
        <pre>%(contenido)s</pre>
      </section>
    </main>
  </div>
</div>
</form>
<script>%(js)s</script></body></html>""" % {
        "css": CSS, "js": JS, "csrf": e(csrf),
        "cliente": e(perfil["nombre"]), "ns": e(perfil["namespace"]),
        "usuario": e(perfil["usuario"]),
        "app": e(str(d["appName"])), "dominio": e(str(d["domain"])),
        "repo": e(str(d["repository"])), "tag": e(str(d["tag"])),
        "puerto": d["containerPort"], "replicas": d["replicaCount"],
        "minrep": d["minReplicas"], "maxcfg": d["maxReplicas"],
        "cpu": d["targetCPU"], "rpm": d["rpm"], "con": d["conexiones"],
        "auto": "checked" if d["autoscaling"] else "",
        "vars": filas, "err": bloque_err, "ok": bloque_ok,
        "informe": bloque_informe, "contenido": e(contenido),
        "m_enlace": "" if modo == "archivo" else "checked",
        "m_archivo": "checked" if modo == "archivo" else "",
        "rep": rep_txt, "repnota": rep_nota, "actualizado": e(actualizado),
        "nvars": len(d["env"]), "cuotas": cuotas, "construccion": construccion,
        "maxrep": plan["maxReplicas"], "maxrpm": plan["maxRpm"], "maxcon": plan["maxConexiones"],
    }


# ============================================================ servidor
class Manejador(BaseHTTPRequestHandler):
    server_version = "PanelPaaS/2.0"

    def log_message(self, formato, *args):
        print("[%s] %s %s" % (self.log_date_time_string(),
                              self.client_address[0], formato % args), flush=True)

    def _enviar(self, cuerpo, codigo=200, cookie=None, redirigir=None):
        datos = cuerpo.encode("utf-8") if cuerpo else b""
        self.send_response(codigo)
        if redirigir:
            self.send_header("Location", redirigir)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(datos)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        if datos:
            self.wfile.write(datos)

    def _sesion(self):
        galleta = SimpleCookie(self.headers.get("Cookie", ""))
        token = galleta["paas_sesion"].value if "paas_sesion" in galleta else None
        s = leer_sesion(token)
        return token, s

    def _perfil(self, usuario):
        reg = cargar_registro()
        c = reg.get(usuario)
        if not c:
            return None
        return {
            "usuario": usuario, "nombre": c["nombre"], "namespace": c["namespace"],
            "archivo": c["archivo"], "plan": c["plan"],
        }

    # ---------------- GET ----------------
    def do_GET(self):
        ruta = self.path.split("?")[0]
        if ruta == "/salud":
            self._enviar("ok"); return
        if ruta == "/salir":
            token, _ = self._sesion()
            cerrar_sesion(token)
            self._enviar("", 303, cookie="paas_sesion=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict",
                         redirigir="/"); return

        token, s = self._sesion()
        if not s:
            self._enviar(pagina_acceso()); return

        perfil = self._perfil(s["usuario"])
        if not perfil:
            cerrar_sesion(token)
            self._enviar(pagina_acceso("Su cuenta ya no esta disponible.")); return

        d = leer_valores(perfil["archivo"])
        try:
            with open(perfil["archivo"], "r", encoding="utf-8") as fh:
                actual = fh.read()
        except Exception as err:
            actual = "No se pudo leer la configuracion: %s" % err
        modo_actual = "archivo" if str(d.get("repository", "")).startswith("paas/") else "enlace"
        self._enviar(pagina_panel(perfil, d, s["csrf"], contenido=actual, modo=modo_actual))

    # ---------------- POST ----------------
    def do_POST(self):
        ruta = self.path.split("?")[0]
        tipo = self.headers.get("Content-Type", "")
        tope = 24 * 1024 * 1024 if "multipart/form-data" in tipo else 65536
        largo = int(self.headers.get("Content-Length", 0) or 0)
        if largo > tope:
            self._enviar("<h1>413 archivo demasiado grande</h1>", 413); return

        cuerpo = self.rfile.read(largo)
        archivos = []
        if "multipart/form-data" in tipo:
            try:
                form, archivos = parsear_multipart(tipo, cuerpo)
            except Exception as err:
                self._enviar("<h1>400 envio invalido: %s</h1>" % html.escape(str(err)[:80]), 400)
                return
        else:
            form = parse_qs(cuerpo.decode("utf-8", "replace"), keep_blank_values=True)

        if ruta == "/acceder":
            self._acceder(form); return
        if ruta != "/guardar":
            self._enviar("<h1>404</h1>", 404); return

        token, s = self._sesion()
        if not s:
            self._enviar(pagina_acceso("Su sesion expiro. Vuelva a entrar.")); return
        if not secrets.compare_digest(form.get("csrf", [""])[0], s["csrf"]):
            self._enviar(pagina_acceso("La peticion no es valida. Vuelva a entrar.")); return

        perfil = self._perfil(s["usuario"])
        if not perfil:
            cerrar_sesion(token)
            self._enviar(pagina_acceso("Su cuenta ya no esta disponible.")); return

        modo = (form.get("modo", ["enlace"])[0] or "enlace").strip()
        informe = None
        etiqueta_local = None

        if modo == "archivo" and archivos:
            if deteccion is None:
                self._enviar(pagina_panel(perfil, leer_valores(perfil["archivo"]), s["csrf"],
                                          errores=["El modulo de deteccion no esta disponible."],
                                          modo="archivo"))
                return
            nombre_archivo, datos = archivos[0]
            informe = deteccion.inspeccionar(nombre_archivo, datos)
            print("[%s] %s subio '%s' -> formato %s, %s"
                  % (self.log_date_time_string(), s["usuario"], nombre_archivo[:40],
                     informe["formato"], informe["tipo"]), flush=True)
            if informe["tipo"] == "rechazado":
                actual = ""
                try:
                    with open(perfil["archivo"], "r", encoding="utf-8") as fh:
                        actual = fh.read()
                except Exception:
                    pass
                self._enviar(pagina_panel(perfil, leer_valores(perfil["archivo"]), s["csrf"],
                                          contenido=actual, modo="archivo", informe=informe))
                return
            etiqueta_local = "b%s" % datetime.datetime.now().strftime("%Y%m%d%H%M%S")
            nombre_app = (form.get("appName", ["app"])[0] or "app").strip().lower()
            nombre_app = re.sub(r"[^a-z0-9._\-]", "", nombre_app) or "app"
            form["repository"] = ["paas/%s" % nombre_app]
            form["tag"] = [etiqueta_local]

        elif modo == "archivo" and not archivos:
            actual = ""
            try:
                with open(perfil["archivo"], "r", encoding="utf-8") as fh:
                    actual = fh.read()
            except Exception:
                pass
            self._enviar(pagina_panel(perfil, leer_valores(perfil["archivo"]), s["csrf"],
                                      errores=["Seleccione un archivo para enviar."],
                                      contenido=actual, modo="archivo"))
            return

        d, errores = validar(form, perfil["plan"])
        if errores:
            try:
                with open(perfil["archivo"], "r", encoding="utf-8") as fh:
                    actual = fh.read()
            except Exception:
                actual = ""
            self._enviar(pagina_panel(perfil, d, s["csrf"], errores=errores, contenido=actual,
                                      modo=modo, informe=informe))
            return
        try:
            if etiqueta_local and informe:
                registrar_construccion(perfil, archivos[0][0], archivos[0][1],
                                       informe, etiqueta_local)
            contenido = escribir_valores(perfil["archivo"], d, perfil["nombre"])
        except Exception as err:
            self._enviar(pagina_panel(perfil, d, s["csrf"],
                                      errores=["No se pudo guardar: %s" % err],
                                      modo=modo, informe=informe))
            return
        print("[%s] %s guardo su configuracion" % (self.log_date_time_string(), s["usuario"]), flush=True)
        self._enviar(pagina_panel(perfil, d, s["csrf"], guardado=True, contenido=contenido,
                                  modo=modo, informe=informe))

    def _acceder(self, form):
        ip = self.client_address[0]
        espera = bloqueado(ip)
        if espera:
            self._enviar(pagina_acceso(
                "Demasiados intentos fallidos. Intente de nuevo en %d segundos." % espera))
            return

        usuario = (form.get("usuario", [""])[0] or "").strip()
        clave = form.get("contrasena", [""])[0] or ""
        reg = cargar_registro()
        c = reg.get(usuario)

        if not c or not verificar(clave, c["sal"], c["hash"]):
            fallo_login(ip)
            print("[%s] acceso fallido para '%s' desde %s"
                  % (self.log_date_time_string(), usuario[:30], ip), flush=True)
            time.sleep(0.6)
            self._enviar(pagina_acceso("Usuario o contrasena incorrectos."))
            return

        exito_login(ip)
        token = crear_sesion(usuario)
        print("[%s] acceso correcto de '%s' desde %s"
              % (self.log_date_time_string(), usuario, ip), flush=True)
        self._enviar("", 303, redirigir="/",
                     cookie="paas_sesion=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Strict"
                            % (token, DURACION_SESION))


# ============================================================ administracion
def crear_cliente():
    import getpass
    reg = cargar_registro()
    print("Registro de un cliente nuevo\n")
    usuario = input("  usuario            : ").strip()
    if not SEGURO.match(usuario):
        print("  El usuario solo admite letras, numeros, punto, guion y guion bajo."); return
    if usuario in reg:
        print("  Ese usuario ya existe."); return
    nombre = input("  nombre comercial   : ").strip() or usuario
    namespace = input("  namespace          : ").strip()
    archivo = input("  ruta del values    : ").strip()
    try:
        maxrep = int(input("  replicas maximas   : ").strip() or "3")
        maxrpm = int(input("  peticiones/minuto  : ").strip() or "300")
        maxcon = int(input("  conexiones maximas : ").strip() or "10")
    except ValueError:
        print("  Los topes del plan deben ser numeros."); return
    clave = getpass.getpass("  contrasena         : ")
    if len(clave) < 8:
        print("  La contrasena debe tener al menos 8 caracteres."); return
    if clave != getpass.getpass("  repita contrasena  : "):
        print("  Las contrasenas no coinciden."); return

    sal, h = hashear(clave)
    reg[usuario] = {
        "nombre": nombre, "namespace": namespace, "archivo": archivo,
        "sal": sal, "hash": h,
        "plan": {"maxReplicas": maxrep, "maxRpm": maxrpm, "maxConexiones": maxcon},
        "creado": datetime.datetime.now().isoformat(timespec="seconds"),
    }
    guardar_registro(reg)
    print("\n  Cliente '%s' registrado en %s" % (usuario, REGISTRO))


def listar_clientes():
    reg = cargar_registro()
    if not reg:
        print("No hay clientes registrados."); return
    print("%-16s %-22s %-18s %s" % ("USUARIO", "NOMBRE", "NAMESPACE", "PLAN"))
    for u, c in reg.items():
        p = c["plan"]
        print("%-16s %-22s %-18s %d replicas · %d rpm · %d conex."
              % (u, c["nombre"][:22], c["namespace"], p["maxReplicas"], p["maxRpm"], p["maxConexiones"]))


if __name__ == "__main__":
    if "--crear-cliente" in sys.argv:
        crear_cliente(); sys.exit(0)
    if "--listar" in sys.argv:
        listar_clientes(); sys.exit(0)

    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if args:
        PUERTO = int(args[0])

    if not cargar_registro():
        print("AVISO: no hay clientes registrados.")
        print("       Ejecute:  python3 panel.py --crear-cliente\n")

    print("Panel de despliegue del PaaS  ·  v2")
    print("  Registro:  %s" % REGISTRO)
    print("  Clientes:  %d" % len(cargar_registro()))
    print("  Escuchando en http://0.0.0.0:%d" % PUERTO, flush=True)
    ThreadingHTTPServer(("0.0.0.0", PUERTO), Manejador).serve_forever()
