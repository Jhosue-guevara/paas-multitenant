#!/usr/bin/env python3
"""
Servicio de alertas del PaaS.

Corre como paas-admin cada minuto (paas-alertas.timer). Por cada inquilino
mira el estado que la plataforma ya conoce y avisa al canal que el cliente
eligio en Ajustes (alertas.json en su carpeta):

    despliegue_fallido  el ultimo despliegue terminado en el historial fallo
    caida               el Deployment de la aplicacion lleva dos revisiones
                        seguidas sin ninguna replica disponible
    consumo             peticiones por minuto, CPU o memoria por encima del
                        80 % de lo que permite su plan
    certificado         un certificado de cert-manager vence en menos de 14 dias

Cada problema es una clave con estado activa o resuelta. Solo se avisa al
pasar a activa; mientras sigue activa no se repite. Al resolverse se manda
un aviso de "resuelta" (otro mensaje, no el mismo repetido), para que quien
recibio el primero sepa que ya no tiene que actuar.

Canales:
    webhook  POST JSON firmado con HMAC-SHA256 (cabecera X-PaaS-Firma). Solo a
             destinos publicos: ver validar_destino (proteccion SSRF).
    correo   smtplib; desactivado mientras no haya PAAS_SMTP_HOST.

Uso:  python3 alertas.py
"""

import os
import re
import sys
import hmac
import json
import time
import socket
import hashlib
import smtplib
import datetime
import ipaddress
import subprocess
import http.client
import ssl
import urllib.parse
import urllib.request
from email.message import EmailMessage

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import watcher as w                                    # noqa: E402  (solo funciones, sin arrancar)

RAIZ = w.RAIZ
CLIENTES = w.CLIENTES
PLANES = w.PLANES
KUBECTL = w.KUBECTL
ALERTAS = os.environ.get("PAAS_ALERTAS", "/opt/paas/alertas")
PROMETHEUS = os.environ.get("PAAS_PROMETHEUS", "http://127.0.0.1:9090")
URL_CONSOLA = os.environ.get("PAAS_URL_CONSOLA", "")
PERMITIR_HTTP = os.environ.get("PAAS_ALERTAS_HTTP", "") == "1"
IPS_BLOQUEADAS = {x.strip() for x in os.environ.get("PAAS_IPS_BLOQUEADAS", "").split(",") if x.strip()}
SMTP_HOST = os.environ.get("PAAS_SMTP_HOST", "")
SMTP_PUERTO = int(os.environ.get("PAAS_SMTP_PUERTO", "587"))
SMTP_USUARIO = os.environ.get("PAAS_SMTP_USUARIO", "")
SMTP_CLAVE = os.environ.get("PAAS_SMTP_CLAVE", "")
SMTP_REMITENTE = os.environ.get("PAAS_SMTP_REMITENTE", "alertas@paas.local")

EVENTOS = ("despliegue_fallido", "caida", "consumo", "certificado")
UMBRAL_CONSUMO = 0.80
DIAS_CERTIFICADO = 14
CAIDA_SEGUIDAS = 2
SEGURO_NS = re.compile(r"^[a-z0-9-]{1,63}$")
CORREO = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
SECRETO = re.compile(r"^[0-9a-f]{64}$")
NOMBRES_INTERNOS = ("localhost", ".localhost", ".local", ".internal", ".svc", ".cluster.local",
                    ".home.arpa", ".lan")
HISTORIAL_MAX = 2000


def iso():
    return datetime.datetime.now().isoformat(timespec="seconds")


# ------------------------------------------------------------ destinos del webhook
class DestinoNoPermitido(ValueError):
    pass


resolver_dns = socket.getaddrinfo          # gancho de pruebas


def revisar_url(url):
    """
    Reglas que no necesitan resolver nombres (las aplica tambien el panel).
    Devuelve (esquema, host, puerto, ruta) o lanza DestinoNoPermitido.
    """
    if not isinstance(url, str) or not url or len(url) > 500 or any(c in url for c in " \t\r\n"):
        raise DestinoNoPermitido("la direccion no es valida")
    p = urllib.parse.urlsplit(url)
    esquema = p.scheme.lower()
    if esquema == "http" and not PERMITIR_HTTP:
        raise DestinoNoPermitido("solo se admiten direcciones https")
    if esquema not in ("https", "http"):
        raise DestinoNoPermitido("solo se admiten direcciones https")
    if p.username is not None or p.password is not None or "@" in p.netloc:
        raise DestinoNoPermitido("la direccion no puede llevar usuario ni contrasena")
    if p.fragment:
        raise DestinoNoPermitido("la direccion no puede llevar fragmento (#)")
    try:
        puerto = p.port
    except ValueError:
        raise DestinoNoPermitido("el puerto no es valido")
    esperado = 443 if esquema == "https" else 80
    if puerto not in (None, esperado):
        raise DestinoNoPermitido("solo se admite el puerto %d" % esperado)
    host = (p.hostname or "").rstrip(".").lower()
    if not host:
        raise DestinoNoPermitido("falta el nombre del servidor")
    if host in ("localhost",) or host.endswith(NOMBRES_INTERNOS):
        raise DestinoNoPermitido("el destino es una direccion interna")
    try:
        _ip_publica(host)                           # un literal de IP se revisa ya aqui
    except ValueError as err:
        if isinstance(err, DestinoNoPermitido):
            raise
    ruta = p.path or "/"
    if p.query:
        ruta += "?" + p.query
    return esquema, host, esperado, ruta


def _ip_publica(texto):
    """Lanza DestinoNoPermitido si texto es una IP no publica; ValueError si no es una IP."""
    ip = ipaddress.ip_address(texto.strip("[]"))
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if (not ip.is_global or ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified or str(ip) in IPS_BLOQUEADAS):
        raise DestinoNoPermitido("el destino es una direccion interna (%s)" % ip)
    return str(ip)


def validar_destino(url, resolver=None):
    """
    Revisa la URL y resuelve el nombre. Todas las direcciones resueltas tienen
    que ser publicas: si una sola es interna se rechaza (un nombre que mezcla
    direcciones se podria usar para alcanzar la red interna). Devuelve
    (esquema, host, ip, puerto, ruta); la conexion se hace a esa ip.
    """
    resolver = resolver or resolver_dns
    esquema, host, puerto, ruta = revisar_url(url)
    try:
        return esquema, host, _ip_publica(host), puerto, ruta
    except DestinoNoPermitido:
        raise
    except ValueError:
        pass                                            # es un nombre: se resuelve
    try:
        resueltas = {r[4][0] for r in resolver(host, puerto, proto=socket.IPPROTO_TCP)}
    except (OSError, UnicodeError):
        raise DestinoNoPermitido("no se pudo resolver %s" % host)
    if not resueltas:
        raise DestinoNoPermitido("no se pudo resolver %s" % host)
    ips = [_ip_publica(ip) for ip in sorted(resueltas)]
    return esquema, host, ips[0], puerto, ruta


class _HTTPSFija(http.client.HTTPSConnection):
    """Conecta a la IP ya validada; el certificado y el SNI siguen siendo los del nombre."""

    def __init__(self, host, ip, puerto, timeout):
        super().__init__(host, puerto, timeout=timeout, context=ssl.create_default_context())
        self._ip = ip

    def connect(self):
        crudo = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(crudo, server_hostname=self.host)


class _HTTPFija(http.client.HTTPConnection):
    def __init__(self, host, ip, puerto, timeout):
        super().__init__(host, puerto, timeout=timeout)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


def abrir_http(esquema, host, ip, puerto, ruta, cuerpo, cabeceras):
    """POST a la IP validada. http.client no sigue redirecciones. Devuelve (estado, inicio del cuerpo)."""
    clase = _HTTPSFija if esquema == "https" else _HTTPFija
    con = clase(host, ip, puerto, timeout=5)
    try:
        con.request("POST", ruta, body=cuerpo, headers=cabeceras)
        r = con.getresponse()
        return r.status, r.read(4096)
    finally:
        con.close()


def firmar(secreto, cuerpo):
    return "sha256=" + hmac.new(secreto.encode("ascii"), cuerpo, hashlib.sha256).hexdigest()


def publicar_webhook(url, carga, secreto, resolver=None, abrir=None):
    """Devuelve (ok, detalle). Nunca lanza."""
    abrir = abrir or abrir_http
    try:
        esquema, host, ip, puerto, ruta = validar_destino(url, resolver)
    except DestinoNoPermitido as err:
        return False, "destino rechazado: %s" % err
    cuerpo = json.dumps(carga, ensure_ascii=False).encode("utf-8")
    cabeceras = {"Content-Type": "application/json", "User-Agent": "PaaS-Alertas/1",
                 "X-PaaS-Evento": carga.get("evento", ""), "Host": host}
    if secreto:
        cabeceras["X-PaaS-Firma"] = firmar(secreto, cuerpo)
    try:
        estado, _ = abrir(esquema, host, ip, puerto, ruta, cuerpo, cabeceras)
    except (OSError, http.client.HTTPException, ssl.SSLError) as err:
        return False, "sin respuesta del destino (%s)" % type(err).__name__
    if 300 <= estado < 400:
        return False, "el destino respondio con una redireccion (%d); no se siguen" % estado
    if not 200 <= estado < 300:
        return False, "el destino respondio %d" % estado
    return True, "entregado (%d)" % estado


def enviar_correo(destino, asunto, texto):
    """Devuelve (ok, detalle). Desactivado sin PAAS_SMTP_HOST."""
    if not SMTP_HOST:
        return False, "desactivado: el servidor no tiene correo configurado"
    if not CORREO.match(destino or ""):
        return False, "direccion de correo no valida"
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = SMTP_REMITENTE, destino, asunto
    m.set_content(texto)
    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PUERTO, timeout=10) as s:
            s.starttls(context=ssl.create_default_context())
            if SMTP_USUARIO:
                s.login(SMTP_USUARIO, SMTP_CLAVE)
            s.send_message(m)
    except (OSError, smtplib.SMTPException) as err:
        return False, "no se pudo enviar (%s)" % type(err).__name__
    return True, "enviado"


# ------------------------------------------------------------ configuracion del cliente
def leer_config(carpeta):
    """alertas.json lo escribe el panel: todo se revalida."""
    datos = w.leer_json(os.path.join(carpeta, "alertas.json"), 64 * 1024)
    datos = datos if isinstance(datos, dict) else {}
    conf = {"webhook": "", "correo": "", "eventos": [], "secreto": ""}
    url = datos.get("webhook")
    if isinstance(url, str) and url:
        try:
            revisar_url(url)
            conf["webhook"] = url
        except DestinoNoPermitido:
            pass
    correo = datos.get("correo")
    if isinstance(correo, str) and CORREO.match(correo):
        conf["correo"] = correo
    eventos = datos.get("eventos")
    if isinstance(eventos, list):
        conf["eventos"] = [e for e in EVENTOS if e in eventos]
    secreto = datos.get("secreto")
    if isinstance(secreto, str) and SECRETO.match(secreto):
        conf["secreto"] = secreto
    return conf


# ------------------------------------------------------------ estado y registro
def _carpeta(ns):
    if not SEGURO_NS.match(ns):
        raise ValueError("namespace no valido")
    ruta = os.path.join(ALERTAS, ns)
    os.makedirs(ruta, mode=0o755, exist_ok=True)
    return ruta


def leer_estado(ns):
    e = w.leer_json(os.path.join(_carpeta(ns), "estado.json"), 256 * 1024)
    if not isinstance(e, dict):
        e = {}
    if not isinstance(e.get("claves"), dict):
        e["claves"] = {}
    return e


def guardar_estado(ns, estado):
    w.escribir_json_admin(os.path.join(_carpeta(ns), "estado.json"), estado, modo=0o644)


def anotar_historial(ns, entrada):
    ruta = os.path.join(_carpeta(ns), "historial.jsonl")
    banderas = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(ruta, banderas, 0o644)
    try:
        os.write(fd, (json.dumps(entrada, ensure_ascii=False) + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


# ------------------------------------------------------------ fuentes de estado
def ejecutar(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30)


def consultar(ruta_api, parametros):
    url = "%s%s?%s" % (PROMETHEUS.rstrip("/"), ruta_api, urllib.parse.urlencode(parametros))
    with urllib.request.urlopen(url, timeout=5) as r:
        return json.loads(r.read().decode("utf-8"))


def _kube_json(args):
    r = ejecutar([KUBECTL] + args + ["--output", "json"])
    if r.returncode != 0:
        raise ValueError("kubectl fallo")
    return json.loads(r.stdout or "{}")


def _app_de(carpeta):
    try:
        d, errores = w.interpretar_values(w.leer_regular(os.path.join(carpeta, "values.yaml"),
                                                         64 * 1024).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return None if errores else d


def _instantanea(consulta):
    r = consultar("/api/v1/query", {"query": consulta})
    if not isinstance(r, dict) or r.get("status") != "success":
        raise ValueError("Prometheus no respondio")
    salida = []
    for item in (r.get("data") or {}).get("result") or []:
        try:
            salida.append((item.get("metric") or {}, float((item.get("value") or [None, None])[1])))
        except (TypeError, ValueError):
            pass
    return salida


def evaluar(cliente, conf, carpeta, estado, ahora=None):
    """
    Devuelve {clave: (evento, mensaje)} con los problemas activos ahora, y la
    lista de claves que no se pudieron evaluar (no se resuelven por falta de datos).
    """
    ahora = ahora or datetime.datetime.now(datetime.timezone.utc)
    ns, activos, sin_datos = conf["namespace"], {}, []
    plan = PLANES.get(cliente, {})

    # a) despliegue fallido: el ultimo despliegue terminado decide
    terminados = [x for x in w.leer_historial(carpeta)
                  if x.get("estado") in ("ok", "error") and x.get("tipo") != "consola"]
    if terminados and terminados[0].get("estado") == "error":
        x = terminados[0]
        activos["despliegue_fallido"] = ("despliegue_fallido", "El despliegue %s fallo: %s"
                                         % (x.get("revision") and "v%s" % x["revision"] or x.get("id", ""),
                                            str(x.get("motivo") or "sin motivo registrado")[:200]))

    # b) aplicacion caida: dos revisiones seguidas sin replicas disponibles
    d = _app_de(carpeta)
    if d:
        try:
            dep = _kube_json(["get", "deployment", d["appName"], "--namespace", ns])
            deseadas = int((dep.get("spec") or {}).get("replicas") or 0)
            disponibles = int((dep.get("status") or {}).get("availableReplicas") or 0)
            if deseadas > 0 and disponibles == 0:
                estado["caida_seguidas"] = int(estado.get("caida_seguidas") or 0) + 1
            else:
                estado["caida_seguidas"] = 0
            if estado["caida_seguidas"] >= CAIDA_SEGUIDAS:
                activos["caida"] = ("caida", "Ninguna de las %d replicas de %s responde a la comprobacion de salud."
                                    % (deseadas, d["appName"]))
        except (ValueError, TypeError, subprocess.TimeoutExpired):
            sin_datos.append("caida")

    # c) consumo por encima del 80 % del plan
    if SEGURO_NS.match(ns):
        try:
            rpm = sum(v for _, v in _instantanea(
                'sum(rate(nginx_ingress_controller_requests{exported_namespace="%s"}[5m])) * 60' % ns))
            tope = plan.get("maxRpm")
            if tope and rpm > UMBRAL_CONSUMO * tope:
                activos["consumo:rpm"] = ("consumo", "Peticiones por minuto: %.0f de %d (%d %%) de su plan."
                                          % (rpm, tope, round(rpm * 100 / tope)))
            cuota = {}
            for m, v in _instantanea('sum by (resource, type) (kube_resourcequota{namespace="%s",'
                                     'resource=~"limits.cpu|limits.memory"})' % ns):
                cuota[(m.get("resource"), m.get("type"))] = v
            for recurso, nombre in (("limits.cpu", "CPU"), ("limits.memory", "memoria")):
                usado, duro = cuota.get((recurso, "used")), cuota.get((recurso, "hard"))
                if usado is not None and duro and usado > UMBRAL_CONSUMO * duro:
                    activos["consumo:" + recurso] = ("consumo", "%s reservada: %d %% de la cuota de su plan."
                                                     % (nombre.capitalize(), round(usado * 100 / duro)))
        except (OSError, ValueError, TypeError):
            sin_datos += ["consumo:rpm", "consumo:limits.cpu", "consumo:limits.memory"]

    # d) certificados por vencer
    try:
        certs = _kube_json(["get", "certificate", "--namespace", ns])
        for item in certs.get("items") or []:
            nombre = str((item.get("metadata") or {}).get("name") or "")[:63]
            vence = (item.get("status") or {}).get("notAfter")
            if not nombre or not vence:
                continue
            fecha = datetime.datetime.fromisoformat(str(vence).replace("Z", "+00:00"))
            dias = (fecha - ahora).total_seconds() / 86400
            if dias < DIAS_CERTIFICADO:
                activos["certificado:" + nombre] = (
                    "certificado", "El certificado %s vence el %s (%s)."
                    % (nombre, fecha.strftime("%d/%m/%Y"),
                       "ya vencio" if dias < 0 else "en %d dias" % max(int(dias), 0)))
    except (ValueError, TypeError, subprocess.TimeoutExpired):
        sin_datos.append("certificado:")
    return activos, sin_datos


# ------------------------------------------------------------ envio
def avisar(ns, cliente, config, evento, clave, estado_alerta, mensaje):
    """Manda por los canales elegidos y anota el resultado en el historial del inquilino."""
    carga = {"evento": evento, "estado": estado_alerta, "proyecto": cliente, "namespace": ns,
             "mensaje": mensaje, "fecha": iso(), "consola": URL_CONSOLA}
    canales = {}
    if config["webhook"]:
        ok, detalle = publicar_webhook(config["webhook"], carga, config["secreto"])
        canales["webhook"] = {"ok": ok, "detalle": detalle}
    if config["correo"]:
        asunto = "[PaaS] %s: %s" % ("Resuelta" if estado_alerta == "resuelta" else "Alerta", evento)
        ok, detalle = enviar_correo(config["correo"], asunto, mensaje)
        canales["correo"] = {"ok": ok, "detalle": detalle}
    entrada = {"fecha": carga["fecha"], "evento": evento, "clave": clave, "estado": estado_alerta,
               "mensaje": mensaje, "canales": canales}
    anotar_historial(ns, entrada)
    return entrada


def revisar_inquilino(cliente, conf, ahora=None):
    ns = conf["namespace"]
    carpeta = os.path.join(RAIZ, cliente)
    if not os.path.isdir(carpeta):
        return []
    config = leer_config(carpeta)
    estado = leer_estado(ns)
    activos, sin_datos = evaluar(cliente, conf, carpeta, estado, ahora)
    enviados = []
    claves = estado["claves"]
    for clave, (evento, mensaje) in activos.items():
        previo = claves.get(clave) or {}
        if previo.get("estado") == "activa":
            continue                                    # sigue activa: no se repite
        claves[clave] = {"estado": "activa", "evento": evento, "mensaje": mensaje, "desde": iso()}
        if evento in config["eventos"]:
            enviados.append(avisar(ns, cliente, config, evento, clave, "activa", mensaje))
    for clave, previo in list(claves.items()):
        if previo.get("estado") != "activa" or clave in activos:
            continue
        if any(clave == s or (s.endswith(":") and clave.startswith(s)) for s in sin_datos):
            continue                                    # sin datos no se da por resuelta
        claves[clave] = dict(previo, estado="resuelta", resuelta=iso())
        if previo.get("evento") in config["eventos"]:
            enviados.append(avisar(ns, cliente, config, previo.get("evento"), clave, "resuelta",
                                   "Resuelto: " + str(previo.get("mensaje") or "")))
    guardar_estado(ns, estado)
    atender_prueba(cliente, ns, carpeta, config)
    return enviados


def atender_prueba(cliente, ns, carpeta, config):
    """El boton "Enviar prueba" del panel deja prueba.json en la carpeta del cliente."""
    ruta = os.path.join(carpeta, "prueba.json")
    if not os.path.lexists(ruta):
        return None
    try:
        os.remove(ruta)
    except OSError:
        return None
    return avisar(ns, cliente, config, "prueba", "prueba", "prueba",
                  "Mensaje de prueba de las alertas de la plataforma.")


def main():
    for cliente, conf in CLIENTES.items():
        try:
            for e in revisar_inquilino(cliente, conf):
                w.registrar("ALERTA  %s -> %s %s" % (cliente, e["evento"], e["estado"]))
        except Exception as err:                          # un inquilino no frena a los demas
            w.registrar("ERROR  alertas de %s: %s" % (cliente, err))


if __name__ == "__main__":
    main()
