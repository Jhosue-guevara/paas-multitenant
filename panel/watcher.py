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
import sys
import time
import json
import hashlib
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
    if not re.search(r"^\s*domain:", texto, re.M):
        fallas.append("falta domain")
    return fallas


def desplegar(cliente, conf, ruta):
    ns = conf["namespace"]
    release = conf["release"]

    fallas = revalidar(cliente, ruta)
    if fallas:
        registrar("RECHAZADO  %s -> %s" % (cliente, "; ".join(fallas)))
        return False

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
        return False

    if r.returncode == 0:
        for linea in r.stdout.splitlines():
            if linea.startswith(("NAME:", "STATUS:", "REVISION:")):
                registrar("   %s" % linea.strip())
        registrar("OK  %s desplegado" % cliente)
        return True

    detalle = (r.stderr or r.stdout).strip().splitlines()
    registrar("ERROR  %s -> %s" % (cliente, detalle[-1] if detalle else "fallo desconocido"))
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
            ruta = os.path.join(RAIZ, cliente, "values.yaml")
            if not os.path.exists(ruta):
                continue
            h = huella(ruta)
            if h is None:
                continue
            if estado.get(cliente, {}).get("huella") == h:
                continue

            primera = cliente not in estado
            registrar("CAMBIO detectado en %s" % ruta if not primera
                      else "Primera lectura de %s" % ruta)

            ok = desplegar(cliente, conf, ruta)
            estado[cliente] = {
                "huella": h,
                "ultimo_intento": ahora(),
                "resultado": "ok" if ok else "error",
            }
            guardar_estado(estado)
        time.sleep(INTERVALO)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        registrar("Servicio detenido")
        sys.exit(0)
