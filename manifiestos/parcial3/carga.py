#!/usr/bin/env python3
"""
Carga real para el parcial: simula muchos clientes usando la aplicacion.

No publica en RabbitMQ directamente: hace POST a la API de la aplicacion,
y es la aplicacion la que convierte cada accion en un mensaje con su
prioridad (definida en su codigo fuente).

Ejemplos (desde el servidor):
  python3 carga.py --app selectos --tipo registro --n 30
  python3 carga.py --app siman --tipo compra --n 10
  python3 carga.py --app siman --mixto        # 20 registros (p1) y luego 5 compras (p10)
  python3 carga.py --app selectos --mixto     # 20 registros (p0) y luego 5 compras (p10)
"""
import argparse
import json
import random
import ssl
import sys
import threading
import time
import urllib.request

APPS = {
    "selectos": {
        "host": "tienda-selectos.paas.local",
        "ruta": "/api.php",
        "productos": ["ABR-001", "ABR-002", "ABR-003", "LAC-001", "LAC-002", "PAN-001", "PAN-002", "BEB-001"],
    },
    "siman": {
        "host": "tienda-siman.paas.local",
        "ruta": "/api/eventos",
        "productos": ["HOG-1001", "HOG-1002", "ELE-2001", "ELE-2002", "ROP-3001", "ROP-3002", "JUG-4001", "DEP-5001"],
    },
}
NOMBRES = ["Ana", "Luis", "Carla", "Mario", "Sofia", "Jorge", "Elena", "Kevin", "Daniela", "Oscar"]

contexto_tls = ssl.create_default_context()
contexto_tls.check_hostname = False          # certificado autofirmado de la plataforma
contexto_tls.verify_mode = ssl.CERT_NONE

resultados = {"ok": 0, "error": 0}
candado = threading.Lock()


def datos_para(tipo, app, i):
    nombre = random.choice(NOMBRES)
    return {
        "nombre": f"{nombre} {i}",
        "email": f"{nombre.lower()}{i}@correo.sv",
        "producto": random.choice(APPS[app]["productos"]),
        "cantidad": random.randint(1, 3),
    }


def enviar(args, tipo, i):
    conf = APPS[args.app]
    cuerpo = json.dumps({"tipo": tipo, "datos": datos_para(tipo, args.app, i)}).encode()
    peticion = urllib.request.Request(
        args.url.rstrip("/") + conf["ruta"], data=cuerpo, method="POST",
        headers={"Content-Type": "application/json", "Host": args.host or conf["host"]},
    )
    try:
        with urllib.request.urlopen(peticion, timeout=15, context=contexto_tls) as r:
            evento = json.loads(r.read())["evento"]
            linea = f"  {tipo:<10} prioridad {evento['prioridad']:>2}  id={evento['id']}"
            with candado:
                resultados["ok"] += 1
                if args.verbose:
                    print(linea)
    except Exception as err:
        with candado:
            resultados["error"] += 1
            print(f"  ERROR {tipo} #{i}: {err}", file=sys.stderr)


def rafaga(args, tipo, n):
    print(f"-> {n} eventos '{tipo}' con {args.hilos} clientes simultaneos")
    hilos = []
    for i in range(1, n + 1):
        h = threading.Thread(target=enviar, args=(args, tipo, i))
        h.start()
        hilos.append(h)
        if len([x for x in hilos if x.is_alive()]) >= args.hilos:
            hilos[0].join()
            hilos = [x for x in hilos if x.is_alive()]
    for h in hilos:
        h.join()


def main():
    p = argparse.ArgumentParser(description="Carga de eventos reales via POST")
    p.add_argument("--app", choices=APPS, required=True)
    p.add_argument("--url", default="https://localhost:8443", help="URL base del proxy de la plataforma")
    p.add_argument("--host", help="Cabecera Host (por defecto, el dominio de la app)")
    p.add_argument("--tipo", default="registro")
    p.add_argument("--n", type=int, default=20)
    p.add_argument("--hilos", type=int, default=10, help="clientes simultaneos")
    p.add_argument("--mixto", action="store_true", help="20 registros y enseguida 5 compras")
    p.add_argument("-v", "--verbose", action="store_true")
    args = p.parse_args()

    inicio = time.time()
    if args.mixto:
        rafaga(args, "registro", 20)
        rafaga(args, "compra", 5)
    else:
        rafaga(args, args.tipo, args.n)
    print(f"Listo: {resultados['ok']} aceptados, {resultados['error']} con error, "
          f"en {time.time() - inicio:.1f} s")


if __name__ == "__main__":
    main()
