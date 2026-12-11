#!/usr/bin/env python3
"""
Crea el Deployment del consumidor (worker-eventos) a partir del Deployment
de la aplicacion: misma imagen y mismas credenciales de base de datos, pero
otro comando de arranque, sin puertos ni sondas HTTP, y con el ConfigMap
eventos-config.

Uso:
  python3 crear-worker.py super-selectos tienda-selectos 0 php /var/www/worker/worker.php
  python3 crear-worker.py almacenes-siman tienda-siman 1 python worker.py
"""
import json
import os
import subprocess
import sys

if len(sys.argv) < 5:
    sys.exit(__doc__)

ns, app, replicas, comando = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4:]

origen = json.loads(subprocess.check_output(
    ["kubectl", "get", "deploy", app, "-n", ns, "-o", "json"]))
plantilla = origen["spec"]["template"]["spec"]
c = dict(plantilla["containers"][0])

if "traefik/whoami" in c.get("image", ""):
    sys.exit(f"{app} todavia usa la imagen de ejemplo: despliegue primero el repositorio.")

for clave in ("ports", "livenessProbe", "readinessProbe", "startupProbe", "args"):
    c.pop(clave, None)
c["name"] = "worker"
c["command"] = comando
c["envFrom"] = list(c.get("envFrom", [])) + [{"configMapRef": {"name": "eventos-config"}}]
c["resources"] = {"requests": {"cpu": "50m", "memory": "64Mi"},
                  "limits": {"cpu": "200m", "memory": "128Mi"}}

spec = {k: v for k, v in plantilla.items() if k in ("volumes", "securityContext", "imagePullSecrets")}
spec["containers"] = [c]
spec["terminationGracePeriodSeconds"] = 5

worker = {
    "apiVersion": "apps/v1",
    "kind": "Deployment",
    "metadata": {"name": "worker-eventos", "namespace": ns, "labels": {"app": "worker-eventos"}},
    "spec": {
        "replicas": replicas,
        "selector": {"matchLabels": {"app": "worker-eventos"}},
        "template": {"metadata": {"labels": {"app": "worker-eventos"}}, "spec": spec},
    },
}

destino = os.path.join(os.path.dirname(os.path.abspath(__file__)), f"worker-{ns}.json")
with open(destino, "w") as f:
    json.dump(worker, f, indent=2)
subprocess.run(["kubectl", "apply", "-f", destino], check=True)
print(f"Guardado en {destino}  (imagen {c['image']})")
