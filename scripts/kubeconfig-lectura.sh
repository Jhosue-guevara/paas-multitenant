#!/usr/bin/env bash
# ============================================================
#  KUBECONFIG DE SOLO LECTURA PARA EL SERVICIO DE REGISTROS
#
#  Copia el token de la cuenta paas-lectura (manifiestos/05) a
#  /opt/paas-lectura/kubeconfig, que solo puede leer paas-lectura.
#  Apunta al API server actual: en minikube la IP puede cambiar al
#  reiniciar, por eso scripts/reparar.sh lo vuelve a ejecutar.
#
#  Es idempotente: se puede correr las veces que haga falta.
#  Uso:  sudo scripts/kubeconfig-lectura.sh
# ============================================================

set -euo pipefail

KC="${PAAS_KUBECTL_ADMIN:-sudo -u admin1 -H /usr/local/bin/kubectl}"
KUBECTL="${PAAS_KUBECTL:-/usr/local/bin/kubectl}"
DESTINO_DIR="/opt/paas-lectura"
DESTINO="$DESTINO_DIR/kubeconfig"
NS="paas-plataforma"
SECRET="paas-lectura-token"

if [ "$(id -u)" -ne 0 ]; then
  echo "Ejecutelo con sudo." >&2
  exit 1
fi
id paas-lectura >/dev/null 2>&1 || { echo "Falta el usuario paas-lectura (ver README)." >&2; exit 1; }

# El controlador de tokens tarda unos segundos en llenar el Secret recien creado.
TOKEN=""
for _ in $(seq 1 30); do
  TOKEN=$($KC -n "$NS" get secret "$SECRET" -o jsonpath='{.data.token}' 2>/dev/null || true)
  [ -n "$TOKEN" ] && break
  sleep 2
done
[ -n "$TOKEN" ] || { echo "El Secret $NS/$SECRET no tiene token; aplique manifiestos/05-lectura-registros.yaml." >&2; exit 1; }
CA=$($KC -n "$NS" get secret "$SECRET" -o jsonpath='{.data.ca\.crt}')
SERVIDOR=$($KC config view --minify -o jsonpath='{.clusters[0].cluster.server}')
[ -n "$SERVIDOR" ] || { echo "No se pudo leer la direccion del API server." >&2; exit 1; }

install -d -o paas-lectura -g paas-lectura -m 750 "$DESTINO_DIR"
TMP=$(mktemp "$DESTINO_DIR/.kubeconfig.XXXXXX")
trap 'rm -f "$TMP"' EXIT
cat >"$TMP" <<EOF
apiVersion: v1
kind: Config
clusters:
  - name: paas
    cluster:
      server: $SERVIDOR
      certificate-authority-data: $CA
users:
  - name: paas-lectura
    user:
      token: $(printf '%s' "$TOKEN" | base64 -d)
contexts:
  - name: paas-lectura
    context:
      cluster: paas
      user: paas-lectura
current-context: paas-lectura
EOF
chown paas-lectura:paas-lectura "$TMP"
chmod 600 "$TMP"
mv -f "$TMP" "$DESTINO"
trap - EXIT
echo "Escrito $DESTINO (servidor $SERVIDOR)"

# Comprobacion: lo que debe poder hacer, y lo que no.
puede() {
  sudo -u paas-lectura "$KUBECTL" --kubeconfig "$DESTINO" auth can-i "$@" 2>/dev/null || true
}
FALLOS=0
# Cada linea dice que se espera y que respondio el cluster. "ok" significa que
# la respuesta es la esperada: PERMITIDO en lo que el servicio necesita y
# DENEGADO en lo que no. Una respuesta vacia (kubectl no pudo preguntar) es
# FALLO, nunca se toma como denegado.
esperar() {   # esperar <si|no> <descripcion> <args de can-i...>
  local quiero="$1" texto="$2"; shift 2
  local hay; hay=$(puede "$@")
  local dice="sin respuesta"
  [ "$hay" = yes ] && dice="PERMITIDO"
  [ "$hay" = no ] && dice="DENEGADO"
  if { [ "$quiero" = si ] && [ "$hay" = yes ]; } || { [ "$quiero" = no ] && [ "$hay" = no ]; }; then
    printf '   ok     %-9s %s\n' "$dice" "$texto"
  else
    printf '   FALLO  %-9s %s (se esperaba %s)\n' "$dice" "$texto" \
      "$([ "$quiero" = si ] && echo PERMITIDO || echo DENEGADO)"
    FALLOS=1
  fi
}
esperar si "leer registros en almacenes-siman"   get pods --subresource=log -n almacenes-siman
esperar si "listar pods en super-selectos"       list pods -n super-selectos
esperar si "leer registros del Ingress"          get pods --subresource=log -n ingress-nginx
esperar no "leer registros en kube-system"       get pods --subresource=log -n kube-system
esperar no "borrar pods de un inquilino"         delete pods -n almacenes-siman
esperar si "abrir consola en almacenes-siman"   create pods --subresource=exec -n almacenes-siman
esperar si "abrir consola en super-selectos"    create pods --subresource=exec -n super-selectos
esperar no "abrir consola en kube-system"       create pods --subresource=exec -n kube-system
esperar no "abrir consola en el Ingress"        create pods --subresource=exec -n ingress-nginx
esperar no "abrir consola en paas-plataforma"   create pods --subresource=exec -n paas-plataforma
esperar no "adjuntarse a un pod (attach)"       create pods --subresource=attach -n almacenes-siman
esperar no "leer secrets de un inquilino"        get secrets -n almacenes-siman
exit "$FALLOS"
