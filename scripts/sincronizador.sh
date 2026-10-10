#!/usr/bin/env bash
# ============================================================
#  SINCRONIZADOR DEL PaaS
#
#  Consulta el repositorio, y si hay cambios nuevos los aplica
#  al servidor: copia los archivos a su sitio, reinicia lo que
#  haga falta y vuelve a desplegar lo que corresponda.
#
#  Como el servidor tiene IP privada, GitHub no puede avisarle
#  por webhook. El servidor pregunta, en lugar de esperar.
#
#  Lo invoca systemd cada minuto (paas-sync.timer).
# ============================================================

set -uo pipefail

REPO="${PAAS_REPO:-/home/admin1/paas-multitenant}"
RAMA="${PAAS_RAMA:-main}"
BITACORA="${PAAS_LOG:-/var/log/paas-sync.log}"

DESTINO_PANEL="/var/lib/paas-web"
DESTINO_ADMIN="/opt/paas"
CHART_DESTINO="/opt/paas/charts/paas-app-chart"

registrar() {
  printf '[%s] %s\n' "$(date '+%d/%m/%Y %H:%M:%S')" "$*" | tee -a "$BITACORA"
}

cd "$REPO" 2>/dev/null || { registrar "ERROR: no existe $REPO"; exit 1; }

# ---------- 1. Consultar el repositorio ----------
ANTES=$(git rev-parse HEAD 2>/dev/null)
git fetch --quiet origin "$RAMA" 2>>"$BITACORA" || { registrar "ERROR: no se pudo consultar origin"; exit 1; }
DESPUES=$(git rev-parse "origin/$RAMA" 2>/dev/null)

if [ "$ANTES" = "$DESPUES" ]; then
  exit 0                      # sin novedades, salida silenciosa
fi

registrar "============================================================"
registrar "Cambios detectados: ${ANTES:0:7} -> ${DESPUES:0:7}"
git log --oneline "$ANTES..$DESPUES" 2>/dev/null | while read -r l; do registrar "   $l"; done

# ---------- 2. Traer los cambios ----------
# reset --hard evita conflictos si alguien edito en el servidor:
# la verdad vive en el repositorio, no en la maquina.
if ! git reset --hard "origin/$RAMA" --quiet 2>>"$BITACORA"; then
  registrar "ERROR: no se pudo actualizar el arbol de trabajo"
  exit 1
fi

CAMBIADOS=$(git diff --name-only "$ANTES" "$DESPUES" 2>/dev/null)
reaccionar() { echo "$CAMBIADOS" | grep -q "^$1"; }

# ---------- 3. Aplicar segun lo que cambio ----------
HUBO_ALGO=0

if reaccionar "panel/panel.py" || reaccionar "panel/deteccion.py"; then
  registrar "Actualizando el panel de autoservicio"
  install -o paas-cliente -g paas-cliente -m 750 panel/panel.py "$DESTINO_PANEL/panel.py"
  install -o paas-cliente -g paas-cliente -m 750 panel/deteccion.py "$DESTINO_PANEL/deteccion.py"
  if systemctl is-enabled --quiet paas-panel 2>/dev/null; then
    systemctl restart paas-panel && registrar "   paas-panel reiniciado"
  else
    registrar "   AVISO: paas-panel no esta habilitado en systemd"
  fi
  HUBO_ALGO=1
fi

if reaccionar "panel/watcher.py"; then
  registrar "Actualizando el servicio de despliegue"
  install -o paas-admin -g paas-admin -m 750 panel/watcher.py "$DESTINO_ADMIN/watcher.py"
  if systemctl is-enabled --quiet paas-watcher 2>/dev/null; then
    systemctl restart paas-watcher && registrar "   paas-watcher reiniciado"
  fi
  HUBO_ALGO=1
fi

if reaccionar "chart/"; then
  registrar "Actualizando la plantilla de Helm"
  rm -rf "$CHART_DESTINO"
  cp -r chart/paas-app-chart "$CHART_DESTINO"
  chown -R paas-admin:paas-admin "$CHART_DESTINO"
  chmod 750 "$CHART_DESTINO"
  find "$CHART_DESTINO" -type f -exec chmod 640 {} \;

  if sudo -u paas-admin HOME="$DESTINO_ADMIN" helm lint "$CHART_DESTINO" >/dev/null 2>&1; then
    registrar "   plantilla valida"
    # Forzar que el watcher redespliegue a todos los clientes
    rm -f "$DESTINO_ADMIN/estado.json"
    registrar "   se solicito redesplegar a todos los clientes"
  else
    registrar "   ERROR: la plantilla no pasa helm lint, no se redespliega"
  fi
  HUBO_ALGO=1
fi

if reaccionar "manifiestos/"; then
  registrar "Aplicando manifiestos de gobernanza"
  for m in manifiestos/*.yaml; do
    if sudo -u admin1 HOME=/home/admin1 kubectl apply -f "$m" >>"$BITACORA" 2>&1; then
      registrar "   aplicado $(basename "$m")"
    else
      registrar "   ERROR al aplicar $(basename "$m")"
    fi
  done
  HUBO_ALGO=1
fi

if reaccionar "systemd/"; then
  registrar "Actualizando unidades de systemd"
  cp systemd/*.service systemd/*.timer /etc/systemd/system/ 2>/dev/null
  systemctl daemon-reload
  registrar "   unidades recargadas"
  HUBO_ALGO=1
fi

if [ "$HUBO_ALGO" -eq 0 ]; then
  registrar "Los cambios no afectan a ningun componente desplegado"
fi

registrar "Sincronizacion terminada en ${DESPUES:0:7}"
exit 0
