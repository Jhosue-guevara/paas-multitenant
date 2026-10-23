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
DESTINO_LECTURA="/opt/paas-lectura"
CHART_DESTINO="/opt/paas/charts/paas-app-chart"

registrar() {
  printf '[%s] %s\n' "$(date '+%d/%m/%Y %H:%M:%S')" "$*" | tee -a "$BITACORA"
}

cd "$REPO" 2>/dev/null || { registrar "ERROR: no existe $REPO"; exit 1; }

if [ -n "${PAAS_SYNC_ANTES:-}" ]; then
  # Segunda pasada: la primera ya trajo los cambios y este es el script nuevo.
  ANTES="$PAAS_SYNC_ANTES"
  DESPUES=$(git rev-parse HEAD 2>/dev/null)
else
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

  # Si cambio este mismo script, bash sigue ejecutando la copia vieja que ya
  # tenia abierta. Se relanza el nuevo para que aplique los cambios con su logica.
  if git diff --name-only "$ANTES" "$DESPUES" 2>/dev/null | grep -qx "scripts/sincronizador.sh"; then
    registrar "   el sincronizador cambio: se relanza la version nueva"
    PAAS_SYNC_ANTES="$ANTES" exec bash "$REPO/scripts/sincronizador.sh"
  fi
fi

CAMBIADOS=$(git diff --name-only "$ANTES" "$DESPUES" 2>/dev/null)
reaccionar() { echo "$CAMBIADOS" | grep -q "^$1"; }

# ---------- 3. Aplicar segun lo que cambio ----------
HUBO_ALGO=0

# Primero las unidades de systemd: los reinicios de abajo deben arrancar los
# servicios ya con su unidad nueva (grupos, variables, permisos).
if reaccionar "systemd/"; then
  registrar "Actualizando unidades de systemd"
  cp systemd/*.service systemd/*.timer /etc/systemd/system/ 2>/dev/null
  systemctl daemon-reload
  registrar "   unidades recargadas"
  # Los timers nuevos se activan a mano una vez (ver README): el
  # sincronizador no enciende servicios que el administrador no pidio.
  HUBO_ALGO=1
fi

# Componentes del panel (paas-cliente): el nucleo, las pantallas consola_*.py,
# las imagenes de la portada y los modulos de solo lectura que esas pantallas
# importan (facturacion, tareas, deteccion de lenguaje, llaves).
MODULOS_PANEL="panel.py deteccion.py facturacion.py tareas.py deteccion_lenguaje.py llaves.py marcas.py catalogo.py"
# Servicios del administrador (paas-admin): el watcher y lo que importa, y los
# servicios con timer propio (facturacion, alertas, tareas, llaves).
MODULOS_ADMIN="watcher.py previas.py facturacion.py alertas.py tareas.py deteccion_lenguaje.py llaves.py catalogo.py marcas.py"

cambio_panel=0
for f in $MODULOS_PANEL; do reaccionar "panel/$f" && cambio_panel=1; done
reaccionar "panel/consola_" && cambio_panel=1
reaccionar "panel/estatico/" && cambio_panel=1
if [ "$cambio_panel" -eq 1 ]; then
  registrar "Actualizando el panel de autoservicio"
  for f in $MODULOS_PANEL panel/consola_*.py; do
    f=$(basename "$f")
    [ -f "panel/$f" ] && install -o paas-cliente -g paas-cliente -m 750 "panel/$f" "$DESTINO_PANEL/$f"
  done
  # Imagenes de la portada y los iconos de marca (estatico/iconos/).
  (cd panel && find estatico -type d) | while read -r dir; do
    install -d -o paas-cliente -g paas-cliente -m 750 "$DESTINO_PANEL/$dir"
  done
  (cd panel && find estatico -type f) | while read -r f; do
    install -o paas-cliente -g paas-cliente -m 640 "panel/$f" "$DESTINO_PANEL/$f"
  done
  if systemctl is-enabled --quiet paas-panel 2>/dev/null; then
    systemctl restart paas-panel && registrar "   paas-panel reiniciado"
  else
    registrar "   AVISO: paas-panel no esta habilitado en systemd"
  fi
  HUBO_ALGO=1
fi

cambio_admin=0
for f in $MODULOS_ADMIN; do reaccionar "panel/$f" && cambio_admin=1; done
if [ "$cambio_admin" -eq 1 ]; then
  registrar "Actualizando los servicios del administrador"
  for f in $MODULOS_ADMIN; do
    [ -f "panel/$f" ] && install -o paas-admin -g paas-admin -m 750 "panel/$f" "$DESTINO_ADMIN/$f"
  done
  # Estado que el panel solo lee: 755/644, o 2750 con grupo paas-cliente
  # cuando guarda credenciales o salidas que no deben ver otros usuarios.
  for d in previas facturacion alertas deteccion llaves catalogo; do
    install -d -o paas-admin -g paas-admin -m 755 "$DESTINO_ADMIN/$d"
  done
  for d in bases tareas catalogo-estado; do
    install -d -o paas-admin -g paas-cliente -m 2750 "$DESTINO_ADMIN/$d"
  done
  if systemctl is-enabled --quiet paas-watcher 2>/dev/null; then
    systemctl restart paas-watcher && registrar "   paas-watcher reiniciado"
  fi
  HUBO_ALGO=1
fi

# Definiciones del catalogo: el repositorio trae las de ejemplo; el administrador
# puede agregar otras en /opt/paas/catalogo sin que el sincronizador las borre.
if reaccionar "catalogo/"; then
  registrar "Actualizando las definiciones del catalogo"
  install -d -o paas-admin -g paas-admin -m 755 "$DESTINO_ADMIN/catalogo"
  for f in catalogo/*.json; do
    [ -f "$f" ] && install -o paas-admin -g paas-admin -m 644 "$f" "$DESTINO_ADMIN/catalogo/$(basename "$f")"
  done
  HUBO_ALGO=1
fi

if reaccionar "panel/registros.py"; then
  registrar "Actualizando el servicio de registros"
  if id paas-lectura >/dev/null 2>&1; then
    install -d -o paas-lectura -g paas-lectura -m 750 "$DESTINO_LECTURA"
    install -o paas-lectura -g paas-lectura -m 750 panel/registros.py "$DESTINO_LECTURA/registros.py"
    if systemctl is-enabled --quiet paas-registros 2>/dev/null; then
      systemctl restart paas-registros && registrar "   paas-registros reiniciado"
    else
      registrar "   AVISO: paas-registros no esta habilitado en systemd"
    fi
  else
    registrar "   AVISO: falta el usuario paas-lectura, no se instala (ver README)"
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


if [ "$HUBO_ALGO" -eq 0 ]; then
  registrar "Los cambios no afectan a ningun componente desplegado"
fi

registrar "Sincronizacion terminada en ${DESPUES:0:7}"
exit 0
