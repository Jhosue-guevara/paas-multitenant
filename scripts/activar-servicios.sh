#!/usr/bin/env bash
# ============================================================
#  ACTIVAR LOS SERVICIOS NUEVOS DEL PaaS
#
#  El sincronizador copia archivos y unidades, pero no crea
#  usuarios ni enciende servicios. Este script hace esa parte.
#  Se puede correr varias veces: cada paso comprueba antes de
#  actuar. Termina con una comprobacion de cada pieza.
#
#  Uso:  sudo bash scripts/activar-servicios.sh
# ============================================================

set -uo pipefail

REPO="${PAAS_REPO:-/home/admin1/paas-multitenant}"
KC="sudo -u admin1 -H /usr/local/bin/kubectl"
HELM="sudo -u admin1 -H helm"
FALLAS=0

paso()  { printf '\n== %s\n' "$*"; }
ok()    { printf '   ok      %s\n' "$*"; }
aviso() { printf '   AVISO   %s\n' "$*"; }
falla() { printf '   FALLA   %s\n' "$*"; FALLAS=$((FALLAS + 1)); }

[ "$(id -u)" -eq 0 ] || { echo "Ejecute con sudo."; exit 1; }
cd "$REPO" || { echo "No existe $REPO"; exit 1; }

# ---------- 1. Programas que usan los servicios nuevos ----------
paso "Programas necesarios"
for p in git ssh ssh-keygen python3 helm; do
  command -v "$p" >/dev/null 2>&1 && ok "$p" || falla "falta $p (apt install git openssh-client)"
done

# ---------- 2. Usuarios y grupos ----------
paso "Usuarios y grupos"
getent group paas-registros >/dev/null || groupadd paas-registros
# Grupo propio de paas-lectura: kubeconfig-lectura.sh instala su carpeta y su
# kubeconfig como paas-lectura:paas-lectura.
getent group paas-lectura >/dev/null || groupadd -r paas-lectura
id paas-lectura >/dev/null 2>&1 || useradd -r -M -d /opt/paas-lectura -s /usr/sbin/nologin -g paas-registros paas-lectura
id -nG paas-lectura | grep -qw paas-lectura || usermod -aG paas-lectura paas-lectura
# El panel habla con el servicio de registros por su socket.
id -nG paas-cliente | grep -qw paas-registros || usermod -aG paas-registros paas-cliente
# El watcher y los servicios (paas-admin) leen lo que el panel deja en la carpeta
# de cada cliente (bases.json, tareas.json, ...), escrito con grupo paas-edicion.
id -nG paas-admin | grep -qw paas-edicion || usermod -aG paas-edicion paas-admin
# Y a la inversa: el watcher pone el grupo paas-cliente a cada carpeta y archivo
# de estado que crea (bases, tareas, catalogo); para eso debe pertenecer a el.
id -nG paas-admin | grep -qw paas-cliente || usermod -aG paas-cliente paas-admin
ok "usuario paas-lectura, grupos paas-lectura y paas-registros; paas-cliente en paas-registros"

# ---------- 3. Carpetas de estado y servicio de registros ----------
paso "Carpetas"
install -d -o paas-lectura -g paas-registros -m 750 /opt/paas-lectura
install -o paas-lectura -g paas-registros -m 750 panel/registros.py /opt/paas-lectura/registros.py
for d in previas facturacion alertas deteccion llaves catalogo; do
  install -d -o paas-admin -g paas-admin -m 755 "/opt/paas/$d"
done
for f in catalogo/*.json; do
  install -o paas-admin -g paas-admin -m 644 "$f" "/opt/paas/catalogo/$(basename "$f")"
done
# Estado con credenciales o salidas: solo paas-admin escribe y solo el grupo
# paas-cliente lee. El panel recibe ese grupo con SupplementaryGroups en su unidad.
# El setgid hace que lo que creen el watcher y los servicios herede el grupo; lo
# que ya existia con otro grupo se corrige aqui.
for d in bases tareas catalogo-estado; do
  install -d -o paas-admin -g paas-cliente -m 2750 "/opt/paas/$d"
  chgrp -R -h -P paas-cliente "/opt/paas/$d"
  find "/opt/paas/$d" -type d -exec chmod 2750 {} +
done
ok "/opt/paas-lectura, las carpetas de estado y las definiciones del catalogo"

# ---------- 3b. Todos los componentes, no solo los que cambiaron ----------
# Si una sincronizacion quedo a medias (por ejemplo, la que actualizo al propio
# sincronizador), esto deja el panel y los servicios completos.
paso "Componentes del panel y del administrador"
for f in panel.py deteccion.py facturacion.py tareas.py deteccion_lenguaje.py llaves.py marcas.py catalogo.py          $(cd panel && ls consola_*.py); do
  [ -f "panel/$f" ] && install -o paas-cliente -g paas-cliente -m 750 "panel/$f" "/var/lib/paas-web/$f"
done
(cd panel && find estatico -type d) | while read -r dir; do
  install -d -o paas-cliente -g paas-cliente -m 750 "/var/lib/paas-web/$dir"
done
(cd panel && find estatico -type f) | while read -r f; do
  install -o paas-cliente -g paas-cliente -m 640 "panel/$f" "/var/lib/paas-web/$f"
done
for f in watcher.py previas.py facturacion.py alertas.py tareas.py deteccion_lenguaje.py llaves.py catalogo.py marcas.py; do
  [ -f "panel/$f" ] && install -o paas-admin -g paas-admin -m 750 "panel/$f" "/opt/paas/$f"
done
ok "modulos del panel, imagenes e iconos, y servicios del administrador"

# Archivos que el panel dejo con 600 (mkstemp) antes de corregirlo: el watcher y
# los servicios no podian leerlos y los daban por invalidos.
# Carpetas de los clientes: el panel (grupo paas-edicion) crea archivos nuevos en
# ellas y el setgid hace que hereden el grupo, que el watcher puede leer.
# Corre como root sobre carpetas donde escribe el panel: nunca se siguen enlaces
# (un enlace plantado haria que root cambiara permisos de un archivo del sistema).
for d in /opt/paas/clientes/*/; do
  d="${d%/}"
  [ -L "$d" ] && continue
  [ -d "$d" ] || continue
  chgrp -h paas-edicion "$d" && chmod 2770 "$d"
done
for f in bases.json apps.json tareas.json previas.json revertir.json dockerfile-aprobado.json          llave-solicitud.json llave-comprobar.json; do
  find /opt/paas/clientes -mindepth 2 -maxdepth 2 -type f -name "$f" \
    -exec chgrp -h paas-edicion {} + -exec chmod 640 {} + 2>/dev/null
done
ok "carpetas de clientes 2770 paas-edicion; archivos del panel 640 legibles para el watcher"

# ---------- 4. cert-manager y manifiestos ----------
paso "cert-manager"
if $KC get crd certificates.cert-manager.io >/dev/null 2>&1; then
  ok "ya instalado"
else
  $HELM repo add jetstack https://charts.jetstack.io --force-update >/dev/null
  $HELM install cert-manager jetstack/cert-manager -n cert-manager --create-namespace \
    --set crds.enabled=true >/dev/null && ok "instalado" || falla "no se pudo instalar cert-manager"
  $KC -n cert-manager rollout status deploy/cert-manager-webhook --timeout=180s >/dev/null || true
fi

paso "Manifiestos 04 y 05 (emisor TLS y cuenta de solo lectura)"
for m in manifiestos/04-emisor-autofirmado.yaml manifiestos/05-lectura-registros.yaml; do
  $KC apply -f "$m" >/dev/null && ok "$(basename "$m")" || falla "no se pudo aplicar $(basename "$m")"
done

# ---------- 5. Kubeconfig de solo lectura ----------
paso "Kubeconfig del servicio de registros"
if bash scripts/kubeconfig-lectura.sh >/tmp/paas-kubeconfig.log 2>&1; then
  ok "generado y comprobado con kubectl auth can-i"
else
  falla "kubeconfig-lectura.sh fallo; vea /tmp/paas-kubeconfig.log"
fi

# ---------- 6. Servicios y timers ----------
paso "Servicios y timers"
cp systemd/*.service systemd/*.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now paas-registros >/dev/null 2>&1 && ok "paas-registros" || falla "paas-registros no arranco"
for t in paas-facturacion paas-alertas paas-tareas paas-llaves; do
  systemctl enable --now "$t.timer" >/dev/null 2>&1 && ok "$t.timer" || falla "$t.timer no arranco"
done
# El panel toma el grupo paas-registros y los modulos nuevos al reiniciarse.
systemctl restart paas-panel paas-watcher && ok "paas-panel y paas-watcher reiniciados"

# ---------- 7. Tareas de una sola vez ----------
paso "Limpieza del laboratorio anterior"
if $KC get deploy sitio-super-selectos -n super-selectos >/dev/null 2>&1; then
  $KC delete deploy/sitio-super-selectos svc/web-selectos -n super-selectos --ignore-not-found >/dev/null \
    && ok "borrados sitio-super-selectos y web-selectos" || falla "no se pudieron borrar"
else
  ok "sitio-super-selectos ya no existe"
fi

paso "Emisor de certificados en los values.yaml de los clientes"
if grep -l 'emisor: "letsencrypt-prod"' /opt/paas/clientes/*/values.yaml >/dev/null 2>&1; then
  sed -i 's/emisor: "letsencrypt-prod"/emisor: "paas-autofirmado"/' /opt/paas/clientes/*/values.yaml
  ok "cambiado a paas-autofirmado (el watcher los vuelve a desplegar)"
else
  ok "ninguno usa letsencrypt-prod"
fi

paso "Contraseña de la base de Simán"
ACTUAL=$($KC get secret postgres-cred -n almacenes-siman -o jsonpath='{.data.POSTGRES_PASSWORD}' 2>/dev/null | base64 -d 2>/dev/null)
if [ "$ACTUAL" = "CAMBIAR_ESTA_CLAVE" ]; then
  aviso "sigue siendo CAMBIAR_ESTA_CLAVE, que esta publicada en el historial del repositorio."
  aviso "No se cambia sola: la aplicacion de Siman puede tenerla en sus variables de entorno."
  aviso "Pasos en el README, seccion 'Contraseña de la base de Simán'."
else
  ok "ya no es la contraseña publicada"
fi

# ---------- 8. Comprobacion ----------
paso "Comprobacion"
for u in paas-panel paas-watcher paas-registros; do
  systemctl is-active --quiet "$u" && ok "$u activo" || falla "$u no esta activo (journalctl -u $u)"
done
for t in paas-facturacion paas-alertas paas-tareas paas-llaves paas-sync; do
  systemctl is-active --quiet "$t.timer" && ok "$t.timer activo" || falla "$t.timer no esta activo"
done
[ -S /run/paas-registros/registros.sock ] && ok "socket de registros" || falla "no existe /run/paas-registros/registros.sock"
curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8088/estatico/laboratorio.jpg | grep -q 200   && ok "el panel sirve las imagenes de la portada" || falla "el panel no sirve /estatico/laboratorio.jpg"
$KC get clusterissuer paas-autofirmado -o jsonpath='{.status.conditions[0].status}' 2>/dev/null | grep -q True \
  && ok "ClusterIssuer paas-autofirmado listo" || aviso "ClusterIssuer paas-autofirmado todavia no esta listo"

echo
if [ "$FALLAS" -eq 0 ]; then echo "Todo activo."; else echo "$FALLAS paso(s) con falla: revise los mensajes de arriba."; fi
exit "$FALLAS"
