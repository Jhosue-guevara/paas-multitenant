# Llaves de despliegue para repositorios privados

Un repositorio público se clona por https sin credenciales. Para uno privado,
la plataforma usa una **llave de despliegue**: un par SSH ed25519 por cliente y
por repositorio, con acceso de solo lectura.

## Flujo

1. En Origen y desencadenadores, el cliente marca que su repositorio es privado
   y pulsa **Generar llave de despliegue**. El panel deja
   `llave-solicitud.json` (`{"repositorio": "https://github.com/dueño/repo"}`)
   en la carpeta del cliente de la sesión.
2. El servicio `paas-llaves` (paas-admin, timer cada 15 s) toma la solicitud,
   valida la URL y resuelve el namespace por la carpeta, nunca por el archivo.
   Genera el par con `ssh-keygen -t ed25519` en un directorio temporal 700 de
   su `/tmp` privado y:
   - guarda la privada como Secret `paas-deploykey-<ns>-<id>` en el namespace
     `paas-plataforma`, con `kubectl apply -f -` por stdin;
   - escribe la pública, su huella y el estado en
     `/opt/paas/llaves/<ns>/<id>.json` (644), que lee el panel;
   - borra el directorio temporal, también si algo falla.
3. La consola muestra la llave pública con un botón **Copiar** y los pasos:
   en GitHub, **Settings → Deploy keys → Add deploy key**, pegar la llave y
   dejar **sin marcar** "Allow write access".
4. **Comprobar acceso** deja `llave-comprobar.json`. El servicio hace
   `git ls-remote` por SSH con la llave y marca el resultado: *verificada*
   o *sin acceso*, con el motivo ("La llave no está agregada o no tiene acceso
   al repositorio", "GitHub no respondió", ...). La conexión privada solo se
   guarda con la llave verificada.
5. El watcher clona y consulta la rama por SSH
   (`git@github.com:dueño/repo.git`) con esa llave.

`<id>` son los primeros 12 caracteres del SHA-256 de la URL normalizada. Una
llave por cliente y repositorio; regenerarla reemplaza el Secret y la pública
(hay que volver a agregarla en GitHub).

## Dónde vive la llave privada

- Solo en el Secret de `paas-plataforma`. No en el namespace del inquilino,
  donde cualquier pod del cliente podría montarla, ni en la carpeta del
  cliente, ni en la zona que lee el panel.
- Para cada clonado o `ls-remote`, el servicio la lee con
  `kubectl get secret -o jsonpath` a un archivo 600 en un directorio temporal
  700 y lo borra al terminar (`try/finally`). Nunca va en la línea de
  comandos ni en el historial.
- La consola nunca la muestra: solo la pública y su huella.

## SSH sin confiar a ciegas en el servidor

- `StrictHostKeyChecking=yes` con un `known_hosts` generado desde
  `https://api.github.com/meta` (campo `ssh_keys`), descargado por HTTPS con
  verificación de certificado y renovado cada 24 h. Las llaves de host no están
  escritas en el código.
- Si la API no responde y no hay una copia de menos de 7 días, no se conecta:
  nunca se acepta una llave de host nueva.
- `IdentitiesOnly=yes`, `BatchMode=yes`, `-F /dev/null` (sin configuración del
  usuario) y `ConnectTimeout=10`. Git corre con `protocol.allow=never`,
  `protocol.ssh.allow=always`, `core.symlinks=false` y sin ayudantes de
  credenciales.

## Por qué no una GitHub App

Una GitHub App daría acceso a varios repositorios con un clic, pero la
instalación necesita que GitHub pueda llegar al servidor:

- al instalarla, GitHub redirige al **Setup URL** o al **callback de OAuth**
  de la aplicación, que debe ser una URL pública;
- los avisos de cada push llegan por **webhook**, también a una URL pública.

Este servidor está en una red privada del laboratorio, sin entrada desde
Internet, así que ninguna de esas dos cosas puede funcionar. Una llave de
despliegue no necesita callback ni webhook: la conexión la inicia siempre la
plataforma, el acceso es de solo lectura y por un único repositorio, y el
dueño la revoca desde Settings → Deploy keys cuando quiera.

## Instalación

```bash
sudo install -o paas-admin -g paas-admin -m 750 panel/llaves.py /opt/paas/llaves.py
sudo install -d -o paas-admin -g paas-admin -m 755 /opt/paas/llaves
sudo install -o paas-cliente -g paas-cliente -m 750 panel/consola_llaves.py /var/lib/paas-web/
sudo cp systemd/paas-llaves.service systemd/paas-llaves.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now paas-llaves.timer
```

El servidor necesita `ssh-keygen` y el cliente `ssh` (paquete openssh-client).
El namespace `paas-plataforma` ya lo crea `manifiestos/05-lectura-registros.yaml`.
