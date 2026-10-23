# Equipos

Un proyecto puede tener varias personas, cada una con su propia cuenta y uno de
tres roles.

| Rol | Puede |
|---|---|
| Propietario | Todo: desplegar, configurar, ver y abrir la consola, facturación, miembros e invitaciones. |
| Desarrollador | Desplegar, ver registros, abrir la consola y editar la configuración. No ve facturación ni miembros. |
| Observador | Solo consulta. No puede guardar, redesplegar, revertir ni abrir la consola web. |

## Modelo

- `clientes.json` sigue siendo el registro de cuentas. La cuenta propietaria
  original del proyecto es la única con `namespace`, `archivo` y `plan`.
- Las cuentas invitadas llevan `"proyecto": "<cuenta original>"` y nada más del
  proyecto. El rol vive en `BASE/equipos/<proyecto>.json` (modo 600), que solo
  escribe el panel.
- Una cuenta sin `"proyecto"` (todas las anteriores a los equipos) es
  propietaria de su propio proyecto: no hace falta migrar nada.
- Una cuenta pertenece a un solo proyecto. El namespace, la carpeta y el plan
  salen siempre de esa membresía (`membresia()` y `_perfil()`), nunca de la
  petición. Así, un miembro de un proyecto no tiene ruta para llegar a otro.
- Quitar a un miembro borra su cuenta y cierra sus sesiones: la cuenta no servía
  para nada más.
- El proyecto no se puede quedar sin propietario: no se degrada ni se quita al
  último. La cuenta original no se quita, solo se le puede cambiar el rol.

## Permisos

Una sola tabla, `CAPACIDADES` en `panel.py`, decide qué puede cada rol:

- Toda petición que modifica pasa por `_cliente(form)`, que exige la capacidad
  (`modificar`, o `miembros` en Ajustes → Miembros) y responde 403 si falta.
- Cada pantalla del proyecto pide una capacidad (`capacidad_de()`): facturación
  pide `facturacion`; Miembros, `miembros`; la consola web, `consola`, porque
  abrir una terminal es una acción. Sin la capacidad, la respuesta es **403**
  con una página que explica el rol (no 404: la pantalla existe en el proyecto,
  lo que falta es el permiso).
- El menú y los botones ocultan lo que el rol no puede usar, pero la protección
  es del servidor.
- El administrador de la plataforma no es miembro de ningún proyecto.

## Invitaciones

- Ajustes → Miembros → Crear invitación, con un rol y un correo opcional.
- El enlace lleva un token aleatorio de 32 bytes. Se guarda solo su hash
  SHA-256; el token se muestra una vez al crear la invitación.
- Caduca a los 7 días (`PAAS_INVITACION_DIAS`) y sirve una sola vez. Se puede
  revocar mientras está pendiente. Hay un máximo de 20 pendientes por proyecto.
- `/invitacion/<token>` muestra el proyecto y el rol, y crea la cuenta nueva con
  la misma contraseña cifrada con scrypt que el resto. Los enlaces inválidos
  cuentan para el bloqueo por intentos de la IP, igual que el acceso.
- Correo: si el servidor tiene `PAAS_SMTP_HOST` (y opcionalmente
  `PAAS_SMTP_PUERTO` y `PAAS_SMTP_REMITENTE`), la invitación se envía. Si no, la
  pantalla lo dice y deja el enlace para copiarlo.
- La dirección del enlace sale de `PAAS_URL_PANEL` si está definida (recomendado
  detrás de Nginx), o del encabezado `Host` de la petición.

## Quién hizo cada cambio

- Antes de cada cambio, el panel escribe `actor.json` en la carpeta del proyecto
  con el usuario, la ruta y la fecha.
- El watcher lo lee al anotar la entrada del historial (cambio de
  configuración, redespliegue o reversión) y guarda `usuario`. Las entradas que
  vienen de un commit nuevo llevan `GitHub`.
- El historial muestra "por <usuario>". Los accesos a la consola web ya
  registran el usuario de la sesión.
- Si dos personas cambian algo en el mismo intervalo del watcher (unos
  segundos), la entrada lleva a la última. Un `actor.json` de más de un día, o
  con un usuario que no cumple el formato, se ignora.

## CLI

- `python3 panel.py --crear-cliente` crea la cuenta propietaria de un proyecto.
- `python3 panel.py --listar` muestra el rol y el proyecto de cada cuenta.
