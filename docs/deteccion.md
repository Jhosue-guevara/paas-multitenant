# Despliegue sin Dockerfile: framework y configuración

Cuando el repositorio conectado no tiene `Dockerfile` en la raíz, la plataforma detecta el
framework, completa la configuración de despliegue y genera el Dockerfile. No construye nada
hasta que el cliente lo revisa y pulsa **Desplegar**.

## Qué se detecta

Solo se leen archivos regulares de hasta 256 KB, sin seguir enlaces; nada del repositorio se
ejecuta.

| Evidencia | Framework | Pestaña |
|---|---|---|
| `artisan` o `laravel/framework` en `composer.json` | Laravel | Fullstack |
| `symfony/framework-bundle` en `composer.json` | Symfony | Backend |
| `Gemfile` con `gem "rails"` | Ruby on Rails | Fullstack |
| `manage.py` o `django` en las dependencias | Django | Backend |
| `flask` en `requirements.txt` o `pyproject.toml` | Flask | Backend |
| `next` en las dependencias de `package.json` | Next.js | Fullstack |
| `express` en las dependencias | Express | Backend |
| `vite`, o `react`/`react-scripts` | Vite, React | Frontend |
| solo `index.html`, sin otros manifiestos | HTML | Estático |
| sin framework reconocible | Node.js, Python, PHP, Go o Ruby genérico | Backend |

`detectar(carpeta)` mantiene su contrato (`lenguaje`, `evidencia`, `dockerfile`, `puerto`,
`notas`) y agrega `framework`, `grupo` y `config_por_omision`. El catálogo completo, con los
valores por omisión de cada framework, está en `FRAMEWORKS` (`panel/deteccion_lenguaje.py`).

## Configuración de despliegue

Cada framework trae valores por omisión que el cliente puede editar:

- **Construcción** (interruptor): comando de instalación y comando de construcción.
- **Arranque** (interruptor): comando de arranque y puerto de producción. Apagado, la salida se
  publica como sitio estático con `nginx:alpine` en el puerto 80.
- **Directorio de salida**: lo que se publica (`dist`, `public`, `.next`) o el binario de Go.

`generar_dockerfile(config)` escribe el Dockerfile:

- Dos etapas cuando la imagen de construcción y la final son distintas (PHP con `composer:2`
  y `php:8.3-apache`, Go con `golang:1.22-alpine` y `alpine:3.20`, sitios estáticos con nginx).
  Node, Python y Ruby usan una sola etapa, porque sus dependencias se instalan fuera de `/srv`
  y no pasarían de una etapa a la otra.
- Los comandos del cliente van en forma JSON (`RUN ["/bin/sh", "-c", "..."]`): no pueden romper
  la sintaxis del Dockerfile. Se rechazan comandos de más de 500 caracteres, con saltos de línea,
  NUL o heredocs (`<<`), una salida con `..` o absoluta, y puertos fuera de 1 a 65535.

El navegador genera la vista previa con el mismo algoritmo; una prueba compara los dos con `node`.
Al desplegar, el servidor vuelve a generar el Dockerfile a partir de la configuración: la vista
previa nunca se usa como fuente, salvo que el cliente haya editado el Dockerfile a mano.

## Flujo

1. El watcher clona el commit. Sin Dockerfile, guarda la propuesta en
   `/opt/paas/deteccion/<namespace>.json` (644) y el despliegue queda **esperando** aprobación.
2. En **Origen**, `base/origen/dockerfile` muestra las tarjetas de frameworks por pestaña con el
   detectado marcado, la configuración con "<framework>: valores por omisión aplicados", el
   Dockerfile generado (editable, con Descargar) y, a la derecha, el repositorio y su rama, el
   subdominio editable con la nota del certificado y el resumen. Si el repositorio todavía no se
   leyó, el cliente puede elegir el framework igual.
3. **Desplegar** escribe `dockerfile-aprobado.json` en la carpeta del cliente de la sesión: el
   repositorio y la rama salen de la conexión y de la propuesta, nunca del formulario. Además del
   Dockerfile guarda el framework, la configuración, si se editó a mano y el subdominio pedido.
4. El watcher lo valida otra vez (mismo repositorio y rama, hasta 64 KB, sin NUL), lo escribe como
   `Dockerfile` en el contexto y construye con `construir_desde_contexto`: el mismo analizador de
   imágenes ajenas y el mismo almacén aislado.
5. Los commits siguientes reutilizan el aprobado. Si el repositorio agrega su propio Dockerfile,
   ese tiene prioridad y la propuesta se retira.

Si no se reconoce ningún framework, la pantalla lo dice ("No reconocimos el framework") y el
cliente puede elegir uno o agregar su Dockerfile.

## Instalación

`panel/deteccion_lenguaje.py` va junto al watcher (`/opt/paas`) y también junto al panel, porque
la pantalla usa su catálogo y su generador. `panel/consola_deteccion.py` y `panel/marcas.py` van
junto al panel. La carpeta `/opt/paas/deteccion` la crea el watcher (755, archivos 644).
