"""
Deteccion del lenguaje de un repositorio sin Dockerfile.

Inspecciona solo los archivos de la raiz (y public/ para PHP) y propone un
Dockerfile. No ejecuta nada del repositorio: lee archivos regulares, sin
seguir enlaces y con tope de tamano. El Dockerfile propuesto lo revisa el
cliente antes de construir y despues pasa por el mismo analizador
(referencias_ajenas) y el mismo almacen aislado que cualquier otro.

    detectar(carpeta) -> {"lenguaje", "evidencia", "dockerfile", "puerto", "notas",
                          "framework", "grupo", "config_por_omision"} | None
    detectar_framework(carpeta) -> (id, evidencia) | (None, [])
    generar_dockerfile(config) -> str        (config validada con validar_config)

FRAMEWORKS es el catalogo que usa la pantalla de Origen: cada framework trae
sus valores por omision (instalar, construir, arrancar, puerto, salida y los
interruptores de construccion y arranque). Con esos valores, editados o no
por el cliente, generar_dockerfile escribe el Dockerfile que se le muestra.
"""

import os
import re
import json
import stat

MAX_ARCHIVO = 256 * 1024
NOMBRE_PY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
APP_PY = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(Flask|FastAPI)\s*\(", re.M)


def _leer(ruta):
    """Texto de un archivo regular de la raiz, o None. Sin seguir enlaces."""
    banderas = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_BINARY", 0))
    try:
        fd = os.open(ruta, banderas)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_ARCHIVO:
            return None
        return os.read(fd, MAX_ARCHIVO + 1).decode("utf-8", "replace")
    finally:
        os.close(fd)


def _existe(carpeta, nombre):
    try:
        return stat.S_ISREG(os.lstat(os.path.join(carpeta, nombre)).st_mode)
    except OSError:
        return False


def _php_en(carpeta, sub=""):
    base = os.path.join(carpeta, sub) if sub else carpeta
    try:
        nombres = os.listdir(base)
    except OSError:
        return []
    return sorted(os.path.join(sub, n) if sub else n for n in nombres
                  if n.lower().endswith(".php") and _existe(base, n))[:5]


def _paquetes_python(texto):
    nombres = set()
    for linea in (texto or "").splitlines():
        linea = linea.split("#", 1)[0].strip()
        if not linea or linea.startswith("-"):
            continue
        m = re.match(r"([A-Za-z0-9_.\-]+)", linea)
        if m:
            nombres.add(m.group(1).lower().replace("_", "-"))
    return nombres


def _python(carpeta):
    evidencia = [n for n in ("requirements.txt", "pyproject.toml") if _existe(carpeta, n)]
    if not evidencia:
        return None
    notas = []
    req = _leer(os.path.join(carpeta, "requirements.txt")) if "requirements.txt" in evidencia else None
    pyproject = _leer(os.path.join(carpeta, "pyproject.toml")) if "pyproject.toml" in evidencia else ""
    paquetes = _paquetes_python(req) | {p.lower() for p in re.findall(r'"([A-Za-z0-9_.\-]+)', pyproject or "")}
    # Archivo y objeto de la aplicacion: el primero que defina Flask(...) o FastAPI(...).
    modulo, objeto, marco = None, None, None
    for nombre in ("app.py", "main.py", "wsgi.py", "servidor.py", "server.py"):
        texto = _leer(os.path.join(carpeta, nombre))
        if texto is None:
            continue
        m = APP_PY.search(texto)
        if m:
            modulo, objeto, marco = nombre[:-3], m.group(1), m.group(2)
            break
        if modulo is None:
            modulo = nombre[:-3]
    if req is not None:
        instalar = "COPY requirements.txt .\nRUN pip install --no-cache-dir -r requirements.txt\nCOPY . .\n"
    else:
        instalar = "COPY . .\nRUN pip install --no-cache-dir .\n"
    if objeto and marco == "FastAPI" and "uvicorn" in paquetes:
        cmd = '["uvicorn", "%s:%s", "--host", "0.0.0.0", "--port", "8000"]' % (modulo, objeto)
    elif objeto and "gunicorn" in paquetes:
        cmd = '["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "2", "%s:%s"]' % (modulo, objeto)
    elif modulo:
        cmd = '["python", "%s.py"]' % modulo
        notas.append("Se ejecuta %s.py con python. Si usa un servidor WSGI, agregue gunicorn a "
                     "requirements.txt y ajuste el comando." % modulo)
    else:
        cmd = '["python", "app.py"]'
        notas.append("No se encontró app.py, main.py ni wsgi.py: ajuste el comando final (CMD).")
    if objeto is None and modulo:
        notas.append("No se encontró una aplicación Flask o FastAPI en %s.py; revise el comando." % modulo)
    notas.append("La aplicación debe escuchar en 0.0.0.0:8000.")
    dockerfile = ("# Generado por la plataforma a partir de %s. Revíselo antes de aprobarlo.\n"
                  "FROM python:3.12-slim\n"
                  "ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1\n"
                  "WORKDIR /srv\n"
                  "%s"
                  "EXPOSE 8000\n"
                  "CMD %s\n" % (" y ".join(evidencia), instalar, cmd))
    return {"lenguaje": "Python", "evidencia": evidencia, "dockerfile": dockerfile, "puerto": 8000,
            "notas": notas}


def _node(carpeta):
    if not _existe(carpeta, "package.json"):
        return None
    try:
        paquete = json.loads(_leer(os.path.join(carpeta, "package.json")) or "")
    except ValueError:
        paquete = None
    if not isinstance(paquete, dict):
        return {"lenguaje": None, "evidencia": ["package.json"], "dockerfile": "", "puerto": 0,
                "notas": ["package.json no es un JSON válido."]}
    scripts = paquete.get("scripts") if isinstance(paquete.get("scripts"), dict) else {}
    evidencia = ["package.json"]
    lock = _existe(carpeta, "package-lock.json")
    if lock:
        evidencia.append("package-lock.json")
    notas = []
    if "start" not in scripts:
        notas.append('package.json no tiene un script "start": agréguelo o ajuste el comando final.')
    notas.append("La aplicación debe escuchar en el puerto de la variable PORT (3000).")
    if "build" in scripts:
        instalar = ("COPY package*.json ./\nRUN %s\nCOPY . .\nRUN npm run build && npm prune --omit=dev\n"
                    % ("npm ci" if lock else "npm install"))
    else:
        instalar = "COPY package*.json ./\nRUN %s\nCOPY . .\n" % (
            "npm ci --omit=dev" if lock else "npm install --omit=dev")
    dockerfile = ("# Generado por la plataforma a partir de package.json. Revíselo antes de aprobarlo.\n"
                  "FROM node:20-alpine\n"
                  "ENV NODE_ENV=production PORT=3000\n"
                  "WORKDIR /srv\n"
                  "%s"
                  "EXPOSE 3000\n"
                  'CMD ["npm", "start"]\n' % instalar)
    return {"lenguaje": "Node.js", "evidencia": evidencia, "dockerfile": dockerfile, "puerto": 3000,
            "notas": notas}


def _php(carpeta):
    composer = _existe(carpeta, "composer.json")
    archivos = _php_en(carpeta) or _php_en(carpeta, "public")
    if not composer and not archivos:
        return None
    evidencia = (["composer.json"] if composer else []) + archivos[:3]
    publico = _existe(os.path.join(carpeta, "public"), "index.php")
    lineas = ["# Generado por la plataforma a partir de %s. Revíselo antes de aprobarlo."
              % ", ".join(evidencia)]
    if composer:
        lineas += ["FROM composer:2 AS dependencias", "WORKDIR /app", "COPY . .",
                   "RUN composer install --no-dev --no-interaction --prefer-dist --optimize-autoloader", ""]
    lineas += ["FROM php:8.3-apache", "RUN a2enmod rewrite"]
    if publico:
        lineas += ["ENV APACHE_DOCUMENT_ROOT=/var/www/html/public",
                   "RUN sed -ri -e 's!/var/www/html!${APACHE_DOCUMENT_ROOT}!g' "
                   "/etc/apache2/sites-available/*.conf"]
    lineas += ["COPY --from=dependencias /app /var/www/html" if composer else "COPY . /var/www/html",
               "RUN chown -R www-data:www-data /var/www/html", "EXPOSE 80", ""]
    notas = ["Apache sirve la aplicación en el puerto 80."]
    if publico:
        notas.append("Se usa public/ como raíz del sitio porque contiene index.php.")
    notas.append("Si su aplicación usa extensiones (pdo_mysql, gd...), agréguelas con "
                 "docker-php-ext-install antes de aprobar.")
    return {"lenguaje": "PHP", "evidencia": evidencia, "dockerfile": "\n".join(lineas), "puerto": 80,
            "notas": notas}


def _go(carpeta):
    if not _existe(carpeta, "go.mod"):
        return None
    dockerfile = ("# Generado por la plataforma a partir de go.mod. Revíselo antes de aprobarlo.\n"
                  "FROM golang:1.22-alpine AS compilacion\n"
                  "WORKDIR /src\n"
                  "COPY go.mod go.sum* ./\n"
                  "RUN go mod download\n"
                  "COPY . .\n"
                  "RUN CGO_ENABLED=0 go build -trimpath -ldflags=\"-s -w\" -o /app .\n"
                  "\n"
                  "FROM alpine:3.20\n"
                  "RUN apk add --no-cache ca-certificates\n"
                  "COPY --from=compilacion /app /app\n"
                  "EXPOSE 8080\n"
                  'ENTRYPOINT ["/app"]\n')
    return {"lenguaje": "Go", "evidencia": ["go.mod"], "dockerfile": dockerfile, "puerto": 8080,
            "notas": ["Se compila el paquete de la raíz (go build .). La aplicación debe escuchar "
                      "en el puerto 8080."]}


# El orden resuelve los repositorios mixtos: un proyecto PHP o Python suele
# traer un package.json solo para compilar recursos del navegador.
DETECTORES = (_php, _go, _python, _node)


def detectar(carpeta):
    """La propuesta para el primer lenguaje reconocido, o None si no hay ninguno."""
    encontrados = []
    for detector in DETECTORES:
        p = detector(carpeta)
        if p is not None:
            encontrados.append(p)
    validos = [p for p in encontrados if p.get("lenguaje")]
    if not validos:
        return None
    elegido = validos[0]
    otros = [p["lenguaje"] for p in validos[1:]]
    if otros:
        elegido["notas"].append("También hay archivos de %s; se eligió %s. Si no es correcto, edite el "
                                "Dockerfile." % (", ".join(otros), elegido["lenguaje"]))
    fw, evidencia_fw = detectar_framework(carpeta)
    if fw is None or POR_ID[fw]["lenguaje"] != LENGUAJE_DE.get(elegido["lenguaje"]):
        fw, evidencia_fw = GENERICO_POR_LENGUAJE.get(elegido["lenguaje"]), []
    if fw is not None:
        elegido["framework"] = fw
        elegido["grupo"] = POR_ID[fw]["grupo"]
        elegido["config_por_omision"] = config_para(fw, carpeta)
        for x in evidencia_fw:
            if x not in elegido["evidencia"]:
                elegido["evidencia"].append(x)
    return elegido


# ------------------------------------------------------------ catalogo de frameworks
# Imagen de construccion e imagen final por lenguaje. Cuando son distintas
# (PHP con composer, Go, sitios estaticos) el Dockerfile tiene dos etapas;
# cuando son la misma (Node, Python, Ruby) una sola, porque las dependencias
# que se instalan fuera de /srv no pasarian de una etapa a la otra.
IMAGENES = {
    "node": ("node:20-alpine", "node:20-alpine"),
    "python": ("python:3.12-slim", "python:3.12-slim"),
    "php": ("composer:2", "php:8.3-apache"),
    "ruby": ("ruby:3.3-slim", "ruby:3.3-slim"),
    "go": ("golang:1.22-alpine", "alpine:3.20"),
    "estatico": ("nginx:alpine", "nginx:alpine"),
}
LENGUAJES = {"node": "Node.js", "python": "Python", "php": "PHP", "ruby": "Ruby", "go": "Go",
             "estatico": "HTML"}
LENGUAJE_DE = {"Node.js": "node", "Python": "python", "PHP": "php", "Go": "go"}
GRUPOS = [("frontend", "Frontend"), ("backend", "Backend"), ("fullstack", "Fullstack"),
          ("estatico", "Estático")]
PIP = "pip install --no-cache-dir -r requirements.txt"
COMPOSER = "composer install --no-dev --optimize-autoloader --no-interaction"


# Slug del icono de marca (Simple Icons, panel/estatico/iconos) para la tarjeta.
ICONOS = {"react": "react", "vite": "vite", "express": "express", "django": "django", "flask": "flask",
          "symfony": "symfony", "node": "nodedotjs", "python": "python", "php": "php", "go": "go",
          "ruby": "ruby", "nextjs": "nextdotjs", "laravel": "laravel", "rails": "rubyonrails", "html": "html5"}


def _fw(id_, nombre, grupo, lenguaje, instalar="", construir="", arrancar="", puerto=80, salida=".",
        construccion=True, arranque=True, nota=""):
    return {"id": id_, "nombre": nombre, "grupo": grupo, "lenguaje": lenguaje, "icono": ICONOS.get(id_, ""),
            "imagen": IMAGENES[lenguaje][1], "instalar": instalar, "construir": construir,
            "arrancar": arrancar, "puerto": puerto, "salida": salida,
            "construccion_activa": construccion, "arranque_activo": arranque, "nota": nota}


FRAMEWORKS = [
    # Frontend: se compila con Node y nginx sirve la carpeta de salida.
    _fw("react", "React", "frontend", "node", "npm ci", "npm run build", "", 80, "dist", arranque=False,
        nota="Se compila con npm run build y nginx sirve la carpeta de salida."),
    _fw("vite", "Vite", "frontend", "node", "npm ci", "npm run build", "", 80, "dist", arranque=False,
        nota="Se compila con npm run build y nginx sirve la carpeta de salida."),
    # Backend
    _fw("express", "Express", "backend", "node", "npm ci", "", "npm start", 3000),
    _fw("django", "Django", "backend", "python", PIP, "python manage.py collectstatic --noinput",
        "gunicorn --bind 0.0.0.0:8000 --workers 2 config.wsgi:application", 8000,
        nota="gunicorn debe estar en requirements.txt."),
    _fw("flask", "Flask", "backend", "python", PIP, "",
        "gunicorn --bind 0.0.0.0:8000 --workers 2 app:app", 8000,
        nota="gunicorn debe estar en requirements.txt."),
    _fw("symfony", "Symfony", "backend", "php", COMPOSER, "", "apache2-foreground", 80, "public"),
    _fw("node", "Node.js", "backend", "node", "npm ci", "", "npm start", 3000,
        nota="Usa el script start de package.json."),
    _fw("python", "Python", "backend", "python", PIP, "", "python app.py", 8000),
    _fw("php", "PHP", "backend", "php", "", "", "apache2-foreground", 80, ".", construccion=False,
        nota="Apache sirve los archivos .php."),
    _fw("go", "Go", "backend", "go", "go mod download", "CGO_ENABLED=0 go build -trimpath -o app .",
        "./app", 8080, "app", nota="La salida es el binario compilado."),
    _fw("ruby", "Ruby", "backend", "ruby", "bundle install", "",
        "bundle exec ruby app.rb -o 0.0.0.0 -p 4567", 4567),
    # Fullstack
    _fw("nextjs", "Next.js", "fullstack", "node", "npm ci", "npm run build", "npm start", 3000, ".next"),
    _fw("laravel", "Laravel", "fullstack", "php", COMPOSER, "", "apache2-foreground", 80, "public",
        nota="Defina APP_KEY en Variables de entorno."),
    _fw("rails", "Ruby on Rails", "fullstack", "ruby", "bundle install",
        "SECRET_KEY_BASE_DUMMY=1 bundle exec rails assets:precompile",
        "bundle exec rails server -b 0.0.0.0 -p 3000", 3000, "public",
        nota="Defina SECRET_KEY_BASE en Variables de entorno."),
    # Estatico
    _fw("html", "HTML", "estatico", "estatico", "", "", "", 80, ".", construccion=False, arranque=False,
        nota="nginx sirve los archivos del repositorio tal como están."),
]
POR_ID = {f["id"]: f for f in FRAMEWORKS}
GENERICO_POR_LENGUAJE = {"Python": "python", "Node.js": "node", "PHP": "php", "Go": "go"}
CAMPOS = ("instalar", "construir", "arrancar", "puerto", "salida", "construccion_activa", "arranque_activo")


def _json_de(carpeta, nombre):
    try:
        datos = json.loads(_leer(os.path.join(carpeta, nombre)) or "")
    except ValueError:
        return None
    return datos if isinstance(datos, dict) else None


def _dependencias_node(paquete):
    deps = {}
    for clave in ("dependencies", "devDependencies"):
        if isinstance(paquete.get(clave), dict):
            deps.update(paquete[clave])
    return {str(k).lower() for k in deps}


GEM_RAILS = re.compile(r"""^\s*gem\s+['"]rails['"]""", re.M)


def detectar_framework(carpeta):
    """(id del catalogo, evidencia) o (None, []). Solo lee archivos regulares de la raiz."""
    composer = _json_de(carpeta, "composer.json")
    artisan = _existe(carpeta, "artisan")
    if composer is not None or artisan:
        requiere = composer.get("require") if composer and isinstance(composer.get("require"), dict) else {}
        requiere = {str(k).lower() for k in requiere}
        if artisan or "laravel/framework" in requiere:
            return "laravel", ["artisan" if artisan else "composer.json"]
        if "symfony/framework-bundle" in requiere:
            return "symfony", ["composer.json"]
    gemfile = _leer(os.path.join(carpeta, "Gemfile"))
    if gemfile is not None:
        return ("rails" if GEM_RAILS.search(gemfile) else "ruby"), ["Gemfile"]
    req = _leer(os.path.join(carpeta, "requirements.txt"))
    pyproject = _leer(os.path.join(carpeta, "pyproject.toml")) or ""
    paquetes = _paquetes_python(req) | {p.lower() for p in re.findall(r'"([A-Za-z0-9_.\-]+)', pyproject)}
    if _existe(carpeta, "manage.py") or "django" in paquetes:
        return "django", ["manage.py" if _existe(carpeta, "manage.py") else "requirements.txt"]
    if "flask" in paquetes:
        return "flask", ["requirements.txt" if req is not None else "pyproject.toml"]
    paquete = _json_de(carpeta, "package.json")
    if paquete is not None:
        deps = _dependencias_node(paquete)
        for marca, fw in (("next", "nextjs"), ("express", "express"), ("vite", "vite"),
                          ("react-scripts", "react"), ("react", "react")):
            if marca in deps:
                return fw, ["package.json"]
    if (_existe(carpeta, "index.html") and paquete is None and composer is None and req is None
            and not pyproject and not _existe(carpeta, "go.mod") and not _php_en(carpeta)):
        return "html", ["index.html"]
    return None, []


def config_para(fw, carpeta=None):
    """Valores por omision del framework, ajustados a lo que hay en el repositorio."""
    config = {k: POR_ID[fw][k] for k in CAMPOS}
    config["framework"] = fw
    if carpeta is None:
        return config
    if POR_ID[fw]["lenguaje"] == "node" and config["instalar"] == "npm ci" \
            and not _existe(carpeta, "package-lock.json"):
        config["instalar"] = "npm install"
    if fw == "django":
        # El modulo wsgi esta en la carpeta del proyecto, la que tiene wsgi.py.
        try:
            nombres = sorted(os.listdir(carpeta))
        except OSError:
            nombres = []
        for n in nombres:
            if NOMBRE_PY.match(n) and _existe(os.path.join(carpeta, n), "wsgi.py"):
                config["arrancar"] = "gunicorn --bind 0.0.0.0:8000 --workers 2 %s.wsgi:application" % n
                break
    if fw in ("flask", "python"):
        for nombre in ("app.py", "main.py", "wsgi.py", "servidor.py", "server.py"):
            texto = _leer(os.path.join(carpeta, nombre))
            if texto is None:
                continue
            m = APP_PY.search(texto)
            if fw == "flask" and m:
                config["arrancar"] = "gunicorn --bind 0.0.0.0:8000 --workers 2 %s:%s" % (nombre[:-3], m.group(1))
            elif fw == "python":
                config["arrancar"] = "python %s" % nombre
            break
        if not _existe(carpeta, "requirements.txt"):
            config["instalar"] = "pip install --no-cache-dir ."
    if fw == "php":
        if _existe(carpeta, "composer.json"):
            config.update(instalar=COMPOSER, construccion_activa=True)
        if _existe(os.path.join(carpeta, "public"), "index.php"):
            config["salida"] = "public"
    return config


# ------------------------------------------------------------ validacion y generacion
COMANDO_MAX = 500
SALIDA = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._/-]{0,99}$")


def validar_config(datos):
    """(config limpia, errores). Los comandos son del cliente y corren dentro de su propia imagen."""
    fw = str(datos.get("framework") or "")
    if fw not in POR_ID:
        return None, ["Elija un framework de la lista."]
    errores = []
    config = {"framework": fw}
    for clave, etiqueta in (("instalar", "instalación"), ("construir", "construcción"), ("arrancar", "arranque")):
        valor = str(datos.get(clave) or "").strip()
        if len(valor) > COMANDO_MAX:
            errores.append("El comando de %s supera los %d caracteres." % (etiqueta, COMANDO_MAX))
        elif any(c in valor for c in "\x00\r\n"):
            errores.append("El comando de %s debe ocupar una sola línea." % etiqueta)
        elif "<<" in valor:
            errores.append("El comando de %s no puede usar heredocs (<<)." % etiqueta)
        config[clave] = valor
    try:
        puerto = int(str(datos.get("puerto") or "").strip())
    except ValueError:
        puerto = 0
    if not 1 <= puerto <= 65535:
        errores.append("El puerto debe estar entre 1 y 65535.")
    config["puerto"] = puerto
    salida = (str(datos.get("salida") or ".").strip() or ".").rstrip("/") or "."
    if not SALIDA.match(salida) or ".." in salida.split("/"):
        errores.append("El directorio de salida debe ser una ruta relativa dentro del repositorio, sin '..'.")
    config["salida"] = salida
    for clave in ("construccion_activa", "arranque_activo"):
        valor = datos.get(clave)
        config[clave] = valor is True or str(valor).lower() in ("on", "true", "1")
    lenguaje = POR_ID[fw]["lenguaje"]
    if config["arranque_activo"] and lenguaje != "estatico" and not config["arrancar"]:
        errores.append("Indique el comando de arranque, o desactive Arranque para servir archivos estáticos.")
    if config["construccion_activa"] and lenguaje != "estatico" and not (config["instalar"] or config["construir"]):
        errores.append("Indique el comando de instalación o el de construcción, o desactive Construcción.")
    if lenguaje == "go" and config["arranque_activo"] and not config["construccion_activa"]:
        errores.append("Go necesita la construcción para compilar el binario.")
    return (None if errores else config), errores


def _shell(prefijo, comando):
    # Forma JSON: un comando del cliente no puede romper la sintaxis del Dockerfile.
    return "%s %s" % (prefijo, json.dumps(["/bin/sh", "-c", comando], ensure_ascii=False))


def generar_dockerfile(config):
    """Dockerfile para una config ya validada con validar_config."""
    fw = POR_ID[config["framework"]]
    lenguaje = fw["lenguaje"]
    imagen_construccion, imagen_final = IMAGENES[lenguaje]
    construye = config["construccion_activa"] and lenguaje != "estatico"
    arranca = config["arranque_activo"] and lenguaje != "estatico"
    puerto, salida = config["puerto"], config["salida"]
    pasos = [c for c in (config["instalar"], config["construir"]) if c] if construye else []
    L = ["# Generado por la plataforma para %s. Revíselo antes de aprobarlo." % fw["nombre"]]
    dos_etapas = construye and (not arranca or imagen_construccion != imagen_final)
    if dos_etapas:
        L += ["FROM %s AS construccion" % imagen_construccion, "WORKDIR /srv", "COPY . ."]
        L += [_shell("RUN", c) for c in pasos] + [""]

    if not arranca:
        # Sitio estatico: nginx sirve la carpeta de salida en el puerto 80.
        if dos_etapas:
            origen = "--from=construccion /srv" + ("" if salida == "." else "/" + salida)
        else:
            origen = salida
        L += ["FROM nginx:alpine", "COPY %s /usr/share/nginx/html" % origen, "EXPOSE 80"]
        return "\n".join(L) + "\n"

    L.append("FROM %s" % imagen_final)
    if lenguaje == "php":
        raiz = "/var/www/html" if salida == "." else "/var/www/html/" + salida
        L += ["RUN a2enmod rewrite", "ENV APACHE_DOCUMENT_ROOT=%s" % raiz,
              "RUN sed -ri -e 's!/var/www/html!${APACHE_DOCUMENT_ROOT}!g' /etc/apache2/sites-available/*.conf"]
        if puerto != 80:
            L.append("RUN sed -ri -e 's/^Listen 80$/Listen %d/' /etc/apache2/ports.conf"
                     " && sed -ri -e 's/:80>/:%d>/' /etc/apache2/sites-available/*.conf" % (puerto, puerto))
        L += ["COPY %s /var/www/html" % ("--from=construccion /srv" if dos_etapas else "."),
              "RUN chown -R www-data:www-data /var/www/html", "WORKDIR /var/www/html"]
    elif lenguaje == "go":
        L += ["RUN apk add --no-cache ca-certificates", "WORKDIR /srv",
              "COPY --from=construccion /srv/%s /srv/%s" % (salida, salida)]
    else:
        L += ["WORKDIR /srv", "COPY . ."] + [_shell("RUN", c) for c in pasos]
    entorno = {"node": "ENV NODE_ENV=production PORT=%d" % puerto,
               "python": "ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=%d" % puerto,
               "ruby": "ENV RAILS_ENV=production RACK_ENV=production PORT=%d" % puerto}
    L += [entorno.get(lenguaje, "ENV PORT=%d" % puerto), "EXPOSE %d" % puerto,
          _shell("CMD", "exec " + config["arrancar"])]
    return "\n".join(L) + "\n"
