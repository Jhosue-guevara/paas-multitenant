"""
Despliegue sin Dockerfile (pantalla de Origen): framework y configuracion.

Cuando el repositorio conectado no trae Dockerfile, el watcher detecta el
framework y deja una propuesta en la zona del administrador
(DETECCION/<ns>.json). Aqui el cliente elige o confirma el framework, ajusta
la configuracion de despliegue (instalar, construir, arrancar, puerto,
salida) y ve el Dockerfile que sale de ella; puede editarlo a mano o
descargarlo. Al desplegar, el panel escribe dockerfile-aprobado.json en la
carpeta del cliente de la sesion. El watcher lo vuelve a validar y lo
construye con el mismo analizador y el mismo almacen aislado.

El namespace sale siempre del perfil de la sesion; el repositorio y la rama,
de la conexion del cliente y de la propuesta, nunca del formulario.

    vista_propuesta(perfil, d, errores=None, consulta=None) -> str
    aprobar(perfil, form) -> list[str]
    subdominio_pedido(form) -> str | None
"""

import os
import sys
import re
import json
import html
import stat
import tempfile
import datetime

try:
    import deteccion_lenguaje as dl
except ImportError:                     # el panel lo instala junto a este archivo
    dl = None
try:
    import marcas
except ImportError:
    marcas = None

DETECCION = os.environ.get("PAAS_DETECCION", "/opt/paas/deteccion")
SEGURO_NS = re.compile(r"^[a-z0-9-]{1,63}$")
SUBDOMINIO = re.compile(r"^[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?$")
MAX_DOCKERFILE = 64 * 1024
# Aviso temprano; la decision la toma el analizador del watcher.
REF_PAAS = re.compile(r"(?im)^\s*(?:FROM|COPY\s+--from=|ADD\s+--from=)\s*(?:docker\.io/)?paas/([a-z0-9-]+)/")
CAMPOS_TEXTO = ("instalar", "construir", "arrancar", "puerto", "salida")


class ErrorLectura(Exception):
    pass


def _leer(ruta, maximo):
    banderas = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_BINARY", 0))
    try:
        fd = os.open(ruta, banderas)
    except FileNotFoundError:
        return None
    except OSError as err:
        # El cliente ve un mensaje general; el motivo real queda en la bitacora.
        print("[consola_deteccion] %s: %s" % (ruta, err.strerror or err), file=sys.stderr, flush=True)
        raise ErrorLectura("No se pudo leer la propuesta de Dockerfile.")
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximo:
            raise ErrorLectura("La propuesta de Dockerfile no es válida.")
        return os.read(fd, maximo + 1)
    finally:
        os.close(fd)


def _json(ruta, maximo):
    datos = _leer(ruta, maximo)
    if datos is None:
        return None
    try:
        return json.loads(datos.decode("utf-8"))
    except ValueError:
        raise ErrorLectura("La propuesta de Dockerfile está dañada.")


def _ns(perfil):
    ns = str(perfil.get("namespace", ""))
    if not SEGURO_NS.match(ns):
        raise ErrorLectura("La cuenta no tiene un espacio válido.")
    return ns


def propuesta(perfil):
    """La propuesta del inquilino de la sesion, o None si no hay."""
    datos = _json(os.path.join(DETECCION, _ns(perfil) + ".json"), 256 * 1024)
    return datos if isinstance(datos, dict) else None


def aprobado(perfil):
    datos = _json(os.path.join(os.path.dirname(perfil["archivo"]), "dockerfile-aprobado.json"),
                  MAX_DOCKERFILE + 16384)
    return datos if isinstance(datos, dict) else None


def conexion(perfil):
    """El repositorio conectado (repositorio.json de la carpeta de la sesion), o None."""
    try:
        datos = _json(os.path.join(os.path.dirname(perfil["archivo"]), "repositorio.json"), 64 * 1024)
    except ErrorLectura:
        return None
    actual = datos.get("actual") if isinstance(datos, dict) else None
    if not isinstance(actual, dict) or not str(actual.get("url", "")).startswith("https://github.com/"):
        return None
    return {"url": str(actual["url"]), "rama": str(actual.get("rama") or "")}


def _campo(form, clave):
    valor = form.get(clave, [""])
    return valor[0] if isinstance(valor, list) and valor else str(valor or "")


def subdominio_pedido(form):
    """El subdominio pedido en el formulario, validado, o None si no vino o no es valido."""
    valor = _campo(form, "subdominio").strip().lower()
    return valor if SUBDOMINIO.match(valor) else None


def _repo_y_rama(perfil, p):
    """Repositorio y rama de la aprobacion: de la conexion y de la propuesta, nunca del formulario."""
    c = conexion(perfil)
    url = c["url"] if c else (str(p.get("repositorio") or "") if p else "")
    if not url:
        return None, None
    rama = ""
    if p and p.get("repositorio") == url:
        rama = str(p.get("rama") or "")
    if not rama and c:
        rama = c["rama"]
    return url, rama


def _datos_config(form):
    datos = {k: _campo(form, k) for k in ("framework",) + CAMPOS_TEXTO}
    for k in ("construccion_activa", "arranque_activo"):
        datos[k] = _campo(form, k)
    return datos


def aprobar(perfil, form):
    """Guarda el Dockerfile aprobado. Devuelve la lista de errores (vacia si se acepto)."""
    try:
        p = propuesta(perfil)
    except ErrorLectura as err:
        return [str(err)]
    url, rama = _repo_y_rama(perfil, p)
    if not url:
        return ["No hay un repositorio conectado. Conéctelo en Origen."]
    errores, config, editado = [], None, False
    fw = _campo(form, "framework")
    if fw:
        if dl is None:
            return ["La detección de lenguaje no está disponible en este servidor."]
        base = _campo(form, "framework_base")
        if base and base != fw and fw in dl.POR_ID:
            # Sin JavaScript, elegir otra tarjeta no rellena los campos: primero se muestran.
            return ["Se aplicaron los valores por omisión de %s: revíselos y vuelva a pulsar Desplegar."
                    % dl.POR_ID[fw]["nombre"]]
        config, errores = dl.validar_config(_datos_config(form))
        editado = _campo(form, "dockerfile_editado") == "1"
    if config is not None and not editado:
        texto = dl.generar_dockerfile(config)
    else:
        texto = _campo(form, "dockerfile").replace("\r\n", "\n")
        if not fw and not (p and p.get("lenguaje")):
            return ["Elija un framework o pegue su Dockerfile."]
    if not texto.strip():
        errores.append("El Dockerfile está vacío.")
    if "\x00" in texto:
        errores.append("El Dockerfile contiene caracteres no permitidos.")
    if len(texto.encode("utf-8")) > MAX_DOCKERFILE:
        errores.append("El Dockerfile supera los 64 KB.")
    ajenos = sorted({m for m in REF_PAAS.findall(texto) if m != perfil.get("namespace")})
    if ajenos:
        errores.append("El Dockerfile usa imágenes de la plataforma que no son suyas (paas/%s/...)."
                       % ", paas/".join(ajenos))
    sub = _campo(form, "subdominio").strip()
    if sub and not subdominio_pedido(form):
        errores.append("El subdominio solo admite minúsculas, números y guiones (hasta 42 caracteres).")
    if errores:
        return errores
    datos = {"repositorio": url, "rama": rama, "dockerfile": texto,
             "lenguaje": (dl.LENGUAJES[dl.POR_ID[fw]["lenguaje"]] if config else (p or {}).get("lenguaje")),
             "framework": fw or None, "config": config, "editado": bool(editado or not config),
             "subdominio": subdominio_pedido(form),
             "aprobado": datetime.datetime.now().isoformat(timespec="seconds")}
    carpeta = os.path.dirname(perfil["archivo"])
    fd, tmp = tempfile.mkstemp(prefix=".dockerfile-", suffix=".json", dir=carpeta)
    # mkstemp crea el archivo con 600. Con 640 lo leen el watcher y los servicios
    # (paas-admin, miembro de paas-edicion); el grupo lo hereda de la carpeta 2770.
    if hasattr(os, "fchmod"):
        os.fchmod(fd, 0o640)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(datos, fh, indent=2, ensure_ascii=False)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, os.path.join(carpeta, "dockerfile-aprobado.json"))
        tmp = None
    except OSError as err:
        return ["No se pudo guardar: %s" % err]
    finally:
        if tmp:
            try:
                os.remove(tmp)
            except OSError:
                pass
    return []


# ------------------------------------------------------------ vista
def _marca(f, tam=28):
    """Icono de marca del framework (marcas.py), o sus iniciales si no hay icono."""
    if marcas is not None:
        return marcas.icono(f.get("icono", ""), f["nombre"], tam)
    letras = [w[0] for w in re.findall(r"[A-Za-z]+", f["nombre"])][:2]
    return '<span class="det-mono" aria-hidden="true">%s</span>' % html.escape("".join(letras).upper())


def _icono(trazo, tam=18):
    return ('<svg viewBox="0 0 24 24" width="%d" height="%d" fill="none" stroke="currentColor" '
            'stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">%s</svg>'
            % (tam, tam, trazo))


I_REPO = '<path d="M5 18.5V5a2 2 0 0 1 2-2h12v14H6.5A1.5 1.5 0 0 0 5 18.5 1.5 1.5 0 0 0 6.5 20H19"/>'
I_RAMA = ('<circle cx="6" cy="5" r="2"/><circle cx="6" cy="19" r="2"/><circle cx="18" cy="7" r="2"/>'
          '<path d="M6 7v10"/><path d="M18 9a6 6 0 0 1-6 6H9a3 3 0 0 0-3 2"/>')
I_GLOBO = ('<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.3 2.4 3.5 5.2 3.5 8.5s-1.2 '
           '6.1-3.5 8.5c-2.3-2.4-3.5-5.2-3.5-8.5s1.2-6.1 3.5-8.5z"/>')
I_AJUSTES = '<path d="M4 7h10M18 7h2M4 17h4M12 17h8"/><circle cx="16" cy="7" r="2"/><circle cx="10" cy="17" r="2"/>'
I_DETECTAR = '<path d="M12 3v3M12 18v3M3 12h3M18 12h3"/><circle cx="12" cy="12" r="4"/>'
I_COHETE = ('<path d="M12 15l-3-3c1-4 4-7.5 9-8 0 5-3.5 8-8 9z"/><path d="M9 12l-3.5.5L4 15l4 1"/>'
            '<path d="M12 15l-.5 3.5L9 20l-1-4"/>')
I_CANDADO = '<rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8.5 10.5V7a3.5 3.5 0 0 1 7 0v3.5"/>'


def _config_inicial(p, ok, sel, consulta):
    """Los valores que se muestran para el framework seleccionado."""
    if consulta and _campo(consulta, "framework") == sel and _campo(consulta, "framework_base") == sel:
        # Vuelta con errores: lo que el cliente habia escrito.
        datos = _datos_config(consulta)
        return {k: datos[k] for k in CAMPOS_TEXTO} | {
            "construccion_activa": datos["construccion_activa"] == "on",
            "arranque_activo": datos["arranque_activo"] == "on", "framework": sel}
    if ok and ok.get("framework") == sel and isinstance(ok.get("config"), dict):
        return dict(ok["config"])
    if p and p.get("framework") == sel and isinstance(p.get("config_por_omision"), dict):
        return dict(p["config_por_omision"])
    return dl.config_para(sel)


def _es_por_omision(config, p, sel):
    base = (p.get("config_por_omision") if p and p.get("framework") == sel else None) or dl.config_para(sel)
    return all(str(config.get(k)) == str(base.get(k)) for k in dl.CAMPOS)


def _catalogo_json(p):
    catalogo = {f["id"]: {"nombre": f["nombre"], "lenguaje": f["lenguaje"], "nota": f["nota"],
                          "config": dl.config_para(f["id"]), "icono": _marca(f, 22)} for f in dl.FRAMEWORKS}
    if p and p.get("framework") in catalogo and isinstance(p.get("config_por_omision"), dict):
        catalogo[p["framework"]]["config"] = p["config_por_omision"]
    datos = {"catalogo": catalogo, "imagenes": dl.IMAGENES, "detectado": (p or {}).get("framework")}
    # Dentro de <script>: "<" escapado para que el JSON no pueda cerrar la etiqueta.
    return json.dumps(datos, ensure_ascii=False).replace("<", "\\u003c")


def vista_propuesta(perfil, d, errores=None, consulta=None):
    e = html.escape
    consulta = consulta or {}
    if dl is None:
        return ('<div class="aviso-error" role="alert"><b>La detección de lenguaje no está disponible en este '
                'servidor.</b> Avise al administrador de la plataforma.</div>')
    try:
        p = propuesta(perfil)
        ok = aprobado(perfil)
    except ErrorLectura as err:
        return '<div class="aviso-error" role="alert">%s</div>' % e(str(err))
    url, rama = _repo_y_rama(perfil, p)
    if not url:
        return ('<section class="tarjeta"><div class="vacio"><b>No hay un repositorio conectado</b>'
                'Conecte su repositorio en Origen. Si no tiene Dockerfile en la raíz, aquí podrá elegir '
                'el framework y revisar el Dockerfile antes de construir.<br><br>'
                '<a class="btn btn-linea" href="%s">Ir a Origen</a></div></section>'
                % e(perfil["base"] + "/origen"))
    detectado = p.get("framework") if p and p.get("repositorio") == url else None
    vigente = bool(ok and ok.get("repositorio") == url and ok.get("rama") == rama)
    pedido = _campo(consulta, "framework")
    sel = (pedido if pedido in dl.POR_ID else
           (ok.get("framework") if vigente and ok.get("framework") in dl.POR_ID else detectado))

    if p and p.get("repositorio") == url and not p.get("lenguaje"):
        estado = ('<div class="det-aviso" role="status">No reconocimos el framework de este repositorio: '
                  'elija uno de la lista o agregue su Dockerfile en la raíz del repositorio.</div>')
    elif not p or p.get("repositorio") != url:
        estado = ('<div class="det-aviso neutro" role="status">La plataforma todavía no leyó este repositorio. '
                  'Puede elegir el framework ahora; si el repositorio trae su propio Dockerfile, ese tiene '
                  'prioridad.</div>')
    else:
        estado = ""
    avisos = ""
    if errores:
        avisos = ('<div class="aviso-error" role="alert"><ul>%s</ul></div>'
                  % "".join("<li>%s</li>" % e(x) for x in errores))

    # Pestanas y tarjetas: todas se pintan; sin JavaScript se ven por grupos.
    grupo_sel = dl.POR_ID[sel]["grupo"] if sel else (dl.POR_ID[detectado]["grupo"] if detectado else "backend")
    pestanas, paneles = [], []
    for gid, gnombre in dl.GRUPOS:
        activa = gid == grupo_sel
        pestanas.append('<button type="button" role="tab" class="det-tab" id="det-tab-%s" aria-controls="det-g-%s" '
                        'aria-selected="%s" tabindex="%d">%s</button>'
                        % (gid, gid, "true" if activa else "false", 0 if activa else -1, e(gnombre)))
        tarjetas = []
        for f in (x for x in dl.FRAMEWORKS if x["grupo"] == gid):
            marca = ' <span class="det-marca">Detectado</span>' if f["id"] == detectado else ""
            tarjetas.append(
                '<label class="det-fw"><input type="radio" name="framework" value="%s"%s>'
                '<span class="det-fw-icono" aria-hidden="true">%s</span><span class="det-fw-nombre">%s</span>'
                '<span class="det-fw-leng">%s%s</span></label>'
                % (e(f["id"]), " checked" if f["id"] == sel else "", _marca(f, 30), e(f["nombre"]),
                   e(dl.LENGUAJES[f["lenguaje"]]), marca))
        paneles.append('<div class="det-grupo" role="tabpanel" id="det-g-%s" aria-labelledby="det-tab-%s">'
                       '<h3 class="det-grupo-t">%s</h3><div class="det-cuadricula">%s</div></div>'
                       % (gid, gid, e(gnombre), "".join(tarjetas)))
    usar = ""
    if detectado:
        usar = ('<a class="det-usar" href="%s?framework=%s" data-usar="%s">%s Usar lo detectado</a>'
                % (e(perfil["base"] + "/origen/dockerfile"), e(detectado), e(detectado), _icono(I_DETECTAR, 15)))

    if sel:
        config = _config_inicial(p, ok if vigente else None, sel, consulta)
        try:
            cfg_valida, _ = dl.validar_config(dict(config, framework=sel))
        except Exception:
            cfg_valida = None
        generado = dl.generar_dockerfile(cfg_valida) if cfg_valida else ""
        editado_previo = bool(vigente and ok.get("editado") and ok.get("framework") == sel)
        texto = ok["dockerfile"] if editado_previo else generado
        if consulta.get("dockerfile") and _campo(consulta, "dockerfile_editado") == "1":
            texto, editado_previo = _campo(consulta, "dockerfile").replace("\r\n", "\n"), True
        por_omision = _es_por_omision(config, p, sel)
        fw = dl.POR_ID[sel]
        subtitulo = ("%s: valores por omisión aplicados" % fw["nombre"] if por_omision
                     else "%s: valores editados" % fw["nombre"])
        nota = ('<p class="det-nota">%s</p>' % e(fw["nota"])) if fw["nota"] else ""
        puerto_txt = str(config.get("puerto") or "")
        aviso_puerto = ""
        try:
            if config.get("arranque_activo") and int(puerto_txt) != int(d.get("containerPort") or 0):
                aviso_puerto = ('<p class="det-aviso">Este framework escucha en el puerto %s y su aplicación está '
                                'configurada en el %s. Cámbielo en <a href="%s">General</a> antes de desplegar.</p>'
                                % (e(puerto_txt), e(str(d.get("containerPort"))), e(perfil["base"] + "/ajustes")))
        except ValueError:
            pass

        def campo(nombre, etiqueta, valor, pista="", tipo="text", extra=""):
            return ('<label class="campo"><span class="etiqueta">%s</span>'
                    '<input type="%s" name="%s" value="%s" autocomplete="off" autocapitalize="off" '
                    'spellcheck="false"%s>%s</label>'
                    % (e(etiqueta), tipo, nombre, e(str(valor)), extra,
                       ('<span class="pista">%s</span>' % e(pista)) if pista else ""))
        configuracion = """<section class="tarjeta det-config" aria-labelledby="det-config-t">
  <div class="det-cab"><span class="det-cab-ico">%(i_ajustes)s</span><div><h2 id="det-config-t">Configuración de despliegue</h2>
    <p class="det-sub" id="det-sub">%(subtitulo)s</p></div></div>
  %(nota)s%(aviso_puerto)s
  <div class="det-interruptores">
    <label class="det-int"><span><b>Construcción</b><small>Instalación y construcción</small></span>
      <input type="checkbox" role="switch" name="construccion_activa" %(c_on)s></label>
    <label class="det-int"><span><b>Arranque</b><small id="det-arranque-txt">%(arranque_txt)s</small></span>
      <input type="checkbox" role="switch" name="arranque_activo" %(a_on)s></label>
  </div>
  <div class="rejilla det-campos">
    %(f_instalar)s%(f_arrancar)s%(f_construir)s%(f_puerto)s%(f_salida)s
  </div>
</section>""" % {
            "i_ajustes": _icono(I_AJUSTES, 18), "subtitulo": e(subtitulo), "nota": nota,
            "aviso_puerto": aviso_puerto,
            "c_on": "checked" if config.get("construccion_activa") else "",
            "a_on": "checked" if config.get("arranque_activo") else "",
            "arranque_txt": e(("Servidor en el puerto %s" % puerto_txt) if config.get("arranque_activo")
                              else "Archivos estáticos servidos con nginx"),
            "f_instalar": campo("instalar", "Comando de instalación", config.get("instalar", ""),
                                "Ej.: npm ci, pip install -r requirements.txt"),
            "f_arrancar": campo("arrancar", "Comando de arranque", config.get("arrancar", ""),
                                "Lo que deja corriendo su servidor."),
            "f_construir": campo("construir", "Comando de construcción", config.get("construir", ""),
                                 "Opcional. Ej.: npm run build"),
            "f_puerto": campo("puerto", "Puerto de producción", puerto_txt, "El puerto en el que escucha.",
                              "text", ' inputmode="numeric"'),
            "f_salida": campo("salida", "Directorio de salida", config.get("salida", "."),
                              "Carpeta que se publica: dist, public, .next o el binario de Go."),
        }
        dockerfile = """<section class="tarjeta det-df" aria-labelledby="det-df-t">
  <div class="det-df-cab"><h2 id="det-df-t">Dockerfile generado</h2>
    <span class="insignia %(clase)s" id="det-df-estado">%(estado_df)s</span></div>
  <p class="det-explica">Así queda el Dockerfile con su configuración. Puede editarlo a mano; la plataforma
     le aplica las mismas revisiones que a cualquier Dockerfile antes de construir.</p>
  <label class="det-oculto" for="det-texto">Dockerfile</label>
  <textarea id="det-texto" name="dockerfile" rows="16" spellcheck="false" autocapitalize="off">%(texto)s</textarea>
  <input type="hidden" name="dockerfile_editado" id="det-editado" value="%(editado)s">
  <div class="det-acciones">
    <button class="btn btn-linea" type="button" data-det="descargar">Descargar Dockerfile</button>
    <button class="btn btn-linea" type="button" data-det="regenerar"%(oculto_regen)s>Volver al generado</button>
  </div>
</section>""" % {"texto": e(texto), "editado": "1" if editado_previo else "0",
                 "clase": "neutro" if editado_previo else "ok",
                 "estado_df": "Editado a mano" if editado_previo else "Generado de la configuración",
                 "oculto_regen": "" if editado_previo else " hidden"}
    else:
        configuracion = ('<section class="tarjeta det-config"><div class="vacio"><b>Elija un framework</b>'
                         'La configuración de despliegue y el Dockerfile se completan con los valores del '
                         'framework que elija.</div></section>')
        dockerfile = ""

    # Columna derecha: repositorio, dominio y resumen.
    sub = subdominio_pedido(consulta) or (ok.get("subdominio") if vigente and ok.get("subdominio") else None) \
        or re.sub(r"[^a-z0-9-]", "", str(d.get("appName", "app")).lower()).strip("-") or "app"
    base = str(perfil.get("dominio_base") or "paas.local")
    slug = url[len("https://github.com/"):]
    nombre_sel = dl.POR_ID[sel]["nombre"] if sel else "Sin elegir"
    estado_ap = ('<span class="insignia ok">Aprobado</span>' if vigente
                 else '<span class="insignia curso">Pendiente de desplegar</span>')
    aside = """<aside class="det-lado" aria-label="Resumen del despliegue">
  <section class="tarjeta det-repo">
    <div class="det-repo-fila">%(i_repo)s<b>%(slug)s</b></div>
    <div class="det-rama">%(i_rama)s<span>%(rama)s</span></div>
    <a class="det-cambiar" href="%(origen)s">Cambiar repositorio o rama</a>
  </section>
  <section class="tarjeta det-dominio">
    <div class="det-cab"><span class="det-cab-ico">%(i_globo)s</span><div><h2>Dominio</h2>
      <p class="det-sub">Dónde va a responder su aplicación</p></div></div>
    <label class="det-oculto" for="det-sub-in">Subdominio</label>
    <div class="det-sufijo"><input id="det-sub-in" type="text" name="subdominio" value="%(sub)s"
      autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="42"
      pattern="[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?"><span>.%(base)s</span></div>
    <p class="det-cert">%(i_candado)s Certificado TLS incluido: disponible en <b id="det-host">%(sub)s.%(base)s</b></p>
  </section>
  <button class="btn btn-primario det-desplegar" type="submit">%(i_cohete)s Desplegar</button>
  <section class="tarjeta det-resumen">
    <div class="det-resumen-cab"><h2>Resumen del despliegue</h2>%(estado_ap)s</div>
    <dl>
      <div class="det-r-fw"><span id="det-r-fw-icono" aria-hidden="true">%(fw_icono)s</span>
        <div><dt>Framework</dt><dd id="det-r-fw">%(fw)s</dd></div></div>
      <div><dt>Dominio</dt><dd id="det-r-dom">%(sub)s.%(base)s</dd></div>
      <div><dt>Destino</dt><dd>Kubernetes · %(ns)s</dd></div>
    </dl>
  </section>
</aside>""" % {"i_repo": _icono(I_REPO, 16), "i_rama": _icono(I_RAMA, 14), "slug": e(slug),
               "rama": e(rama or "rama predeterminada"), "origen": e(perfil["base"] + "/origen"),
               "i_globo": _icono(I_GLOBO, 18), "sub": e(sub), "base": e(base),
               "i_candado": _icono(I_CANDADO, 14), "i_cohete": _icono(I_COHETE, 16),
               "estado_ap": estado_ap, "fw": e(nombre_sel), "ns": e(str(perfil.get("namespace", ""))),
               "fw_icono": _marca(dl.POR_ID[sel], 22) if sel else ""}

    return """<form method="post" action="%(accion)s" id="det-form" class="det" novalidate>
<input type="hidden" name="csrf" value="%(csrf)s">
<input type="hidden" name="framework_base" id="det-base" value="%(sel)s">
<div class="det-grid">
  <div class="det-principal">
    %(estado)s%(avisos)s
    <section class="tarjeta det-fws" aria-labelledby="det-fw-t">
      <div class="det-fws-cab"><h2 id="det-fw-t">Framework</h2>%(usar)s</div>
      <div class="det-tabs" role="tablist" aria-label="Tipo de aplicación">%(pestanas)s</div>
      %(paneles)s
      <p class="det-explica">Elija su framework para completar la configuración de despliegue.</p>
    </section>
    <div class="det-cambio" id="det-cambio" role="alert" hidden>
      <span>Cambió la configuración. ¿Aplicar los valores por omisión de <b id="det-cambio-fw"></b>?</span>
      <button class="btn btn-primario btn-chico" type="button" data-det="aplicar">Aplicar</button>
      <button class="btn btn-linea btn-chico" type="button" data-det="mantener">Mantener mis valores</button>
    </div>
    %(configuracion)s
    %(dockerfile)s
  </div>
  %(aside)s
</div>
</form>
<script type="application/json" id="det-catalogo">%(catalogo)s</script>""" % {
        "accion": e(perfil["base"] + "/origen/dockerfile"), "csrf": e(perfil.get("csrf", "")),
        "sel": e(sel or ""), "estado": estado, "avisos": avisos, "usar": usar,
        "pestanas": "".join(pestanas), "paneles": "".join(paneles), "configuracion": configuracion,
        "dockerfile": dockerfile, "aside": aside, "catalogo": _catalogo_json(p)}


CSS = (marcas.CSS if marcas is not None else "") + r"""
/* Despliegue sin Dockerfile: framework a la izquierda, resumen a la derecha. */
.det-grid{display:grid;grid-template-columns:minmax(0,1fr) 300px;gap:16px;align-items:start}
.det-principal{display:flex;flex-direction:column;gap:16px;min-width:0}
.det h2{font-size:16px;font-weight:600;margin:0}
.det-oculto{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.det-aviso{margin:0;padding:10px 14px;border-radius:var(--r-carta);background:var(--ambar-fondo);color:var(--ambar);font-size:14px}
.det-aviso.neutro{background:var(--papel);color:var(--suave);border:1px solid var(--borde)}
.det-fws-cab{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:12px}
.det-usar{display:inline-flex;align-items:center;gap:6px;min-height:36px;padding:0 10px;border-radius:var(--r-boton);
font-size:13.5px;font-weight:500;color:var(--texto)}
.det-usar:hover{background:var(--papel);text-decoration:none}
.det-tabs{display:inline-flex;gap:2px;padding:3px;background:var(--papel);border-radius:10px;margin-bottom:14px;
max-width:100%;overflow-x:auto}
.det-tab{min-height:36px;padding:0 14px;border:0;border-radius:8px;background:transparent;color:var(--suave);
font:500 14px var(--fuente);cursor:pointer;white-space:nowrap}
.det-tab[aria-selected=true]{background:var(--canvas);color:var(--texto);box-shadow:rgba(0,0,0,.08) 0 1px 2px}
.det-tab:focus-visible{outline:2px solid var(--acento);outline-offset:2px}
.det-grupo-t{font-size:13px;font-weight:600;color:var(--suave);margin:4px 0 8px}
.det.js .det-grupo-t{display:none}
.det.js .det-grupo[hidden]{display:none}
.det-grupo+.det-grupo{margin-top:12px}
.det.js .det-grupo+.det-grupo{margin-top:0}
.det-cuadricula{display:grid;grid-template-columns:repeat(auto-fill,minmax(132px,1fr));gap:10px}
.det-fw{position:relative;display:flex;flex-direction:column;align-items:center;gap:6px;padding:16px 10px 12px;
border:1px solid var(--borde);border-radius:var(--r-carta);background:var(--canvas);cursor:pointer;text-align:center;
min-height:112px;transition:border-color .12s,background .12s}
.det-fw:hover{border-color:var(--borde-fuerte)}
.det-fw input{position:absolute;opacity:0;inset:0;margin:0;cursor:pointer}
.det-fw:has(input:checked){border:2px solid var(--texto);padding:15px 9px 11px;background:var(--papel)}
.det-fw:has(input:focus-visible){outline:2px solid var(--acento);outline-offset:2px}
.det-fw-icono{display:grid;place-items:center;width:40px;height:40px}
.det-mono{display:grid;place-items:center;width:34px;height:34px;border-radius:50%;background:var(--texto);
color:#fff;font:600 13px var(--fuente);letter-spacing:.02em}
.det-r-fw{display:flex;align-items:center;gap:10px}
.det-r-fw>span{display:grid;place-items:center;width:32px;height:32px;border-radius:50%;background:var(--papel);flex:none}
.det-fw-nombre{font-size:14px;font-weight:500;color:var(--texto)}
.det-fw-leng{font-size:12px;color:var(--suave)}
.det-marca{display:inline-block;margin-left:4px;padding:0 6px;border-radius:var(--r-tag);background:var(--acento-fondo);
color:var(--acento);font-weight:500}
.det-explica{font-size:13.5px;color:var(--suave);margin:12px 0 0}
.det-cambio{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:10px 14px;border:1px solid var(--borde);
border-radius:var(--r-carta);background:var(--canvas);font-size:14px}
.det-cambio span{flex:1 1 240px}
.det-cab{display:flex;align-items:center;gap:12px;margin-bottom:14px}
.det-cab-ico{display:grid;place-items:center;width:36px;height:36px;border-radius:10px;background:var(--papel);
color:var(--texto);flex:none}
.det-sub{font-size:13.5px;color:var(--suave);margin:2px 0 0}
.det-nota{font-size:13.5px;color:var(--suave);margin:0 0 12px}
.det-config .det-aviso{margin-bottom:12px}
.det-interruptores{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin-bottom:16px}
.det-int{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 14px;
border:1px solid var(--borde);border-radius:var(--r-carta);cursor:pointer}
.det-int b{display:block;font-size:14px;font-weight:600}
.det-int small{display:block;font-size:12.5px;color:var(--suave)}
.det-int input[role=switch]{-webkit-appearance:none;appearance:none;width:40px;height:24px;margin:0;flex:none;
border-radius:var(--r-tag);background:var(--borde-fuerte);position:relative;cursor:pointer;transition:background .15s}
.det-int input[role=switch]::before{content:"";position:absolute;top:3px;left:3px;width:18px;height:18px;border-radius:50%;
background:#fff;box-shadow:rgba(0,0,0,.2) 0 1px 2px;transition:transform .15s}
.det-int input[role=switch]:checked{background:var(--accion)}
.det-int input[role=switch]:checked::before{transform:translateX(16px)}
.det-int input[role=switch]:focus-visible{outline:2px solid var(--acento);outline-offset:2px}
.det-campos input[name=instalar],.det-campos input[name=construir],.det-campos input[name=arrancar],
.det-campos input[name=salida]{font-family:var(--mono);font-size:13px}
.det-df-cab{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
.det-df textarea{width:100%;min-height:300px;margin-top:12px;padding:12px;border:1px solid var(--borde-fuerte);
border-radius:var(--r-campo);font:12.5px/1.6 var(--mono);color:var(--texto);background:#fafafa;resize:vertical}
.det-df textarea:focus-visible{outline:2px solid var(--acento);outline-offset:1px}
.det-acciones{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}
.det-lado{display:flex;flex-direction:column;gap:16px;position:sticky;top:16px}
.det-repo-fila{display:flex;align-items:center;gap:8px;font-size:14px;overflow-wrap:anywhere}
.det-rama{display:flex;align-items:center;gap:8px;margin-top:10px;padding:8px 12px;border:1px solid var(--borde);
border-radius:var(--r-campo);font:13px var(--mono);color:var(--texto)}
.det-cambiar{display:inline-flex;align-items:center;min-height:36px;font-size:13px}
.det-sufijo{display:flex;align-items:stretch;border:1px solid var(--borde-fuerte);border-radius:var(--r-campo);overflow:hidden}
.det-sufijo input{flex:1;min-width:0;border:0;border-radius:0;min-height:40px;padding:0 10px;font:14px var(--fuente)}
.det-sufijo input:focus-visible{outline:2px solid var(--acento);outline-offset:-2px}
.det-sufijo span{display:flex;align-items:center;padding:0 10px;background:var(--papel);border-left:1px solid var(--borde);
font-size:13.5px;color:var(--suave);white-space:nowrap}
.det-cert{display:flex;align-items:flex-start;gap:6px;font-size:12.5px;color:var(--suave);margin:10px 0 0;overflow-wrap:anywhere}
.det-cert svg{color:var(--verde);flex:none;margin-top:1px}
.det-desplegar{width:100%;min-height:48px;font-size:15px;gap:8px}
.det-resumen-cab{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:10px}
.det-resumen dl{margin:0;display:flex;flex-direction:column;gap:10px}
.det-resumen dt{font-size:12.5px;color:var(--suave)}
.det-resumen dd{margin:0;font-size:14px;font-weight:500;overflow-wrap:anywhere}
@media (max-width:1100px){
  .det-grid{grid-template-columns:1fr}
  .det-lado{position:static}
}
@media (max-width:640px){
  .det-interruptores{grid-template-columns:1fr}
  .det-cuadricula{grid-template-columns:repeat(2,minmax(0,1fr))}
  .det .btn,.det-tab{min-height:44px}
  .det-acciones .btn{flex:1 1 100%}
}
"""

JS = r"""
(function(){
  var form=document.getElementById('det-form');if(!form)return;
  form.classList.add('js');
  var datos={};try{datos=JSON.parse(document.getElementById('det-catalogo').textContent);}catch(e){}
  var cat=datos.catalogo||{},img=datos.imagenes||{};
  var $=function(s){return form.querySelector(s);};
  var CAMPOS=['instalar','construir','arrancar','puerto','salida'];
  var texto=$('#det-texto'),editado=$('#det-editado'),base=$('#det-base');
  var sucio=false,pendiente=null;

  /* ---- pestanas ---- */
  var tabs=[].slice.call(form.querySelectorAll('.det-tab'));
  function mostrar(gid){
    tabs.forEach(function(t){var s=t.id==='det-tab-'+gid;t.setAttribute('aria-selected',s?'true':'false');t.tabIndex=s?0:-1;
      document.getElementById(t.getAttribute('aria-controls')).hidden=!s;});
  }
  var activa=tabs.filter(function(t){return t.getAttribute('aria-selected')==='true';})[0];
  if(activa)mostrar(activa.id.slice(8));
  tabs.forEach(function(t,i){
    t.addEventListener('click',function(){mostrar(t.id.slice(8));});
    t.addEventListener('keydown',function(ev){
      var d=ev.key==='ArrowRight'?1:ev.key==='ArrowLeft'?-1:0;if(!d)return;
      var n=tabs[(i+d+tabs.length)%tabs.length];n.focus();mostrar(n.id.slice(8));ev.preventDefault();});
  });

  /* ---- Dockerfile generado: el mismo algoritmo que generar_dockerfile en el servidor ---- */
  function shell(pre,c){return pre+' ['+['/bin/sh','-c',c].map(function(x){return JSON.stringify(x);}).join(', ')+']';}
  function generar(fw,c){
    var f=cat[fw];if(!f)return '';
    var len=f.lenguaje,im=img[len]||['',''],construye=c.construccion_activa&&len!=='estatico',
        arranca=c.arranque_activo&&len!=='estatico',p=c.puerto,s=c.salida||'.';
    var pasos=construye?[c.instalar,c.construir].filter(Boolean):[];
    var L=['# Generado por la plataforma para '+f.nombre+'. Revíselo antes de aprobarlo.'];
    var dos=construye&&(!arranca||im[0]!==im[1]);
    if(dos){L.push('FROM '+im[0]+' AS construccion','WORKDIR /srv','COPY . .');
      pasos.forEach(function(x){L.push(shell('RUN',x));});L.push('');}
    if(!arranca){
      var o=dos?'--from=construccion /srv'+(s==='.'?'':'/'+s):s;
      L.push('FROM nginx:alpine','COPY '+o+' /usr/share/nginx/html','EXPOSE 80');return L.join('\n')+'\n';}
    L.push('FROM '+im[1]);
    if(len==='php'){
      L.push('RUN a2enmod rewrite','ENV APACHE_DOCUMENT_ROOT='+(s==='.'?'/var/www/html':'/var/www/html/'+s),
        "RUN sed -ri -e 's!/var/www/html!${APACHE_DOCUMENT_ROOT}!g' /etc/apache2/sites-available/*.conf");
      if(p!==80)L.push("RUN sed -ri -e 's/^Listen 80$/Listen "+p+"/' /etc/apache2/ports.conf && sed -ri -e 's/:80>/:"+p+">/' /etc/apache2/sites-available/*.conf");
      L.push('COPY '+(dos?'--from=construccion /srv':'.')+' /var/www/html','RUN chown -R www-data:www-data /var/www/html','WORKDIR /var/www/html');
    }else if(len==='go'){
      L.push('RUN apk add --no-cache ca-certificates','WORKDIR /srv','COPY --from=construccion /srv/'+s+' /srv/'+s);
    }else{L.push('WORKDIR /srv','COPY . .');pasos.forEach(function(x){L.push(shell('RUN',x));});}
    var env={node:'ENV NODE_ENV=production PORT='+p,python:'ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT='+p,
             ruby:'ENV RAILS_ENV=production RACK_ENV=production PORT='+p}[len]||('ENV PORT='+p);
    L.push(env,'EXPOSE '+p,shell('CMD','exec '+c.arrancar));
    return L.join('\n')+'\n';
  }
  function leer(){
    var c={};CAMPOS.forEach(function(k){var i=$('input[name='+k+']');c[k]=i?i.value.trim():'';});
    c.puerto=parseInt(c.puerto,10)||0;c.salida=(c.salida.replace(/\/+$/,'')||'.');
    c.construccion_activa=!!($('input[name=construccion_activa]')||{}).checked;
    c.arranque_activo=!!($('input[name=arranque_activo]')||{}).checked;return c;
  }
  function elegido(){var r=$('input[name=framework]:checked');return r?r.value:'';}
  function actualizar(){
    var fw=elegido(),c=leer(),t=$('#det-arranque-txt');
    if(t)t.textContent=c.arranque_activo?'Servidor en el puerto '+(c.puerto||''):'Archivos estáticos servidos con nginx';
    if(texto&&editado&&editado.value!=='1')texto.value=generar(fw,c);
    var r=document.getElementById('det-r-fw');if(r&&cat[fw])r.textContent=cat[fw].nombre;
    /* icono del catalogo: lo arma el servidor (marcas.icono), aqui solo se copia */
    var ri=document.getElementById('det-r-fw-icono');if(ri&&cat[fw])ri.innerHTML=cat[fw].icono;
  }
  function aplicar(fw){
    var f=cat[fw];if(!f)return;var c=f.config;
    CAMPOS.forEach(function(k){var i=$('input[name='+k+']');if(i)i.value=c[k]==null?'':c[k];});
    var b=$('input[name=construccion_activa]'),a=$('input[name=arranque_activo]');
    if(b)b.checked=!!c.construccion_activa;if(a)a.checked=!!c.arranque_activo;
    if(base)base.value=fw;sucio=false;
    var s=$('#det-sub');if(s)s.textContent=f.nombre+': valores por omisión aplicados';
    $('#det-cambio').hidden=true;actualizar();
  }
  function marcar(fw){var r=form.querySelector('input[name=framework][value="'+fw+'"]');if(r){r.checked=true;
    mostrar(r.closest('.det-grupo').id.slice(6));}}

  form.addEventListener('change',function(ev){
    var el=ev.target;
    if(el.name==='framework'){
      if(!$('input[name=instalar]')){form.submit();return;}   /* primera eleccion: el servidor pinta la configuracion */
      if(sucio){pendiente=el.value;$('#det-cambio-fw').textContent=(cat[el.value]||{}).nombre||'';$('#det-cambio').hidden=false;}
      else aplicar(el.value);
      return;
    }
    if(el.name==='construccion_activa'||el.name==='arranque_activo'){sucio=true;marcarEditado();actualizar();}
  });
  function marcarEditado(){var s=$('#det-sub'),fw=elegido();if(s&&cat[fw])s.textContent=cat[fw].nombre+': valores editados';}
  form.addEventListener('input',function(ev){
    var el=ev.target;
    if(CAMPOS.indexOf(el.name)>=0){sucio=true;marcarEditado();actualizar();}
    if(el===texto){editado.value='1';var e=$('#det-df-estado');if(e){e.textContent='Editado a mano';e.className='insignia neutro';}
      var b=form.querySelector('[data-det=regenerar]');if(b)b.hidden=false;}
    if(el.name==='subdominio'){var v=el.value.trim().toLowerCase()||'app',host=v+'.'+(el.nextElementSibling.textContent||'').replace(/^\./,'');
      var h=document.getElementById('det-host'),d=document.getElementById('det-r-dom');if(h)h.textContent=host;if(d)d.textContent=host;}
  });
  form.addEventListener('click',function(ev){
    var b=ev.target.closest('[data-det],[data-usar]');if(!b)return;
    if(b.hasAttribute('data-usar')){ev.preventDefault();var fw=b.getAttribute('data-usar');
      if(!$('input[name=instalar]')){location.href=b.href;return;}marcar(fw);aplicar(fw);return;}
    var a=b.getAttribute('data-det');
    if(a==='aplicar'&&pendiente){aplicar(pendiente);pendiente=null;}
    if(a==='mantener'){$('#det-cambio').hidden=true;if(base)base.value=elegido();marcarEditado();actualizar();}
    if(a==='regenerar'&&texto){editado.value='0';b.hidden=true;var e=$('#det-df-estado');
      if(e){e.textContent='Generado de la configuración';e.className='insignia ok';}actualizar();}
    if(a==='descargar'&&texto){
      var url=URL.createObjectURL(new Blob([texto.value],{type:'text/plain'}));
      var l=document.createElement('a');l.href=url;l.download='Dockerfile';document.body.appendChild(l);
      l.click();l.remove();setTimeout(function(){URL.revokeObjectURL(url);},1000);}
  });
})();
"""
