#!/usr/bin/env python3
"""
Deteccion del tipo de archivo que sube el cliente.

El cliente puede entregar su aplicacion de dos formas:
  a) un enlace a una imagen ya publicada en un registro
  b) un archivo para que la plataforma construya la imagen

Este modulo resuelve el caso (b). No se fia del nombre del archivo:
alguien puede subir un PDF llamado "Dockerfile" o un ejecutable llamado
"contexto.tar.gz". La identificacion se hace leyendo los primeros bytes.

Magic bytes reconocidos:
  gzip        1F 8B
  zip         50 4B 03 04        ("PK\\x03\\x04")
  bzip2       42 5A 68           ("BZh")
  xz          FD 37 7A 58 5A 00
  tar         "ustar" en el desplazamiento 257
  PDF         25 50 44 46        ("%PDF")
  PNG         89 50 4E 47
  JPEG        FF D8 FF
  ELF         7F 45 4C 46        (binario de Linux)
  MZ          4D 5A              (ejecutable de Windows)

Un Dockerfile es texto plano y NO tiene magic bytes. Se valida por firma de
contenido: la primera instruccion efectiva debe ser FROM, ARG o SYNTAX.
"""

import re
import stat
import tarfile
import zipfile

MAX_BYTES = 20 * 1024 * 1024          # 20 MB por subida
MAX_DOCKERFILE = 256 * 1024           # 256 KB para un Dockerfile suelto

# Instrucciones validas de un Dockerfile
INSTRUCCIONES = {
    "FROM", "RUN", "CMD", "LABEL", "EXPOSE", "ENV", "ADD", "COPY",
    "ENTRYPOINT", "VOLUME", "USER", "WORKDIR", "ARG", "ONBUILD",
    "STOPSIGNAL", "HEALTHCHECK", "SHELL", "MAINTAINER",
}

# Instrucciones que la plataforma rechaza por seguridad
PROHIBIDAS = {"MAINTAINER"}


def _magic(datos):
    """Identifica el formato por los bytes iniciales. Devuelve None si es texto."""
    if datos[:2] == b"\x1f\x8b":
        return "gzip"
    if datos[:4] == b"PK\x03\x04":
        return "zip"
    if datos[:3] == b"BZh":
        return "bzip2"
    if datos[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if len(datos) > 262 and datos[257:262] == b"ustar":
        return "tar"
    if datos[:4] == b"%PDF":
        return "pdf"
    if datos[:4] == b"\x89PNG":
        return "png"
    if datos[:3] == b"\xff\xd8\xff":
        return "jpeg"
    if datos[:4] == b"\x7fELF":
        return "elf"
    if datos[:2] == b"MZ":
        return "exe"
    if datos[:4] in (b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe"):
        return "binario"
    return None


def _parece_texto(datos):
    """Un archivo de texto no lleva bytes nulos y decodifica como UTF-8."""
    if b"\x00" in datos[:8192]:
        return False
    try:
        datos[:8192].decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def validar_dockerfile(texto):
    """
    Comprueba que el texto sea realmente un Dockerfile.
    Devuelve (es_valido, lista_de_problemas, imagen_base).
    """
    problemas = []
    base = None
    primera = None
    continuacion = False

    for linea in texto.splitlines():
        cruda = linea.rstrip()
        desnuda = cruda.strip()

        if continuacion:
            continuacion = cruda.endswith("\\")
            continue
        if not desnuda or desnuda.startswith("#"):
            continue

        palabra = desnuda.split(None, 1)[0].upper()
        if palabra not in INSTRUCCIONES:
            problemas.append("Instruccion desconocida: %s" % palabra[:20])
            continue
        if palabra in PROHIBIDAS:
            problemas.append("La instruccion %s esta en desuso y no se admite." % palabra)
        if primera is None:
            primera = palabra
        if palabra == "FROM" and base is None:
            partes = desnuda.split(None, 1)
            if len(partes) > 1:
                base = partes[1].split(" AS ")[0].split(" as ")[0].strip()
        continuacion = cruda.endswith("\\")

    if primera is None:
        problemas.insert(0, "El archivo no contiene ninguna instruccion de Docker.")
    elif primera not in ("FROM", "ARG"):
        problemas.insert(0, "Un Dockerfile debe empezar con FROM o ARG, no con %s." % primera)
    if base is None:
        problemas.append("No se encontro la imagen base (instruccion FROM).")

    return (not problemas), problemas, base


def inspeccionar(nombre, datos):
    """
    Punto de entrada. Recibe el nombre declarado y el contenido real.

    Devuelve un diccionario con:
      tipo       dockerfile | contexto | rechazado
      formato    gzip, zip, tar, pdf, texto...
      base       imagen base detectada, si aplica
      problemas  lista de motivos de rechazo
      aviso      discrepancia entre el nombre y el contenido real
    """
    r = {"tipo": "rechazado", "formato": None, "base": None,
         "problemas": [], "aviso": None, "nombre": nombre}

    if not datos:
        r["problemas"].append("El archivo llego vacio.")
        return r
    if len(datos) > MAX_BYTES:
        r["problemas"].append("El archivo supera los %d MB permitidos." % (MAX_BYTES // 1048576))
        return r

    formato = _magic(datos)
    r["formato"] = formato or "texto"

    # ---- Archivos comprimidos: contexto de construccion ----
    if formato in ("gzip", "zip", "tar", "bzip2", "xz"):
        if formato == "zip":
            ok, detalle, base = _revisar_zip(datos)
        elif formato in ("gzip", "tar", "bzip2", "xz"):
            ok, detalle, base = _revisar_tar(datos, formato)
        else:
            ok, detalle, base = False, ["Formato no admitido."], None
        if ok:
            r["tipo"] = "contexto"
            r["base"] = base
        else:
            r["problemas"] = detalle
        return r

    # ---- Formatos que claramente no son codigo ----
    if formato in ("pdf", "png", "jpeg", "elf", "exe", "binario"):
        r["problemas"].append(
            "El contenido real del archivo es %s, no un Dockerfile." % formato.upper())
        if nombre.lower().startswith("dockerfile"):
            r["aviso"] = ("El archivo se llama '%s' pero su contenido es %s. "
                          "La deteccion se hace por los bytes, no por el nombre."
                          % (nombre, formato.upper()))
        return r

    # ---- Texto plano: puede ser un Dockerfile ----
    if not _parece_texto(datos):
        r["problemas"].append("El archivo no es texto legible ni un formato conocido.")
        return r
    if len(datos) > MAX_DOCKERFILE:
        r["problemas"].append("El Dockerfile supera los 256 KB.")
        return r

    texto = datos.decode("utf-8", "replace")
    ok, problemas, base = validar_dockerfile(texto)
    if ok:
        r["tipo"] = "dockerfile"
        r["base"] = base
    else:
        r["problemas"] = problemas
    return r


def _revisar_tar(datos, formato):
    """Comprueba que el tar contenga un Dockerfile y no rutas peligrosas."""
    import io
    modo = {"gzip": "r:gz", "tar": "r:", "bzip2": "r:bz2", "xz": "r:xz"}[formato]
    try:
        with tarfile.open(fileobj=io.BytesIO(datos), mode=modo) as t:
            miembros = t.getmembers()
            for m in miembros:
                n = m.name
                if n.startswith("/") or ".." in n.replace("\\", "/").split("/"):
                    return False, ["El archivo contiene rutas fuera del directorio (%s)." % n[:40]], None
                # Un enlace podria apuntar a /etc/shadow o a la kubeconfig del servidor.
                if not (m.isfile() or m.isdir()):
                    return False, ["El comprimido contiene un enlace o un archivo especial (%s). "
                                   "Solo se admiten archivos y carpetas." % n[:40]], None
            nombres = [m.name for m in miembros]
            cand = [n for n in nombres
                    if n.split("/")[-1].lower() == "dockerfile" and n.count("/") <= 1]
            if not cand:
                return False, ["El comprimido no contiene un Dockerfile en la raiz."], None
            miembro = t.extractfile(cand[0])
            if miembro is None:
                return False, ["No se pudo leer el Dockerfile del comprimido."], None
            ok, problemas, base = validar_dockerfile(miembro.read().decode("utf-8", "replace"))
            return (ok, problemas, base) if not ok else (True, [], base)
    except Exception as err:
        return False, ["No se pudo abrir el comprimido: %s" % str(err)[:60]], None


def _revisar_zip(datos):
    """Igual que _revisar_tar, para archivos zip."""
    import io
    try:
        with zipfile.ZipFile(io.BytesIO(datos)) as z:
            nombres = z.namelist()
            for info in z.infolist():
                n = info.filename
                if n.startswith("/") or ".." in n.replace("\\", "/").split("/"):
                    return False, ["El archivo contiene rutas fuera del directorio (%s)." % n[:40]], None
                # Los zip de Unix guardan el tipo de archivo en los 16 bits altos.
                if stat.S_IFMT(info.external_attr >> 16) not in (0, stat.S_IFREG, stat.S_IFDIR):
                    return False, ["El comprimido contiene un enlace o un archivo especial (%s). "
                                   "Solo se admiten archivos y carpetas." % n[:40]], None
            cand = [n for n in nombres
                    if n.split("/")[-1].lower() == "dockerfile" and n.count("/") <= 1]
            if not cand:
                return False, ["El comprimido no contiene un Dockerfile en la raiz."], None
            ok, problemas, base = validar_dockerfile(z.read(cand[0]).decode("utf-8", "replace"))
            return (ok, problemas, base) if not ok else (True, [], base)
    except Exception as err:
        return False, ["No se pudo abrir el comprimido: %s" % str(err)[:60]], None


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("uso: deteccion.py <archivo>")
        sys.exit(1)
    with open(sys.argv[1], "rb") as fh:
        contenido = fh.read()
    import os
    res = inspeccionar(os.path.basename(sys.argv[1]), contenido)
    print("nombre declarado : %s" % res["nombre"])
    print("formato real     : %s" % res["formato"])
    print("clasificacion    : %s" % res["tipo"])
    if res["base"]:
        print("imagen base      : %s" % res["base"])
    if res["aviso"]:
        print("aviso            : %s" % res["aviso"])
    for p in res["problemas"]:
        print("  - %s" % p)
