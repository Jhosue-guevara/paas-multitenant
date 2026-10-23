"""
Iconos de marca para las tarjetas de frameworks y del catalogo.

Vienen de Simple Icons (CC0, estatico/iconos/LEEME.md). No se sirven como
archivos: se toma solo el trazado de cada SVG y se arma un <svg> en linea con
el color oficial, asi una tarjeta no depende de otra peticion ni puede traer
nada mas que un trazado. Sin icono, un monograma con las iniciales.
"""

import os
import re
import json
import html

CARPETA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "estatico", "iconos")
SLUG = re.compile(r"^[a-z0-9]{1,40}$")
TRAZADO = re.compile(r'<path d="([MmLlHhVvCcSsQqTtAaZz0-9.,\- ]{1,20000})"')
COLOR = re.compile(r"^#[0-9A-Fa-f]{6}$")
_cache = {}


def _datos():
    if "marcas" not in _cache:
        try:
            with open(os.path.join(CARPETA, "marcas.json"), encoding="utf-8") as fh:
                _cache["marcas"] = json.load(fh)
        except (OSError, ValueError):
            _cache["marcas"] = {}
    return _cache["marcas"]


def _trazado(slug):
    if slug not in _cache:
        d = None
        if SLUG.match(slug or ""):
            try:
                with open(os.path.join(CARPETA, slug + ".svg"), encoding="utf-8") as fh:
                    m = TRAZADO.search(fh.read(65536))
                d = m.group(1) if m else None
            except OSError:
                d = None
        _cache[slug] = d
    return _cache[slug]


def _legible(color):
    """Colores de marca muy claros (casi blanco) no se ven sobre la tarjeta blanca."""
    r, g, b = (int(color[i:i + 2], 16) for i in (1, 3, 5))
    return (0.2126 * r + 0.7152 * g + 0.0722 * b) < 200


def icono(slug, nombre="", tam=28):
    """<svg> en linea del icono, o un monograma si no hay icono para ese slug."""
    d = _trazado(slug)
    info = _datos().get(slug, {})
    color = info.get("color", "#171717")
    if not COLOR.match(color) or not _legible(color):
        color = "#171717"
    if d:
        return ('<svg class="marca-icono" viewBox="0 0 24 24" width="%d" height="%d" role="img" '
                'aria-label="%s" fill="%s"><path d="%s"/></svg>'
                % (tam, tam, html.escape(info.get("titulo") or nombre or slug), color, d))
    iniciales = "".join(p[0] for p in re.findall(r"[A-Za-z0-9]+", nombre or slug))[:2].upper() or "?"
    return ('<span class="marca-monograma" style="width:%dpx;height:%dpx" aria-hidden="true">%s</span>'
            % (tam, tam, html.escape(iniciales)))


CSS = r"""
.marca-icono{display:block;flex:none}
.marca-monograma{display:inline-grid;place-items:center;flex:none;border-radius:8px;background:var(--papel);
border:1px solid var(--borde);font:600 12px var(--fuente);color:var(--texto)}
"""
