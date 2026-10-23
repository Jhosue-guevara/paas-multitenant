"""
Un observador solo consulta: no ve contraseñas de bases, credenciales de las
apps del catálogo ni el secreto de firma de las alertas.

    python -m unittest tests.test_credenciales -v
"""

import json
import os
import shutil
import tempfile
import unittest

from tests.test_seguridad import cargar

CLAVE = "clave-super-secreta-123"


class CredencialesSegunElRol(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="paas-cred-")
        self.archivo = os.path.join(self.tmp, "values.yaml")
        open(self.archivo, "w").close()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def perfil(self, ver):
        return {"usuario": "u", "namespace": "almacenes-siman", "archivo": self.archivo, "csrf": "x",
                "base": "/proyectos/tienda-siman", "plan": {"maxReplicas": 3, "maxRpm": 300, "maxConexiones": 10},
                "ver_credenciales": ver}

    def test_el_observador_no_tiene_la_capacidad(self):
        p = cargar("panel")
        self.assertIn("credenciales", p.CAPACIDADES["propietario"])
        self.assertIn("credenciales", p.CAPACIDADES["desarrollador"])
        self.assertNotIn("credenciales", p.CAPACIDADES["observador"])

    def test_bases(self):
        b = cargar("consola_bases")
        b.listado = lambda perfil: [{"nombre": "inventario", "estado": "disponible", "motor": "postgresql",
                                     "prefijo": "DB"}]
        b.credenciales = lambda ns, nombre: {"HOST": "h", "PORT": "5432", "NAME": "n", "USER": "u",
                                             "PASSWORD": CLAVE}
        self.assertIn(CLAVE, b.vista_base(self.perfil(True), {}, "inventario"))
        self.assertNotIn(CLAVE, b.vista_base(self.perfil(False), {}, "inventario"))

    def test_catalogo(self):
        c = cargar("consola_catalogo")
        c.listado = lambda perfil: [{"id": "code-server", "nombre": "editor", "subdominio": "editor",
                                     "estado": "activa"}]
        c.credenciales = lambda ns, nombre: [{"etiqueta": "Contraseña", "valor": CLAVE}]
        c.cat.leer_definiciones = lambda: {}
        self.assertIn(CLAVE, c.vista_apps(self.perfil(True), {}, {}))
        self.assertNotIn(CLAVE, c.vista_apps(self.perfil(False), {}, {}))

    def test_secreto_de_las_alertas(self):
        a = cargar("consola_alertas")
        secreto = "a" * 64
        with open(os.path.join(self.tmp, "alertas.json"), "w", encoding="utf-8") as fh:
            json.dump({"webhook": "", "correo": "", "eventos": [], "secreto": secreto}, fh)
        self.assertIn(secreto, a.ajustes_alertas(self.perfil(True)))
        self.assertNotIn(secreto, a.ajustes_alertas(self.perfil(False)))


if __name__ == "__main__":
    unittest.main()
