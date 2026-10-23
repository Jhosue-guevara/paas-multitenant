"""
Pruebas del emisor de certificados (dominio.emisor).

    python -m unittest tests.test_tls -v
"""

import os
import re
import unittest

from tests.test_seguridad import WatcherBase, cargar, values


def con_tls(texto, emisor, tls=True):
    return (texto.replace('emisor: "letsencrypt-prod"', 'emisor: "%s"' % emisor)
                 .replace("tls: false", "tls: %s" % ("true" if tls else "false")))


class EmisorEnElWatcher(WatcherBase):

    def setUp(self):
        super().setUp()
        self.w.EMISOR_TLS = "paas-autofirmado"
        self.w.EMISORES_TLS = {"paas-autofirmado", "letsencrypt-staging"}

    def _desplegar(self, emisor, tls=True):
        ruta = self.cliente("almacenes-siman", con_tls(values(app="siman"), emisor, tls))
        return self.desplegar("almacenes-siman", ruta)

    def _emisor_en_helm(self):
        return re.search(r'emisor: "([^"]*)"', self.values_de_helm()[0]).group(1)

    def test_el_emisor_del_cliente_llega_a_helm(self):
        ok, entrada = self._desplegar("letsencrypt-staging")
        self.assertTrue(ok, entrada)
        self.assertEqual(self._emisor_en_helm(), "letsencrypt-staging",
                         "el watcher descarto el emisor del values.yaml del cliente")

    def test_vacio_usa_el_de_por_defecto(self):
        ok, entrada = self._desplegar("")
        self.assertTrue(ok, entrada)
        self.assertEqual(self._emisor_en_helm(), "paas-autofirmado")

    def test_un_emisor_no_ofrecido_se_rechaza_con_tls(self):
        """Los ClusterIssuer son de todo el cluster: un cliente no elige uno interno."""
        ok, entrada = self._desplegar("ca-interna-del-laboratorio")
        self.assertFalse(ok)
        self.assertFalse(self.helm_llamado())
        self.assertTrue(any("emisor" in x for x in entrada.get("detalle", [])), entrada)

    def test_sin_tls_no_se_rechaza_y_se_usa_el_de_por_defecto(self):
        """Los values.yaml anteriores traen letsencrypt-prod escrito por el panel."""
        ok, entrada = self._desplegar("letsencrypt-prod", tls=False)
        self.assertTrue(ok, entrada)
        self.assertEqual(self._emisor_en_helm(), "paas-autofirmado")

    def test_variable_de_entorno(self):
        os.environ["PAAS_EMISOR_TLS"] = "uno"
        os.environ["PAAS_EMISORES_TLS"] = "dos, tres"
        try:
            w = cargar("watcher")
        finally:
            del os.environ["PAAS_EMISOR_TLS"], os.environ["PAAS_EMISORES_TLS"]
        self.assertEqual(w.EMISOR_TLS, "uno")
        self.assertEqual(w.EMISORES_TLS, {"uno", "dos", "tres"})


class EmisorEnElPanel(unittest.TestCase):

    def setUp(self):
        self.p = cargar("panel")
        self.p.EMISOR_TLS = "paas-autofirmado"
        self.p.EMISORES_TLS = {"paas-autofirmado", "letsencrypt-staging"}
        self.plan = {"maxReplicas": 3, "maxRpm": 300, "maxConexiones": 10}

    def _escribir_y_leer(self, d):
        import tempfile
        ruta = os.path.join(tempfile.mkdtemp(prefix="paas-tls-"), "values.yaml")
        self.p.escribir_valores(ruta, d, "Cliente")
        return ruta, self.p.leer_valores(ruta)

    def test_conserva_el_emisor_al_guardar(self):
        d = self.p.valores_por_defecto()
        d.update(tls=True, emisor="letsencrypt-staging")
        _, leido = self._escribir_y_leer(d)
        self.assertEqual(leido["emisor"], "letsencrypt-staging")

    def test_el_emisor_anterior_pasa_al_de_por_defecto(self):
        d = self.p.valores_por_defecto()
        d.update(tls=True, emisor="letsencrypt-prod")
        _, leido = self._escribir_y_leer(d)
        self.assertEqual(leido["emisor"], "paas-autofirmado")

    def test_el_editor_yaml_avisa(self):
        texto = con_tls(values(app="siman"), "ca-interna")
        d, errores = self.p.validar_yaml_crudo(texto, self.plan)
        self.assertIsNone(d)
        self.assertTrue(any("emisor" in e for e in errores), errores)

    def test_lo_que_escribe_el_panel_lo_acepta_el_watcher(self):
        w = cargar("watcher")
        w.EMISOR_TLS, w.EMISORES_TLS = self.p.EMISOR_TLS, set(self.p.EMISORES_TLS)
        d = self.p.valores_por_defecto()
        d.update(tls=True, emisor="letsencrypt-staging")
        ruta, _ = self._escribir_y_leer(d)
        with open(ruta, encoding="utf-8") as fh:
            interpretado, errores = w.interpretar_values(fh.read())
        self.assertFalse(errores)
        self.assertFalse(w.validar_contra_plan("almacenes-siman", interpretado))
        self.assertIn('emisor: "letsencrypt-staging"', w.generar_values(interpretado))


class Manifiesto(unittest.TestCase):

    def test_cluster_issuer_autofirmado(self):
        ruta = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "manifiestos", "04-emisor-autofirmado.yaml")
        with open(ruta, encoding="utf-8") as fh:
            texto = fh.read()
        self.assertIn("kind: ClusterIssuer", texto)
        self.assertRegex(texto, r"(?m)^  name: paas-autofirmado$")
        self.assertRegex(texto, r"(?m)^  selfSigned: \{\}$")


del WatcherBase

if __name__ == "__main__":
    unittest.main()
