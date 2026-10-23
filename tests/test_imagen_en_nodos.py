"""
La imagen construida tiene que estar en los nodos antes de desplegar, y el
puerto del contenedor sale del EXPOSE del Dockerfile.

    python -m unittest tests.test_imagen_en_nodos -v
"""

import json
import os
import unittest

from tests.test_seguridad import WatcherBase, values

DOCKERFILE_PY = "FROM python:3.12-slim\nWORKDIR /srv\nEXPOSE 8000\nCMD [\"python\", \"app.py\"]\n"


class ImagenEnLosNodos(WatcherBase):

    def setUp(self):
        super().setUp()
        self.w.PUERTOS = os.path.join(self.admin, "puertos.json")

    def _preparar(self, dockerfile=DOCKERFILE_PY, puerto=8080):
        # Como lo deja el panel al subir un Dockerfile: la imagen que construira la plataforma.
        texto = values(app="siman", repo="paas/almacenes-siman/siman", tag="b1")
        ruta = self.cliente("almacenes-siman", texto.replace("containerPort: 80",
                                                                            "containerPort: %d" % puerto))
        build = os.path.join(os.path.dirname(ruta), "build")
        os.makedirs(build)
        with open(os.path.join(build, "Dockerfile"), "w", encoding="utf-8") as fh:
            fh.write(dockerfile)
        with open(os.path.join(build, "solicitud.json"), "w", encoding="utf-8") as fh:
            json.dump({"archivo": "Dockerfile", "etiqueta": "b1", "etiqueta_app": "siman"}, fh)
        return ruta

    def _orden(self, prefijo):
        return [i for i, c in enumerate(self.llamadas) if " ".join(c["cmd"]).startswith(prefijo)]

    def test_carga_que_no_llega_no_se_despliega(self):
        self.carga_silenciosa_falla = True          # minikube termina con 0 pero no carga nada
        ok, entrada = self.desplegar("almacenes-siman", self._preparar())
        self.assertFalse(ok)
        self.assertFalse(self.helm_llamado(), "se desplego una imagen que no estaba en los nodos")
        self.assertIn("no llego a todos los nodos", entrada["motivo"])
        cargas = [c for c in self.llamadas if "load" in c["cmd"] and c["cmd"][0] != "docker"]
        self.assertEqual(len(cargas), self.w.INTENTOS_CARGA * 3, "un intento por nodo en cada vuelta")

    def test_rmi_despues_de_la_comprobacion(self):
        self.desplegar("almacenes-siman", self._preparar())
        comprobaciones = [i for i, c in enumerate(self.llamadas) if "inspecti" in c["cmd"]]
        borrados = [i for i, c in enumerate(self.llamadas) if c["cmd"][:2] == ["docker", "rmi"]]
        self.assertTrue(comprobaciones and borrados)
        self.assertLess(max(comprobaciones), min(i for i in borrados if i > min(comprobaciones)),
                        "docker rmi corrio antes de comprobar los nodos")

    def test_carga_parcial_se_completa_solo_en_el_nodo_que_falta(self):
        # Como en el servidor: el primer intento deja la imagen en dos nodos de tres.
        self.nodos_rebeldes = {"minikube-m03": 1}
        avisos = []
        self.w.registrar = avisos.append
        ok, entrada = self.desplegar("almacenes-siman", self._preparar())
        self.assertTrue(ok, entrada)
        cargas = [c["cmd"] for c in self.llamadas if "load" in c["cmd"] and c["cmd"][0] != "docker"]
        self.assertEqual([c[c.index("--node") + 1] for c in cargas],
                         ["minikube", "minikube-m02", "minikube-m03", "minikube-m03"])
        self.assertTrue(any("presente en minikube, minikube-m02; falta en minikube-m03" in a for a in avisos), avisos)

    def test_build_no_se_repite_con_otro_builder(self):
        self.build_sin_cargar = True
        ok, entrada = self.desplegar("almacenes-siman", self._preparar())
        self.assertFalse(ok)
        builds = [c for c in self.llamadas if "build" in c["cmd"] and c["cmd"][0] == "docker"]
        self.assertEqual(len(builds), 1, "un build no confiable no se repite sin sus limites")

    def test_sin_imagen_local_no_se_intenta_cargar(self):
        self.build_sin_cargar = True
        ok, entrada = self.desplegar("almacenes-siman", self._preparar())
        self.assertFalse(ok)
        self.assertFalse(any("load" in c["cmd"] and "image" in c["cmd"] for c in self.llamadas),
                         "no tiene sentido cargar en los nodos una imagen que no existe")
        self.assertIn("no quedo en el Docker del servidor", entrada["motivo"])

    def test_orden_construir_cargar_comprobar_borrar(self):
        self.desplegar("almacenes-siman", self._preparar())
        def primero(pred):
            return next(i for i, c in enumerate(self.llamadas) if pred(c["cmd"]))
        build = primero(lambda c: c[:2] == ["docker", "build"])
        load = primero(lambda c: "load" in c and "image" in c and c[0] != "docker")
        comprobar = primero(lambda c: "inspecti" in c)
        rmi_despues = [i for i, c in enumerate(self.llamadas) if c["cmd"][:2] == ["docker", "rmi"] and i > build]
        self.assertLess(build, load)
        self.assertLess(load, comprobar)
        self.assertTrue(all(i > comprobar for i in rmi_despues), "un rmi corrio entre el build y la comprobacion")

    def test_nodos_no_consultables(self):
        original = self.w.nodos_minikube
        self.w.nodos_minikube = lambda: None
        try:
            ok, entrada = self.desplegar("almacenes-siman", self._preparar())
        finally:
            self.w.nodos_minikube = original
        self.assertFalse(ok)
        self.assertFalse(self.helm_llamado())
        self.assertIn("No se pudo comprobar", entrada["motivo"])

    def test_imagen_de_la_plataforma_nunca_se_pide_a_docker_hub(self):
        ok, entrada = self.desplegar("almacenes-siman", self._preparar())
        self.assertTrue(ok, entrada)
        self.assertIn("pullPolicy: Never", self.values_de_helm()[0])

    def test_puerto_del_expose(self):
        ok, entrada = self.desplegar("almacenes-siman", self._preparar(puerto=8080))
        self.assertTrue(ok, entrada)
        self.assertIn("containerPort: 8000", self.values_de_helm()[0])
        self.assertIn("EXPOSE", entrada.get("nota", ""))

    def test_sin_expose_se_respeta_general(self):
        ok, entrada = self.desplegar("almacenes-siman",
                                     self._preparar(dockerfile="FROM nginx:alpine\n", puerto=8080))
        self.assertTrue(ok, entrada)
        self.assertIn("containerPort: 8080", self.values_de_helm()[0])
        self.assertNotIn("nota", entrada)

    def test_lectura_del_expose(self):
        self.assertEqual(self.w.puerto_expuesto("FROM php:8.3-apache\nEXPOSE 80\n"), 80)
        self.assertEqual(self.w.puerto_expuesto(DOCKERFILE_PY), 8000)
        self.assertIsNone(self.w.puerto_expuesto("FROM node AS b\nEXPOSE 3000\nFROM nginx\n"))
        self.assertIsNone(self.w.puerto_expuesto("FROM x\nEXPOSE $PORT 53/udp\n"))


del WatcherBase

if __name__ == "__main__":
    unittest.main()
