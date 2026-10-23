"""
Pruebas de la reversion (helm rollback) en el watcher.

El panel deja revertir.json en la carpeta del cliente; el watcher decide sobre
que release y namespace actua por la carpeta, nunca por lo que diga el archivo.

    python -m unittest tests.test_reversion -v
"""

import copy
import json
import os
import unittest

from tests.test_seguridad import PUEDE_ENLAZAR, SIN_ENLACES, WatcherBase, registro_con

SIMAN = ("tienda-siman", "almacenes-siman")
SELECTOS = ("tienda-selectos", "super-selectos")


def valores(app="siman", repo="nginx", tag="alpine", propio="", max_rep=2, rpm=100):
    return {
        "appName": app,
        "image": {"repository": repo, "tag": tag, "pullPolicy": "IfNotPresent"},
        "replicaCount": 1,
        "autoscaling": {"enabled": True, "minReplicas": 1, "maxReplicas": max_rep, "targetCPU": 70},
        "env": [],
        "containerPort": 80,
        "dominio": {"base": "paas.local", "propio": propio, "tls": False, "emisor": ""},
        "rateLimit": {"enabled": True, "peticionesPorMinuto": rpm, "conexionesSimultaneas": 5},
    }


class ReversionBase(WatcherBase):

    def setUp(self):
        super().setUp()
        # release -> {revision: {"status", "values"}}
        self.releases = {
            SIMAN: {1: {"status": "superseded", "values": valores(tag="1.0")},
                    2: {"status": "failed", "values": valores(tag="roto")},
                    3: {"status": "deployed", "values": valores(tag="2.0")}},
            SELECTOS: {1: {"status": "superseded", "values": valores(app="tienda", tag="v1")},
                       2: {"status": "superseded", "values": valores(app="tienda", tag="v2")},
                       3: {"status": "superseded", "values": valores(app="tienda", tag="v3")},
                       7: {"status": "deployed", "values": valores(app="tienda", tag="v7")}},
        }
        self.rollback_falla = False
        base = self._ejecutar

        def ejecutar(cmd, **kw):
            if cmd and cmd[0] == "helm" and len(cmd) > 1 and cmd[1] in ("history", "get", "rollback"):
                return self._helm(list(cmd))
            return base(cmd, **kw)
        self.w.subprocess.run = ejecutar
        self.carpeta = os.path.join(self.w.RAIZ, "almacenes-siman")
        os.makedirs(self.carpeta, exist_ok=True)

    @staticmethod
    def _opcion(cmd, nombre):
        return cmd[cmd.index(nombre) + 1] if nombre in cmd else None

    def _helm(self, cmd):
        self.llamadas.append({"cmd": cmd})
        ns = self._opcion(cmd, "--namespace")
        if cmd[1] == "history":
            revs = self.releases.get((cmd[2], ns))
            if revs is None:
                return self._resultado(1, error="release: not found")
            return self._resultado(salida=json.dumps(
                [{"revision": r, "status": x["status"]} for r, x in sorted(revs.items())]))
        if cmd[1] == "get":                       # helm get values <release> ...
            revs = self.releases.get((cmd[3], ns), {})
            r = int(self._opcion(cmd, "--revision"))
            if r not in revs:
                return self._resultado(1, error="revision not found")
            return self._resultado(salida=json.dumps(revs[r]["values"]))
        # helm rollback <release> <revision>
        revs = self.releases.get((cmd[2], ns))
        if self.rollback_falla or revs is None:
            return self._resultado(1, error="rollback failed")
        destino = int(cmd[3])
        for x in revs.values():
            if x["status"] == "deployed":
                x["status"] = "superseded"
        revs[max(revs) + 1] = {"status": "deployed", "values": copy.deepcopy(revs[destino]["values"])}
        return self._resultado(salida="Rollback was a success!")

    # ---------------------------------------------------------------- ayudas
    def pedir(self, contenido):
        ruta = os.path.join(self.carpeta, "revertir.json")
        with open(ruta, "w", encoding="utf-8") as fh:
            fh.write(contenido if isinstance(contenido, str) else json.dumps(contenido))
        return ruta

    def atender(self):
        self.w.atender_reversion("almacenes-siman", self.w.CLIENTES["almacenes-siman"], self.carpeta)

    def historial(self):
        try:
            with open(os.path.join(self.carpeta, "historial.json"), encoding="utf-8") as fh:
                return json.load(fh)
        except FileNotFoundError:
            return []

    def helm(self):
        return [c["cmd"] for c in self.llamadas if c["cmd"][0] == "helm"]

    def rollbacks(self):
        return [c for c in self.helm() if c[1] == "rollback"]

    def assert_rechazada(self):
        self.assertFalse(self.rollbacks(), "se ejecuto helm rollback")
        h = self.historial()
        self.assertTrue(h, "la reversion rechazada no quedo en el historial")
        self.assertEqual(h[0]["estado"], "error", h[0])
        self.assertTrue(h[0].get("motivo"))
        return h[0]


# ============================================================ aislamiento
class AislamientoEntreInquilinos(ReversionBase):

    def test_solo_actua_sobre_el_release_y_namespace_de_la_carpeta(self):
        self.pedir({"revision": 1, "namespace": "super-selectos", "release": "tienda-selectos",
                    "cliente": "super-selectos"})
        self.atender()
        comandos = self.helm()
        self.assertTrue(self.rollbacks(), "la reversion legitima no se ejecuto")
        for cmd in comandos:
            texto = " ".join(cmd)
            self.assertNotIn("super-selectos", texto, cmd)
            self.assertNotIn("tienda-selectos", texto, cmd)
            self.assertEqual(self._opcion(cmd, "--namespace"), "almacenes-siman", cmd)
        self.assertEqual(self.rollbacks()[0][2:4], ["tienda-siman", "1"])
        # El release del otro inquilino no cambio.
        self.assertEqual(self.releases[SELECTOS][7]["status"], "deployed")

    def test_revision_que_solo_existe_en_el_otro_inquilino(self):
        self.pedir({"revision": 7})
        self.atender()
        entrada = self.assert_rechazada()
        self.assertIn("no existe", entrada["motivo"])
        self.assertEqual(self.releases[SELECTOS][7]["status"], "deployed")


# ============================================================ revisiones no validas
class RevisionNoValida(ReversionBase):

    def test_la_revision_actual(self):
        self.pedir({"revision": 3})
        self.atender()
        self.assertIn("ya es la activa", self.assert_rechazada()["motivo"])

    def test_una_revision_que_fallo(self):
        self.pedir({"revision": 2})
        self.atender()
        self.assertIn("nunca estuvo activa", self.assert_rechazada()["motivo"])

    def test_valores_que_no_son_un_entero_positivo(self):
        for valor in ("1", 1.0, -1, 0, True, False, None, [1], {"r": 1}, 10 ** 9):
            with self.subTest(valor=valor):
                self.llamadas.clear()
                try:
                    os.remove(os.path.join(self.carpeta, "historial.json"))
                except FileNotFoundError:
                    pass
                ruta = self.pedir({"revision": valor})
                self.atender()
                self.assertFalse(self.helm(), "helm se ejecuto con revision=%r" % (valor,))
                self.assertEqual(self.historial()[0]["estado"], "error")
                self.assertFalse(os.path.lexists(ruta), "la solicitud no valida no se borro")

    def test_json_roto(self):
        ruta = self.pedir("{revision: ")
        self.atender()
        self.assertFalse(self.helm())
        self.assertFalse(os.path.lexists(ruta))
        self.assertEqual(self.historial()[0]["estado"], "error")


# ============================================================ las reglas de hoy
class ReglasVigentes(ReversionBase):

    def test_dominio_que_hoy_es_de_otro_cliente(self):
        self.releases[SIMAN][1]["values"] = valores(propio="tienda.ejemplo.com", tag="1.0")
        registro_con(self.w.REGISTRO_DOMINIOS, {"tienda.ejemplo.com": "super-selectos"})
        self.pedir({"revision": 1})
        self.atender()
        entrada = self.assert_rechazada()
        self.assertTrue(any("tienda.ejemplo.com" in x for x in entrada.get("detalle", [])), entrada)

    def test_subdominio_que_hoy_es_de_otro_cliente(self):
        self.releases[SIMAN][1]["values"] = valores(app="tienda", tag="1.0")
        registro_con(self.w.REGISTRO_DOMINIOS, {"tienda.paas.local": "super-selectos"})
        self.pedir({"revision": 1})
        self.atender()
        self.assert_rechazada()

    def test_supera_el_plan(self):
        self.releases[SIMAN][1]["values"] = valores(max_rep=50, tag="1.0")
        self.pedir({"revision": 1})
        self.atender()
        self.assert_rechazada()

    def test_supera_el_limite_de_peticiones(self):
        self.releases[SIMAN][1]["values"] = valores(rpm=99999, tag="1.0")
        self.pedir({"revision": 1})
        self.atender()
        self.assert_rechazada()

    def test_imagen_de_otro_inquilino(self):
        self.releases[SIMAN][1]["values"] = valores(repo="paas/super-selectos/tienda", tag="b1")
        self.pedir({"revision": 1})
        self.atender()
        self.assert_rechazada()

    def test_imagen_propia_de_la_plataforma_se_acepta(self):
        self.releases[SIMAN][1]["values"] = valores(repo="paas/almacenes-siman/siman", tag="git-abc")
        self.pedir({"revision": 1})
        self.atender()
        self.assertTrue(self.rollbacks())
        self.assertEqual(self.historial()[0]["estado"], "ok")


# ============================================================ historial y archivo
class HistorialDeLaReversion(ReversionBase):

    def test_entrada_correcta(self):
        ruta = self.pedir({"revision": 1})
        self.atender()
        self.assertFalse(os.path.lexists(ruta), "revertir.json debe borrarse al leerlo")
        h = self.historial()
        self.assertEqual(len(h), 1, "una sola entrada, actualizada en su sitio")
        e = h[0]
        self.assertEqual(e["estado"], "ok", e)
        self.assertEqual(e["tipo"], "reversion")
        self.assertEqual(e["origen"], "Reversion de la revision 3 a la 1")
        self.assertEqual((e["desde"], e["hacia"]), (3, 1))
        self.assertEqual(e["revision"], "4")
        self.assertEqual(e["imagen"], "nginx:1.0")
        self.assertIn("duracion", e)
        self.assertEqual(self.releases[SIMAN][4]["status"], "deployed")

    def test_helm_falla(self):
        self.rollback_falla = True
        self.pedir({"revision": 1})
        self.atender()
        e = self.historial()[0]
        self.assertEqual(e["estado"], "error")
        self.assertEqual(e["origen"], "Reversion de la revision 3 a la 1")
        self.assertEqual((e["desde"], e["hacia"]), (3, 1))
        self.assertNotIn("revision", e)

    def test_sin_solicitud_no_hace_nada(self):
        self.atender()
        self.assertFalse(self.helm())
        self.assertEqual(self.historial(), [])

    def test_la_reversion_reserva_los_dominios(self):
        self.pedir({"revision": 1})
        self.atender()
        with open(self.w.REGISTRO_DOMINIOS, encoding="utf-8") as fh:
            hosts = json.load(fh)["hosts"]
        self.assertEqual(hosts["siman.paas.local"]["inquilino"], "almacenes-siman")

    @unittest.skipUnless(PUEDE_ENLAZAR, SIN_ENLACES)
    def test_revertir_json_como_enlace_simbolico(self):
        secreto = os.path.join(self.admin, "secreto.json")
        with open(secreto, "w", encoding="utf-8") as fh:
            json.dump({"revision": 1}, fh)
        ruta = os.path.join(self.carpeta, "revertir.json")
        os.symlink(secreto, ruta)
        self.atender()
        self.assertFalse(self.helm(), "el watcher siguio el enlace")
        self.assertFalse(os.path.lexists(ruta), "el enlace no se retiro")
        self.assertTrue(os.path.exists(secreto), "se borro el destino del enlace")
        self.assertEqual(self.historial()[0]["estado"], "error")


class DesplieguesCancelados(ReversionBase):

    def test_en_curso_al_arrancar_queda_cancelado(self):
        with open(os.path.join(self.carpeta, "historial.json"), "w", encoding="utf-8") as fh:
            json.dump([{"id": "2", "estado": "en_curso", "inicio": "2026-10-22T10:00:00"},
                       {"id": "1", "estado": "ok", "inicio": "2026-10-22T09:00:00"}], fh)
        self.w.cancelar_pendientes(self.carpeta)
        h = {x["id"]: x for x in self.historial()}
        self.assertEqual(h["2"]["estado"], "cancelado")
        self.assertTrue(h["2"].get("motivo"))
        self.assertIn("fin", h["2"])
        self.assertEqual(h["1"]["estado"], "ok")

    def test_carpeta_inexistente(self):
        self.w.cancelar_pendientes(os.path.join(self.tmp, "no-existe"))


del WatcherBase

if __name__ == "__main__":
    unittest.main()
