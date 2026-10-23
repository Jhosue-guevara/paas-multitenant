"""
Pruebas de las alertas: deteccion de cada evento, sin repetir avisos,
proteccion SSRF del webhook, firma, correo desactivado y aislamiento.

    python -m unittest tests.test_alertas -v
"""

import datetime
import hashlib
import hmac
import json
import os
import shutil
import socket
import tempfile
import types
import unittest

from tests.test_seguridad import cargar, values

NS = "almacenes-siman"
SECRETO = "ab" * 32


def respuesta(codigo=0, salida=""):
    return types.SimpleNamespace(returncode=codigo, stdout=salida, stderr="")


class Base(unittest.TestCase):
    def setUp(self):
        self.a = cargar("alertas")
        self.tmp = tempfile.mkdtemp(prefix="paas-alertas-")
        self.a.RAIZ = os.path.join(self.tmp, "clientes")
        self.a.ALERTAS = os.path.join(self.tmp, "alertas")
        self.a.w.registrar = lambda *x: None
        self.a.PERMITIR_HTTP = False
        self.a.IPS_BLOQUEADAS = set()
        self.a.SMTP_HOST = ""
        # Estado del mundo simulado
        self.disponibles, self.deseadas = 2, 2
        self.certs = []
        self.rpm, self.cpu_usado, self.cpu_duro = 10.0, 0.2, 2.0
        self.prom_falla = False
        self.envios = []
        self.a.ejecutar = self._kubectl
        self.a.consultar = self._prometheus
        self.a.resolver_dns = lambda host, puerto, proto=0: [(2, 1, 6, "", ("93.184.216.34", puerto))]
        self.a.abrir_http = self._abrir
        for cliente in ("super-selectos", "almacenes-siman"):
            carpeta = os.path.join(self.a.RAIZ, cliente)
            os.makedirs(carpeta)
            with open(os.path.join(carpeta, "values.yaml"), "w", encoding="utf-8") as fh:
                fh.write(values(app="siman" if cliente == "almacenes-siman" else "tienda"))
        self.configurar("almacenes-siman", webhook="https://hooks.ejemplo.com/paas")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def configurar(self, cliente, webhook="", correo="", eventos=None):
        with open(os.path.join(self.a.RAIZ, cliente, "alertas.json"), "w", encoding="utf-8") as fh:
            json.dump({"webhook": webhook, "correo": correo, "secreto": SECRETO,
                       "eventos": eventos if eventos is not None else list(self.a.EVENTOS)}, fh)

    def historial(self, cliente_ns=NS, entradas=None):
        if entradas is not None:
            with open(os.path.join(self.a.RAIZ, "almacenes-siman", "historial.json"), "w", encoding="utf-8") as fh:
                json.dump(entradas, fh)
            return None
        ruta = os.path.join(self.a.ALERTAS, cliente_ns, "historial.jsonl")
        if not os.path.exists(ruta):
            return []
        with open(ruta, encoding="utf-8") as fh:
            return [json.loads(l) for l in fh if l.strip()]

    def _kubectl(self, cmd):
        if "deployment" in cmd:
            return respuesta(salida=json.dumps({"spec": {"replicas": self.deseadas},
                                                "status": {"availableReplicas": self.disponibles}}))
        if "certificate" in cmd:
            return respuesta(salida=json.dumps({"items": self.certs}))
        return respuesta(1)

    def _prometheus(self, ruta, param):
        if self.prom_falla:
            raise OSError("Prometheus no responde")
        q = param["query"]
        assert 'namespace="%s"' % NS in q or 'exported_namespace="%s"' % NS in q or "super-selectos" in q, q
        if "nginx" in q:
            r = [{"metric": {}, "value": [0, str(self.rpm)]}]
        else:
            r = [{"metric": {"resource": "limits.cpu", "type": "used"}, "value": [0, str(self.cpu_usado)]},
                 {"metric": {"resource": "limits.cpu", "type": "hard"}, "value": [0, str(self.cpu_duro)]}]
        return {"status": "success", "data": {"result": r}}

    def _abrir(self, esquema, host, ip, puerto, ruta, cuerpo, cabeceras):
        self.envios.append({"host": host, "ip": ip, "puerto": puerto, "ruta": ruta,
                            "cuerpo": cuerpo, "cabeceras": cabeceras})
        return 200, b"ok"

    def revisar(self, cliente="almacenes-siman"):
        return self.a.revisar_inquilino(cliente, self.a.CLIENTES[cliente])


# ============================================================ eventos
class Eventos(Base):

    def test_despliegue_fallido(self):
        self.historial(entradas=[{"id": "2", "estado": "error", "motivo": "Helm no pudo aplicar"},
                                 {"id": "1", "estado": "ok", "revision": "1"}])
        enviados = self.revisar()
        self.assertEqual([e["evento"] for e in enviados], ["despliegue_fallido"])
        self.assertIn("Helm no pudo aplicar", enviados[0]["mensaje"])
        self.assertEqual(len(self.envios), 1)

    def test_caida_necesita_dos_revisiones(self):
        self.disponibles = 0
        self.assertEqual(self.revisar(), [], "una sola revision sin replicas no es una caida")
        self.assertEqual([e["evento"] for e in self.revisar()], ["caida"])

    def test_consumo_por_encima_del_80(self):
        self.rpm = 280                       # plan de siman: 300
        claves = {e["clave"] for e in self.revisar()}
        self.assertIn("consumo:rpm", claves)
        self.cpu_usado = 1.9
        self.rpm = 10
        claves = {e["clave"]: e["estado"] for e in self.revisar()}
        self.assertEqual(claves.get("consumo:limits.cpu"), "activa")
        self.assertEqual(claves.get("consumo:rpm"), "resuelta")

    def test_certificado_por_vencer(self):
        vence = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        lejos = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.certs = [{"metadata": {"name": "siman-tls"}, "status": {"notAfter": vence}},
                      {"metadata": {"name": "otro-tls"}, "status": {"notAfter": lejos}}]
        enviados = self.revisar()
        self.assertEqual([e["clave"] for e in enviados], ["certificado:siman-tls"])

    def test_evento_no_elegido_no_se_envia(self):
        self.configurar("almacenes-siman", webhook="https://hooks.ejemplo.com/paas", eventos=["caida"])
        self.historial(entradas=[{"id": "2", "estado": "error"}])
        self.assertEqual(self.revisar(), [])
        self.assertEqual(self.envios, [])


# ============================================================ sin repetir
class SinRepetir(Base):

    def test_no_se_reenvia_mientras_sigue_activa(self):
        self.historial(entradas=[{"id": "2", "estado": "error"}])
        self.revisar()
        self.revisar()
        self.revisar()
        self.assertEqual(len(self.envios), 1)

    def test_otro_fallo_mientras_sigue_activa_tampoco(self):
        self.historial(entradas=[{"id": "2", "estado": "error"}])
        self.revisar()
        self.historial(entradas=[{"id": "3", "estado": "error"}, {"id": "2", "estado": "error"}])
        self.revisar()
        self.assertEqual(len(self.envios), 1)

    def test_se_resuelve_y_vuelve_a_ocurrir(self):
        self.historial(entradas=[{"id": "2", "estado": "error"}])
        self.revisar()
        self.historial(entradas=[{"id": "3", "estado": "ok"}, {"id": "2", "estado": "error"}])
        resuelta = self.revisar()
        self.assertEqual([e["estado"] for e in resuelta], ["resuelta"])
        self.historial(entradas=[{"id": "4", "estado": "error"}, {"id": "3", "estado": "ok"}])
        de_nuevo = self.revisar()
        self.assertEqual([e["estado"] for e in de_nuevo], ["activa"])
        self.assertEqual([json.loads(x["cuerpo"])["estado"] for x in self.envios], ["activa", "resuelta", "activa"])

    def test_sin_datos_no_se_da_por_resuelta(self):
        self.rpm = 290
        self.revisar()
        self.prom_falla = True
        self.assertEqual(self.revisar(), [], "Prometheus caido no resuelve la alerta de consumo")
        self.prom_falla = False
        self.assertEqual(self.revisar(), [], "sigue activa: no se repite")

    def test_el_estado_y_el_historial_quedan_en_la_zona_del_administrador(self):
        self.historial(entradas=[{"id": "2", "estado": "error"}])
        self.revisar()
        self.assertTrue(os.path.exists(os.path.join(self.a.ALERTAS, NS, "estado.json")))
        self.assertEqual(len(self.historial()), 1)


# ============================================================ SSRF
class Webhook(Base):

    def rechazo(self, url, resuelve=None):
        if resuelve:
            self.a.resolver_dns = lambda host, puerto, proto=0: [(2, 1, 6, "", (ip, puerto)) for ip in resuelve]
        ok, detalle = self.a.publicar_webhook(url, {"evento": "prueba"}, SECRETO)
        self.assertFalse(ok, "se envio a %s" % url)
        self.assertEqual(self.envios, [], "hubo conexion con %s" % url)
        return detalle

    def test_ips_internas(self):
        for url in ("https://127.0.0.1/x", "https://10.0.0.5/x", "https://169.254.169.254/latest/meta-data",
                    "https://192.168.49.2/", "https://[::1]/", "https://[::ffff:127.0.0.1]/", "https://0.0.0.0/",
                    "https://172.16.3.4/", "https://100.64.0.1/"):
            self.rechazo(url)

    def test_nombres_internos(self):
        for url in ("https://localhost/x", "https://api.svc/x", "https://web.default.svc.cluster.local/",
                    "https://impresora.local/"):
            self.rechazo(url)

    def test_nombre_que_resuelve_a_una_ip_privada(self):
        self.rechazo("https://interno.ejemplo.com/x", resuelve=["10.1.2.3"])
        self.rechazo("https://mixto.ejemplo.com/x", resuelve=["93.184.216.34", "192.168.1.10"])

    def test_esquema_puerto_y_credenciales(self):
        self.assertIn("https", self.rechazo("http://hooks.ejemplo.com/x"))
        self.assertIn("puerto", self.rechazo("https://hooks.ejemplo.com:8443/x"))
        self.assertIn("usuario", self.rechazo("https://usuario:clave@hooks.ejemplo.com/x"))
        self.rechazo("ftp://hooks.ejemplo.com/x")
        self.rechazo("https://hooks.ejemplo.com/x#frag")

    def test_http_solo_si_se_permite(self):
        self.a.PERMITIR_HTTP = True
        ok, _ = self.a.publicar_webhook("http://hooks.ejemplo.com/x", {"evento": "prueba"}, SECRETO)
        self.assertTrue(ok)
        self.assertEqual(self.envios[0]["puerto"], 80)

    def test_redireccion_no_se_sigue(self):
        self.a.abrir_http = lambda *a: (self.envios.append(1) or (302, b""))
        ok, detalle = self.a.publicar_webhook("https://hooks.ejemplo.com/x", {"evento": "prueba"}, SECRETO)
        self.assertFalse(ok)
        self.assertIn("redireccion", detalle)
        self.assertEqual(len(self.envios), 1, "una sola peticion: la redireccion no se siguio")

    def test_se_conecta_a_la_ip_validada(self):
        """Contra DNS rebinding: la conexion usa la IP revisada y el nombre solo para Host y SNI."""
        ok, _ = self.a.publicar_webhook("https://hooks.ejemplo.com/ruta?a=1", {"evento": "prueba"}, SECRETO)
        self.assertTrue(ok)
        e = self.envios[0]
        self.assertEqual((e["host"], e["ip"], e["puerto"], e["ruta"]),
                         ("hooks.ejemplo.com", "93.184.216.34", 443, "/ruta?a=1"))

    def test_firma_hmac(self):
        self.a.publicar_webhook("https://hooks.ejemplo.com/x", {"evento": "caida", "mensaje": "ñ"}, SECRETO)
        e = self.envios[0]
        esperada = "sha256=" + hmac.new(SECRETO.encode(), e["cuerpo"], hashlib.sha256).hexdigest()
        self.assertEqual(e["cabeceras"]["X-PaaS-Firma"], esperada)

    def test_ips_bloqueadas_por_configuracion(self):
        self.a.IPS_BLOQUEADAS = {"93.184.216.34"}
        self.rechazo("https://hooks.ejemplo.com/x")


class Correo(Base):

    def test_desactivado_sin_smtp(self):
        self.configurar("almacenes-siman", correo="equipo@ejemplo.com")
        self.historial(entradas=[{"id": "2", "estado": "error"}])
        enviados = self.revisar()
        self.assertEqual(len(enviados), 1, "la alerta queda registrada aunque el correo este desactivado")
        canal = enviados[0]["canales"]["correo"]
        self.assertFalse(canal["ok"])
        self.assertIn("desactivado", canal["detalle"])


# ============================================================ aislamiento
class Aislamiento(Base):

    def test_cada_inquilino_en_su_carpeta(self):
        self.configurar("super-selectos", webhook="https://selectos.ejemplo.com/x")
        self.historial(entradas=[{"id": "2", "estado": "error"}])
        self.revisar("almacenes-siman")
        self.assertEqual(self.historial("super-selectos"), [])
        self.assertTrue(all(e["host"] == "hooks.ejemplo.com" for e in self.envios),
                        "el aviso de siman fue al webhook de otro inquilino")

    def test_alertas_json_con_namespace_ajeno_no_cambia_nada(self):
        with open(os.path.join(self.a.RAIZ, "almacenes-siman", "alertas.json"), "w", encoding="utf-8") as fh:
            json.dump({"webhook": "https://hooks.ejemplo.com/x", "eventos": ["despliegue_fallido"],
                       "namespace": "super-selectos", "secreto": SECRETO}, fh)
        self.historial(entradas=[{"id": "2", "estado": "error"}])
        self.revisar("almacenes-siman")
        self.assertEqual(self.historial("super-selectos"), [])
        self.assertEqual(len(self.historial(NS)), 1)

    def test_prueba_solo_del_cliente_de_la_carpeta(self):
        open(os.path.join(self.a.RAIZ, "almacenes-siman", "prueba.json"), "w").close()
        self.revisar("almacenes-siman")
        self.assertEqual([x["evento"] for x in self.historial(NS)], ["prueba"])
        self.assertFalse(os.path.exists(os.path.join(self.a.RAIZ, "almacenes-siman", "prueba.json")))


# ============================================================ panel
class Panel(unittest.TestCase):

    def setUp(self):
        self.c = cargar("consola_alertas")
        self.tmp = tempfile.mkdtemp(prefix="paas-alertas-panel-")
        self.c.ALERTAS = os.path.join(self.tmp, "alertas")
        self.c.SMTP_HOST = ""
        self.perfiles = {}
        for ns in ("super-selectos", "almacenes-siman"):
            carpeta = os.path.join(self.tmp, "clientes", ns)
            os.makedirs(carpeta)
            self.perfiles[ns] = {"namespace": ns, "archivo": os.path.join(carpeta, "values.yaml"),
                                 "base": "/proyectos/x", "csrf": "t"}
            os.makedirs(os.path.join(self.c.ALERTAS, ns))
        with open(os.path.join(self.c.ALERTAS, "super-selectos", "historial.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"fecha": "2026-10-22T10:00:00", "evento": "caida", "estado": "activa",
                                 "mensaje": "SECRETO DE SELECTOS", "canales": {}}) + "\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_guardar_valida_ssrf(self):
        b = self.perfiles["almacenes-siman"]
        for url in ("http://x.com/a", "https://127.0.0.1/", "https://u:p@x.com/", "https://x.com:8443/",
                    "https://localhost/", "https://[::1]/", "https://169.254.169.254/"):
            self.assertTrue(self.c.guardar(b, {"webhook": [url]}), "el panel acepto %s" % url)
        self.assertEqual(self.c.guardar(b, {"webhook": ["https://hooks.ejemplo.com/x"], "eventos": ["caida"]}), [])
        conf = self.c.leer_config(b)
        self.assertEqual(conf["eventos"], ["caida"])
        self.assertRegex(conf["secreto"], r"^[0-9a-f]{64}$")

    def test_guardar_escribe_solo_en_la_carpeta_de_la_sesion(self):
        b = self.perfiles["almacenes-siman"]
        self.c.guardar(b, {"webhook": ["https://hooks.ejemplo.com/x"], "namespace": ["super-selectos"],
                           "archivo": ["/tmp/x"]})
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "clientes", "almacenes-siman", "alertas.json")))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "clientes", "super-selectos", "alertas.json")))

    def test_no_ve_el_historial_de_otro(self):
        html = self.c.vista_alertas(self.perfiles["almacenes-siman"], {"evento": ["caida"], "namespace": ["super-selectos"]})
        self.assertNotIn("SECRETO DE SELECTOS", html)
        self.assertIn("No hay alertas de este tipo", html)
        self.assertIn("SECRETO DE SELECTOS", self.c.vista_alertas(self.perfiles["super-selectos"], {}))

    def test_correo_desactivado_se_dice(self):
        html = self.c.ajustes_alertas(self.perfiles["almacenes-siman"])
        self.assertIn("preparado pero desactivado", html)

    def test_prueba_exige_un_canal(self):
        b = self.perfiles["almacenes-siman"]
        self.assertTrue(self.c.pedir_prueba(b, {}))
        self.c.guardar(b, {"webhook": ["https://hooks.ejemplo.com/x"]})
        self.assertEqual(self.c.pedir_prueba(b, {}), [])

    def test_escapa_el_html_del_historial(self):
        with open(os.path.join(self.c.ALERTAS, "almacenes-siman", "historial.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"fecha": "x", "evento": "caida", "estado": "activa",
                                 "mensaje": "<script>alert(1)</script>", "canales": {}}) + "\n")
        html = self.c.vista_alertas(self.perfiles["almacenes-siman"], {})
        self.assertNotIn("<script>alert(1)", html)

    def test_sin_guion_largo(self):
        b = self.perfiles["almacenes-siman"]
        for texto in (self.c.ajustes_alertas(b), self.c.vista_alertas(b, {}), self.c.CSS, self.c.JS):
            self.assertNotIn(chr(0x2014), texto)


del Base

if __name__ == "__main__":
    unittest.main()
