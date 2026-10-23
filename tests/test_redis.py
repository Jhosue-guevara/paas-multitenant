"""
Pruebas de Redis en las bases de datos administradas.

    python -m unittest tests.test_redis -v
"""

import json
import os
import tempfile
import unittest

from tests.test_bases import BasesBase, CLAVES
from tests.test_seguridad import cargar, values


class RedisBase(BasesBase):
    def setUp(self):
        super().setUp()
        self.estado = {}
        self.cliente("almacenes-siman", values(app="siman"))
        self.vuelta()
        self.llamadas.clear()

    def _kubectl(self, cmd, entrada):
        # Un StatefulSet sin volumeClaimTemplates (Redis sin persistencia) no crea PVC.
        if cmd[1] == "apply":
            for o in json.loads(entrada)["items"]:
                ns = cmd[cmd.index("--namespace") + 1]
                self.cluster[(ns, o["kind"], o["metadata"]["name"])] = o
                plantillas = o.get("spec", {}).get("volumeClaimTemplates") if o["kind"] == "StatefulSet" else None
                if plantillas:
                    nombre = o["metadata"]["name"]
                    self.cluster[(ns, "PersistentVolumeClaim", "datos-%s-0" % nombre)] = {
                        "kind": "PersistentVolumeClaim", "metadata": {
                            "name": "datos-%s-0" % nombre, "labels": plantillas[0]["metadata"]["labels"]}}
            return self._resultado()
        return super()._kubectl(cmd, entrada)

    def crear(self, persistencia=True, prefijo="CACHE", nombre="sesiones", cliente="almacenes-siman"):
        self.pedir(cliente, [{"nombre": nombre, "motor": "redis", "prefijo": prefijo,
                              "persistencia": persistencia}])
        self.vuelta(cliente)

    def manifiesto(self, nombre="sesiones", ns="almacenes-siman"):
        return {k[1]: o for k, o in self.cluster.items() if k[0] == ns and k[2] in ("db-" + nombre,
                                                                                   "datos-db-%s-0" % nombre)}

    def aplicado(self):
        return "\n".join(e or "" for c, e in self.kubectl if c[1] == "apply")


class RedisConPersistencia(RedisBase):

    def test_volumen_y_aof(self):
        self.crear(persistencia=True)
        m = self.manifiesto()
        sts = m["StatefulSet"]["spec"]
        self.assertEqual(sts["volumeClaimTemplates"][0]["spec"]["resources"]["requests"]["storage"], "1Gi")
        self.assertIn("PersistentVolumeClaim", m)
        conf = m["Secret"]["stringData"]["redis.conf"]
        self.assertIn("appendonly yes", conf)
        self.assertIn("maxmemory-policy noeviction", conf)
        self.assertEqual(self.estado_bases()["sesiones"]["persistencia"], True)

    def test_variables_con_el_prefijo_y_url_redis(self):
        self.crear(prefijo="CACHE")
        datos = self.manifiesto()["Secret"]["stringData"]
        for clave in CLAVES:
            self.assertIn(clave, datos, "el chart inyecta las seis claves para todo motor")
        self.assertEqual(datos["PORT"], "6379")
        self.assertEqual(datos["USER"], "default")
        self.assertEqual(datos["NAME"], "0")
        self.assertEqual(datos["URL"], "redis://:%s@db-sesiones.almacenes-siman.svc.cluster.local:6379/0"
                         % datos["PASSWORD"])
        self.listos[("almacenes-siman", "db-sesiones")] = 1
        self.vuelta()
        self.assertEqual(self.w.variables_inyectadas("almacenes-siman")["CACHE_URL"], "sesiones")
        values_helm = self.values_de_helm()[-1]
        self.assertIn("db-sesiones", values_helm, "la aplicacion recibe la referencia al Secret")
        self.assertIn("CACHE", values_helm)

    def test_disponible_solo_con_la_sonda(self):
        self.crear()
        self.assertEqual(self.estado_bases()["sesiones"]["estado"], "inicializando")
        self.listos[("almacenes-siman", "db-sesiones")] = 1
        self.vuelta()
        self.assertEqual(self.estado_bases()["sesiones"]["estado"], "disponible")


class RedisSinPersistencia(RedisBase):

    def test_sin_pvc_y_en_memoria(self):
        self.crear(persistencia=False)
        m = self.manifiesto()
        sts = m["StatefulSet"]["spec"]
        self.assertNotIn("volumeClaimTemplates", sts)
        self.assertNotIn("PersistentVolumeClaim", m)
        volumenes = {v["name"]: v for v in sts["template"]["spec"]["volumes"]}
        self.assertEqual(volumenes["datos"], {"name": "datos", "emptyDir": {}})
        conf = m["Secret"]["stringData"]["redis.conf"]
        self.assertIn("appendonly no", conf)
        self.assertIn('save ""', conf)
        self.assertIn("allkeys-lru", conf)

    def test_eliminar_sin_pvc(self):
        self.crear(persistencia=False)
        self.listos[("almacenes-siman", "db-sesiones")] = 1
        self.vuelta()
        self.pedir("almacenes-siman", [])
        self.vuelta()
        self.assertNotIn("sesiones", self.estado_bases())
        self.assertFalse([k for k in self.cluster if k[0] == "almacenes-siman" and "sesiones" in k[2]])
        self.assertFalse(os.path.exists(os.path.join(self.w.BASES, "almacenes-siman", "sesiones.json")))


class ContrasenaDeRedis(RedisBase):

    def test_la_contrasena_no_esta_en_argv_ni_en_el_spec(self):
        self.crear()
        clave = self.manifiesto()["Secret"]["stringData"]["PASSWORD"]
        for cmd, _ in self.kubectl:
            self.assertNotIn(clave, " ".join(cmd), "la contrasena llego a argv de kubectl")
        sts = self.manifiesto()["StatefulSet"]
        self.assertNotIn(clave, json.dumps(sts), "la contrasena quedo en el spec del StatefulSet")
        contenedor = sts["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(contenedor["args"], ["redis-server", "/etc/redis/redis.conf"])
        self.assertEqual(contenedor["env"][0]["name"], "REDISCLI_AUTH")
        self.assertIn("secretKeyRef", contenedor["env"][0]["valueFrom"])
        sonda = " ".join(contenedor["readinessProbe"]["exec"]["command"])
        self.assertNotIn("-a ", sonda)

    def test_la_contrasena_no_llega_a_los_values(self):
        self.crear()
        clave = self.manifiesto()["Secret"]["stringData"]["PASSWORD"]
        self.listos[("almacenes-siman", "db-sesiones")] = 1
        self.vuelta()
        for t in self.values_de_helm():
            self.assertNotIn(clave, t)
        with open(os.path.join(self.w.RAIZ, "almacenes-siman", "values.yaml"), encoding="utf-8") as fh:
            self.assertNotIn(clave, fh.read())


class AislamientoRedis(RedisBase):

    def test_namespace_ajeno_en_bases_json_no_cuenta(self):
        carpeta = os.path.join(self.w.RAIZ, "almacenes-siman")
        with open(os.path.join(carpeta, "bases.json"), "w", encoding="utf-8") as fh:
            json.dump({"namespace": "super-selectos", "bases": [
                {"nombre": "sesiones", "motor": "redis", "prefijo": "CACHE", "persistencia": False,
                 "namespace": "super-selectos"}]}, fh)
        self.vuelta()
        for cmd, _ in self.kubectl:
            self.assertNotIn("super-selectos", cmd)
        self.assertTrue(("almacenes-siman", "StatefulSet", "db-sesiones") in self.cluster)

    def test_persistencia_no_booleana_se_rechaza(self):
        self.pedir("almacenes-siman", [{"nombre": "sesiones", "motor": "redis", "prefijo": "C",
                                        "persistencia": "no"}])
        self.vuelta()
        self.assertFalse(self.cluster)


class PanelRedis(unittest.TestCase):
    def setUp(self):
        self.b = cargar("consola_bases")
        self.tmp = tempfile.mkdtemp(prefix="paas-redis-")
        self.b.BASES = os.path.join(self.tmp, "admin")
        carpeta = os.path.join(self.tmp, "siman")
        os.makedirs(carpeta)
        self.archivo = os.path.join(carpeta, "values.yaml")
        with open(self.archivo, "w", encoding="utf-8") as fh:
            fh.write(values(app="siman"))
        self.perfil = {"namespace": "almacenes-siman", "archivo": self.archivo, "csrf": "x",
                       "base": "/proyectos/siman"}

    def deseadas(self):
        with open(os.path.join(os.path.dirname(self.archivo), "bases.json"), encoding="utf-8") as fh:
            return json.load(fh)["bases"]

    def test_crear_sin_persistencia(self):
        errores = self.b.crear(self.perfil, {"nombre": ["cache"], "motor": ["redis"], "prefijo": ["CACHE"],
                                             "persistencia": ["no"]})
        self.assertEqual(errores, [])
        self.assertEqual(self.deseadas()[0]["persistencia"], False)

    def test_crear_con_persistencia_por_defecto(self):
        self.assertEqual(self.b.crear(self.perfil, {"nombre": ["sesiones"], "motor": ["redis"],
                                                    "prefijo": ["SES"]}), [])
        self.assertEqual(self.deseadas()[0]["persistencia"], True)

    def test_postgres_no_guarda_persistencia(self):
        self.b.crear(self.perfil, {"nombre": ["principal"], "motor": ["postgresql"], "prefijo": ["DB"],
                                   "persistencia": ["no"]})
        self.assertNotIn("persistencia", self.deseadas()[0])

    def test_la_vista_explica_la_persistencia_sin_guion_largo(self):
        html = self.b.vista_bases(self.perfil, {}, {})
        self.assertIn("Redis 7.4", html)
        self.assertIn("sobreviven a reinicios", html)
        self.assertIn("se vacía al reiniciar", html)
        self.assertNotIn("—", html)


if __name__ == "__main__":
    unittest.main()
