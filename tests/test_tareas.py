"""
Pruebas de las tareas programadas: analizador de cron, CronJob generado,
cuota, ejecutar ahora, borrado y aislamiento entre inquilinos.

    python -m unittest tests.test_tareas -v
"""

import datetime
import json
import os
import shutil
import tempfile
import types
import unittest

from tests.test_seguridad import cargar, values

SECRETO = "s3cr3t-no-debe-aparecer"


def values_con_env(app="siman"):
    return values(app=app).replace(
        "env: []", 'env:\n  - name: "API_URL"\n    value: "https://x.sv"\n  - name: "MODO"\n    value: "produccion"')


class Cron(unittest.TestCase):
    def setUp(self):
        self.t = cargar("tareas")
        z = self.t.zona()
        self.desde = datetime.datetime(2026, 10, 22, 21, 7, tzinfo=z)      # jueves

    def test_descripciones(self):
        casos = {
            "*/15 * * * *": "cada 15 minutos",
            "0 3 * * *": "todos los días a las 03:00",
            "*/15 * * * 1-5": "cada 15 minutos, de lunes a viernes",
            "30 2 * * 0": "los domingos a las 02:30",
            "0 9 1 * *": "el día 1 de cada mes a las 09:00",
            "0 6 * * sat,sun": "los fines de semana a las 06:00",
            "@daily": "todos los días a las 00:00",
            "0 */6 * * *": "todos los días a las 00:00, 06:00, 12:00 y 18:00",
        }
        for expresion, esperado in casos.items():
            self.assertEqual(self.t.describir(expresion), esperado, expresion)

    def test_proxima_ejecucion(self):
        sig = self.t.siguientes("0 3 * * *", self.desde, cantidad=2)
        self.assertEqual([s.strftime("%Y-%m-%d %H:%M") for s in sig], ["2026-10-23 03:00", "2026-10-24 03:00"])
        self.assertEqual(self.t.siguientes("*/15 * * * *", self.desde)[0].strftime("%H:%M"), "21:15")
        # de lunes a viernes: desde el viernes 23 a las 10:00 salta al lunes 26
        viernes = self.desde.replace(day=23, hour=10)
        self.assertEqual(self.t.siguientes("0 9 * * 1-5", viernes)[0].strftime("%Y-%m-%d"), "2026-10-26")
        # dia del mes y dia de la semana restringidos: basta uno (como cron)
        self.assertEqual(self.t.siguientes("0 9 1 * 1", self.desde)[0].strftime("%Y-%m-%d"), "2026-10-26")

    def test_invalidas(self):
        for e in ["* * * *", "61 * * * *", "0 25 * * *", "*/0 * * * *", "5-1 * * * *", "a b c d e",
                  "0 0 32 * *", "0 0 * 13 *", "0 0 * * 8", "", "0 0 * * * *"]:
            tarea, errores = self.t.validar_tarea({"nombre": "abc", "cron": e, "comando": "true"}, "ns", self.desde)
            self.assertIsNone(tarea, e)
            self.assertTrue(any("cron" in x for x in errores), (e, errores))

    def test_nunca_se_cumple(self):
        _, errores = self.t.validar_tarea({"nombre": "abc", "cron": "0 0 31 2 *", "comando": "x"}, "ns", self.desde)
        self.assertTrue(any("nunca" in x for x in errores), errores)

    def test_intervalo_minimo_de_cinco_minutos(self):
        for e in ["* * * * *", "*/2 * * * *", "0-4 * * * *"]:
            _, errores = self.t.validar_tarea({"nombre": "abc", "cron": e, "comando": "x"}, "ns", self.desde)
            self.assertTrue(any("mínimo" in x for x in errores), (e, errores))
        tarea, errores = self.t.validar_tarea({"nombre": "abc", "cron": "*/5 * * * *", "comando": "x"}, "ns", self.desde)
        self.assertFalse(errores)

    def test_nombre_comando_e_imagen(self):
        mal = [{"nombre": "A", "cron": "0 3 * * *", "comando": "x"},
               {"nombre": "../x", "cron": "0 3 * * *", "comando": "x"},
               {"nombre": "abc", "cron": "0 3 * * *", "comando": ""},
               {"nombre": "abc", "cron": "0 3 * * *", "comando": "x" * 1001},
               {"nombre": "abc", "cron": "0 3 * * *", "comando": "a\x00b"},
               {"nombre": "abc", "cron": "0 3 * * *", "comando": "x", "imagen_propia": False,
                "imagen": "paas/super-selectos/tienda:b1"},
               {"nombre": "abc", "cron": "0 3 * * *", "comando": "x", "imagen_propia": False,
                "imagen": "docker.io/paas/super-selectos/tienda:b1"},
               {"nombre": "abc", "cron": "0 3 * * *", "comando": "x", "imagen_propia": False, "imagen": "Mal Imagen"}]
        for t in mal:
            tarea, errores = self.t.validar_tarea(t, "almacenes-siman", self.desde)
            self.assertIsNone(tarea, t)
        tarea, _ = self.t.validar_tarea({"nombre": "abc", "cron": "0 3 * * *", "comando": "x", "imagen_propia": False,
                                         "imagen": "paas/almacenes-siman/siman:b1"}, "almacenes-siman", self.desde)
        self.assertEqual(tarea["imagen"], "paas/almacenes-siman/siman:b1")
        tarea, _ = self.t.validar_tarea({"nombre": "abc", "cron": "0 3 * * *", "comando": "x", "imagen_propia": False,
                                         "imagen": "python:3.12-slim"}, "almacenes-siman", self.desde)
        self.assertEqual(tarea["imagen"], "python:3.12-slim")


class Servicio(unittest.TestCase):
    """paas-tareas con kubectl simulado y carpetas temporales."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="paas-tareas-")
        self.w = cargar("watcher")
        self.t = cargar("tareas")
        self.t._watcher = self.w
        self.w.BASES = os.path.join(self.tmp, "bases")
        self.t.RAIZ = self.w.RAIZ = os.path.join(self.tmp, "clientes")
        self.t.TAREAS = os.path.join(self.tmp, "tareas")
        self.llamadas = []
        self.cronjobs = {}                  # (ns, nombre) -> manifiesto
        self.jobs = {}                      # ns -> lista de jobs
        self.cuota = {}                     # ns -> {"hard":..., "used":...}
        self.logs = "procesadas 12 sesiones\n"
        self.t._kubectl = self._kubectl
        for cliente in ("almacenes-siman", "super-selectos"):
            carpeta = os.path.join(self.t.RAIZ, cliente)
            os.makedirs(carpeta)
            with open(os.path.join(carpeta, "values.yaml"), "w", encoding="utf-8") as fh:
                fh.write(values_con_env(app="siman" if cliente == "almacenes-siman" else "tienda"))
            with open(os.path.join(carpeta, "historial.json"), "w", encoding="utf-8") as fh:
                json.dump([{"id": "1", "estado": "ok", "imagen": "paas/%s/app:git-abc" % cliente}], fh)
        # una base disponible de siman: sus variables llegan por secretKeyRef
        os.makedirs(os.path.join(self.w.BASES, "almacenes-siman"))
        with open(os.path.join(self.w.BASES, "almacenes-siman", "estado.json"), "w", encoding="utf-8") as fh:
            json.dump({"bases": {"inventario": {"estado": "disponible", "prefijo": "DB", "motor": "postgresql"}}}, fh)
        with open(os.path.join(self.w.BASES, "almacenes-siman", "inventario.json"), "w", encoding="utf-8") as fh:
            json.dump({"PASSWORD": SECRETO}, fh)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    @staticmethod
    def _r(codigo=0, salida="", error=""):
        return types.SimpleNamespace(returncode=codigo, stdout=salida, stderr=error)

    def _ns(self, args):
        return args[args.index("--namespace") + 1]

    def _kubectl(self, args, entrada=None, limite=60):
        self.llamadas.append({"args": list(args), "entrada": entrada})
        ns = self._ns(args)
        if args[:2] == ["get", "resourcequota"]:
            q = self.cuota.get(ns)
            return self._r(salida=json.dumps({"items": [{"status": q}] if q else []}))
        if args[:2] == ["get", "jobs"]:
            return self._r(salida=json.dumps({"items": self.jobs.get(ns, [])}))
        if args[:2] == ["get", "cronjobs"]:
            items = [m for (n, _), m in self.cronjobs.items() if n == ns]
            return self._r(salida=json.dumps({"items": items}))
        if args[:2] == ["get", "deployment"]:
            return self._r(salida="")
        if args[0] == "apply":
            m = json.loads(entrada)
            self.cronjobs[(ns, m["metadata"]["labels"]["paas-tarea"])] = m
            return self._r()
        if args[:2] == ["delete", "cronjob"]:
            self.cronjobs.pop((ns, args[2][len("tarea-"):]), None)
            return self._r()
        if args[:2] == ["delete", "job"]:
            return self._r()
        if args[:2] == ["create", "job"]:
            return self._r()
        if args[0] == "logs":
            return self._r(salida=self.logs)
        return self._r(1, error="no simulado")

    def deseo(self, cliente, tareas, extra=None):
        datos = {"tareas": tareas}
        datos.update(extra or {})
        with open(os.path.join(self.t.RAIZ, cliente, "tareas.json"), "w", encoding="utf-8") as fh:
            json.dump(datos, fh)

    def pasada(self, cliente="almacenes-siman"):
        return self.t.reconciliar(cliente, self.w.CLIENTES[cliente])

    def comandos(self):
        return [" ".join(c["args"]) + " " + (c["entrada"] or "") for c in self.llamadas]

    def test_cronjob_con_las_mismas_variables_y_secretos(self):
        self.deseo("almacenes-siman", [{"nombre": "limpiar", "cron": "0 3 * * *", "comando": "python limpiar.py"}])
        estado = self.pasada()
        m = self.cronjobs[("almacenes-siman", "limpiar")]
        self.assertEqual(m["metadata"]["namespace"], "almacenes-siman")
        self.assertEqual(m["spec"]["schedule"], "0 3 * * *")
        self.assertEqual(m["spec"]["timeZone"], self.t.ZONA)
        self.assertEqual(m["spec"]["concurrencyPolicy"], "Forbid")
        pod = m["spec"]["jobTemplate"]["spec"]["template"]["spec"]
        c = pod["containers"][0]
        self.assertEqual(c["command"], ["/bin/sh", "-c", "python limpiar.py"])
        self.assertEqual(c["image"], "paas/almacenes-siman/app:git-abc")
        nombres = {v["name"]: v for v in c["env"]}
        self.assertEqual(nombres["API_URL"]["value"], "https://x.sv")
        self.assertEqual(nombres["DB_PASSWORD"]["valueFrom"]["secretKeyRef"],
                         {"name": "db-inventario", "key": "PASSWORD"})
        self.assertEqual(pod["restartPolicy"], "Never")
        self.assertNotIn("app", m["spec"]["jobTemplate"]["spec"]["template"]["metadata"]["labels"],
                         "una tarea no debe recibir trafico del Service de la aplicacion")
        self.assertNotIn(SECRETO, json.dumps(m), "la contrasena no debe ir en texto en el CronJob")
        self.assertEqual(estado["tareas"]["limpiar"]["estado"], "activa")
        self.assertEqual(estado["tareas"]["limpiar"]["descripcion"], "todos los días a las 03:00")
        self.assertTrue(estado["tareas"]["limpiar"]["proxima"])

    def test_tope_de_tareas_del_plan(self):
        self.deseo("almacenes-siman", [{"nombre": "t%d-x" % i, "cron": "0 %d * * *" % i, "comando": "true"}
                                       for i in range(1, 5)])
        estado = self.pasada()
        rechazadas = [n for n, x in estado["tareas"].items() if x["estado"] == "rechazada"]
        self.assertEqual(rechazadas, ["t4-x"])
        self.assertIn("3 tareas", estado["tareas"]["t4-x"]["motivo"])
        self.assertNotIn(("almacenes-siman", "t4-x"), self.cronjobs)

    def test_sin_cuota_se_rechaza_con_el_motivo(self):
        self.cuota["almacenes-siman"] = {"hard": {"pods": "10", "limits.memory": "2Gi"},
                                         "used": {"pods": "4", "limits.memory": "1900Mi"}}
        self.deseo("almacenes-siman", [{"nombre": "limpiar", "cron": "0 3 * * *", "comando": "true"}])
        estado = self.pasada()
        info = estado["tareas"]["limpiar"]
        self.assertEqual(info["estado"], "rechazada")
        self.assertIn("limits.memory", info["motivo"])
        self.assertFalse(self.cronjobs)

    def test_ejecutar_ahora(self):
        self.deseo("almacenes-siman", [{"nombre": "limpiar", "cron": "0 3 * * *", "comando": "true"}])
        self.pasada()
        with open(os.path.join(self.t.RAIZ, "almacenes-siman", "ejecutar.json"), "w") as fh:
            json.dump({"nombre": "limpiar", "namespace": "super-selectos"}, fh)
        estado = self.pasada()
        crear = [c["args"] for c in self.llamadas if c["args"][:2] == ["create", "job"]]
        self.assertEqual(len(crear), 1)
        self.assertIn("--from=cronjob/tarea-limpiar", crear[0])
        self.assertEqual(self._ns(crear[0]), "almacenes-siman")
        self.assertEqual(estado["manual"]["estado"], "lanzada")
        self.assertFalse(os.path.exists(os.path.join(self.t.RAIZ, "almacenes-siman", "ejecutar.json")))

    def test_ejecutar_ahora_respeta_las_simultaneas(self):
        self.deseo("almacenes-siman", [{"nombre": "limpiar", "cron": "0 3 * * *", "comando": "true"}])
        self.jobs["almacenes-siman"] = [{"metadata": {"name": "tarea-otra-1", "labels": {"paas-tarea": "otra"},
                                                      "creationTimestamp": "2026-10-22T10:00:00Z"},
                                         "status": {"active": 1}}]
        with open(os.path.join(self.t.RAIZ, "almacenes-siman", "ejecutar.json"), "w") as fh:
            json.dump({"nombre": "limpiar"}, fh)
        estado = self.pasada()
        self.assertEqual(estado["manual"]["estado"], "rechazada")
        self.assertFalse([c for c in self.llamadas if c["args"][:2] == ["create", "job"]])

    def test_se_cortan_las_que_pasan_del_tope_de_simultaneas(self):
        self.deseo("almacenes-siman", [{"nombre": "a-uno", "cron": "0 3 * * *", "comando": "true"},
                                       {"nombre": "b-dos", "cron": "0 4 * * *", "comando": "true"}])
        self.jobs["almacenes-siman"] = [
            {"metadata": {"name": "tarea-a-uno-1", "labels": {"paas-tarea": "a-uno"},
                          "creationTimestamp": "2026-10-22T10:00:00Z"}, "status": {"active": 1}},
            {"metadata": {"name": "tarea-b-dos-1", "labels": {"paas-tarea": "b-dos"},
                          "creationTimestamp": "2026-10-22T10:01:00Z"}, "status": {"active": 1}}]
        estado = self.pasada()
        borrados = [c["args"][2] for c in self.llamadas if c["args"][:2] == ["delete", "job"]]
        self.assertEqual(borrados, ["tarea-b-dos-1"])
        self.assertEqual(estado["tareas"]["b-dos"]["ultima"]["resultado"], "rechazada")

    def test_ultima_ejecucion_y_salida(self):
        self.deseo("almacenes-siman", [{"nombre": "limpiar", "cron": "0 3 * * *", "comando": "true"}])
        self.jobs["almacenes-siman"] = [{"metadata": {"name": "tarea-limpiar-29", "labels": {"paas-tarea": "limpiar"},
                                                      "creationTimestamp": "2026-10-22T09:00:00Z"},
                                         "status": {"succeeded": 1, "startTime": "2026-10-22T09:00:01Z",
                                                    "completionTime": "2026-10-22T09:00:43Z"}}]
        estado = self.pasada()
        ultima = estado["tareas"]["limpiar"]["ultima"]
        self.assertEqual((ultima["resultado"], ultima["duracion"]), ("ok", 42))
        with open(os.path.join(self.t.TAREAS, "almacenes-siman", "salidas", "limpiar.log"), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), self.logs)

    def test_se_borran_las_que_ya_no_estan(self):
        self.deseo("almacenes-siman", [{"nombre": "limpiar", "cron": "0 3 * * *", "comando": "true"},
                                       {"nombre": "resumen", "cron": "0 8 * * 1", "comando": "true"}])
        self.pasada()
        self.deseo("almacenes-siman", [{"nombre": "limpiar", "cron": "0 3 * * *", "comando": "true"}])
        self.pasada()
        self.assertNotIn(("almacenes-siman", "resumen"), self.cronjobs)
        self.assertIn(("almacenes-siman", "limpiar"), self.cronjobs)

    def test_archivo_roto_no_borra_nada(self):
        self.deseo("almacenes-siman", [{"nombre": "limpiar", "cron": "0 3 * * *", "comando": "true"}])
        self.pasada()
        with open(os.path.join(self.t.RAIZ, "almacenes-siman", "tareas.json"), "w") as fh:
            fh.write("{roto")
        self.pasada()
        self.assertIn(("almacenes-siman", "limpiar"), self.cronjobs)

    def test_un_namespace_ajeno_en_el_archivo_no_afecta_a_otro_inquilino(self):
        self.deseo("almacenes-siman",
                   [{"nombre": "limpiar", "cron": "0 3 * * *", "comando": "true", "namespace": "super-selectos"}],
                   {"namespace": "super-selectos"})
        with open(os.path.join(self.t.RAIZ, "almacenes-siman", "ejecutar.json"), "w") as fh:
            json.dump({"nombre": "limpiar", "namespace": "super-selectos"}, fh)
        self.pasada()
        self.pasada()
        for c in self.llamadas:
            self.assertEqual(self._ns(c["args"]), "almacenes-siman", c["args"])
        self.assertNotIn("super-selectos", "".join(self.comandos()))
        self.assertFalse(os.path.exists(os.path.join(self.t.TAREAS, "super-selectos")))

    def test_imagen_ajena_no_se_aplica(self):
        self.deseo("almacenes-siman", [{"nombre": "limpiar", "cron": "0 3 * * *", "comando": "true",
                                        "imagen_propia": False, "imagen": "paas/super-selectos/tienda:b1"}])
        estado = self.pasada()
        self.assertFalse(self.cronjobs)
        self.assertNotIn("limpiar", estado["tareas"])
        self.assertTrue(estado["errores"])


class Panel(unittest.TestCase):
    """consola_tareas con perfiles de dos inquilinos."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="paas-tareas-panel-")
        self.ct = cargar("consola_tareas")
        self.t = self.ct.t
        self.t.TAREAS = os.path.join(self.tmp, "tareas")
        self.perfiles = {}
        for usuario, ns in (("a", "super-selectos"), ("b", "almacenes-siman")):
            carpeta = os.path.join(self.tmp, "clientes", ns)
            os.makedirs(carpeta)
            self.perfiles[usuario] = {"usuario": usuario, "namespace": ns, "archivo": os.path.join(carpeta, "values.yaml"),
                                      "plan": {"maxReplicas": 3, "maxRpm": 300, "maxConexiones": 10},
                                      "csrf": "c", "base": "/proyectos/app"}
        # estado y salida de una tarea secreta de a
        os.makedirs(os.path.join(self.t.TAREAS, "super-selectos", "salidas"))
        with open(os.path.join(self.t.TAREAS, "super-selectos", "estado.json"), "w", encoding="utf-8") as fh:
            json.dump({"tareas": {"respaldo": {"estado": "activa", "ultima": {"resultado": "ok"}}}}, fh)
        with open(os.path.join(self.t.TAREAS, "super-selectos", "salidas", "respaldo.log"), "w", encoding="utf-8") as fh:
            fh.write("SALIDA-PRIVADA-DE-A")
        self.ct.crear(self.perfiles["a"], {}, self._form("respaldo"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    @staticmethod
    def _form(nombre="limpiar", cron="0 3 * * *", comando="python limpiar.py", **extra):
        f = {"nombre": [nombre], "cron": [cron], "comando": [comando], "imagen_propia": ["on"]}
        f.update({k: [v] for k, v in extra.items()})
        return f

    def _deseo(self, usuario):
        with open(os.path.join(os.path.dirname(self.perfiles[usuario]["archivo"]), "tareas.json"), encoding="utf-8") as fh:
            return json.load(fh)["tareas"]

    def test_crear_escribe_solo_en_la_carpeta_de_la_sesion(self):
        errores = self.ct.crear(self.perfiles["b"], {}, self._form(namespace="super-selectos"))
        self.assertEqual(errores, [])
        self.assertEqual([x["nombre"] for x in self._deseo("b")], ["limpiar"])
        self.assertEqual([x["nombre"] for x in self._deseo("a")], ["respaldo"])
        self.assertNotIn("namespace", self._deseo("b")[0])

    def test_b_no_ve_el_estado_ni_la_salida_de_a(self):
        for nombre in ("respaldo", "../super-selectos/respaldo", "..", "respaldo/../../x", "RESPALDO"):
            self.assertIsNone(self.ct.vista_salida(self.perfiles["b"], nombre), nombre)
        html = self.ct.vista_tareas(self.perfiles["b"], {}, {})
        self.assertNotIn('tar-nombre">respaldo', html)
        self.assertNotIn("SALIDA-PRIVADA-DE-A", html)
        self.assertIn("SALIDA-PRIVADA-DE-A", self.ct.vista_salida(self.perfiles["a"], "respaldo"))

    def test_namespace_del_perfil_manipulado_no_lee_nada(self):
        perfil = dict(self.perfiles["b"], namespace="../super-selectos")
        self.assertIn("No se pudieron leer", self.ct.vista_tareas(perfil, {}, {}))

    def test_ejecutar_y_eliminar_solo_tareas_propias(self):
        self.assertTrue(self.ct.ejecutar(self.perfiles["b"], "respaldo", {}))
        self.assertTrue(self.ct.eliminar(self.perfiles["b"], "respaldo", {"confirmar": ["respaldo"]}))
        self.assertEqual([x["nombre"] for x in self._deseo("a")], ["respaldo"])
        self.ct.crear(self.perfiles["b"], {}, self._form())
        self.assertEqual(self.ct.ejecutar(self.perfiles["b"], "limpiar", {}), [])
        with open(os.path.join(os.path.dirname(self.perfiles["b"]["archivo"]), "ejecutar.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["nombre"], "limpiar")
        self.assertTrue(self.ct.eliminar(self.perfiles["b"], "limpiar", {}), "eliminar exige confirmacion")
        self.assertEqual(self.ct.eliminar(self.perfiles["b"], "limpiar", {"confirmar": ["limpiar"]}), [])
        self.assertEqual(self._deseo("b"), [])

    def test_validaciones_y_tope(self):
        self.assertTrue(self.ct.crear(self.perfiles["b"], {}, self._form(cron="* * * * *")))
        self.assertTrue(self.ct.crear(self.perfiles["b"], {}, self._form(
            imagen_propia="off", imagen="paas/super-selectos/tienda:b1")))
        for i in range(3):
            self.assertEqual(self.ct.crear(self.perfiles["b"], {}, self._form(nombre="t%d-x" % i)), [])
        errores = self.ct.crear(self.perfiles["b"], {}, self._form(nombre="t9-x"))
        self.assertTrue(any("3 tareas" in x for x in errores), errores)
        self.assertTrue(self.ct.crear(self.perfiles["b"], {}, self._form(nombre="t0-x")))

    def test_vista_escapa_y_describe(self):
        self.ct.crear(self.perfiles["b"], {}, self._form(comando="echo '<script>alert(1)</script>'"))
        html = self.ct.vista_tareas(self.perfiles["b"], {}, {})
        self.assertNotIn("<script>alert(1)", html)
        self.assertIn("Todos los días a las 03:00", html)
        self.assertIn("0 3 * * *", html)

    def test_estados_vacio_y_sin_guion_largo(self):
        html = self.ct.vista_tareas(self.perfiles["b"], {}, {})
        self.assertIn("Todavía no tiene tareas programadas", html)
        with open(self.t.__file__, encoding="utf-8") as fh:
            textos = html + self.ct.CSS + self.ct.JS + fh.read()
        self.assertNotIn("—", textos)


if __name__ == "__main__":
    unittest.main()
