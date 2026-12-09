"""`relaybrain install embedder --adopt` (stand-alone design v0.2 G4, slice S1, card 029705b4).

A hand-built host-units estate (production and DEV were built by hand: no install-state.json) gets the same embedder
step a clean install runs, without the installer's state file:

A1  an estate that HAS install-state.json is refused (it takes the normal path), and so is an estate under a restore.
A2  every fact is read from the estate's config/api.json and ingest configuration and verified, or refused by name:
    regular files reached through no link, writable by their owner only, one non-root owner for both, schema 1, one
    deployment id in both, one content store in both, a database block in both, known driver types with one lexical
    driver, no other embedder already configured.
A3  the vector driver goes in BESIDE the existing drivers (act A keeps the kf driver), and the step changes exactly
    `embedder` and `drivers` in config/api.json and `embedding` in the ingest configuration: the database, logins,
    governor and kf blocks are never rewritten. The two files as they were are kept beside them (the way back).
A4  order: the named embedder unit is restarted on the estate's TLS files, the vector generation is activated through
    the estate's own venv as the estate's owner against the named ingest configuration, the configuration is written,
    and only then are the named API and ingest units restarted.
A5  no install-state.json is ever written; the adopted facts go to embedder-adoption.json. A re-run is idempotent and
    keeps the first backup.
A6  an adoption is only ever the pinned embedder turned on with a passing parity check: --keyword-only and a pin
    without parity are refused before any configuration changes.
A7  the embedder unit template (deployment/embedder/relaybrain-embedder.service) is the text the installer renders;
    a rendered unit has no placeholder left and refuses values that could break its command line.

Every guard has a mutant in scripts/installer_mutation_proof.py (A-*).
"""
import argparse
import hashlib
import io
import json
import os
import stat
import unittest
from pathlib import Path
from unittest import mock

from relaybrain import installer
from relaybrain.foundation import embedding_models
from test_installer import ROOT, Recorder, tmpdir

DEP = "6b0f3c55-0d3e-4b8f-9a51-2f7c6a1d9e01"
API_UNIT = "relaybrain-site-api.service"
INGEST_UNIT = "relaybrain-site-ingest.service"
EMBEDDER_UNIT = "relaybrain-site-embedder.service"
WEIGHTS = b"gguf-bge-m3-adopt-test-weights"
WEIGHTS_SHA = hashlib.sha256(WEIGHTS).hexdigest()


class HandBuilt:
    """A hand-built host-units estate: config/api.json and config/ingest.json written by an operator, no install state.
    The file owner is the test's own (non-root) account, as the services' account is in production."""

    def __init__(self, test, *, api=None, ingest=None):
        self.test = test
        self.base = tmpdir(test)
        self.root = os.path.join(self.base, "estate")
        os.makedirs(os.path.join(self.root, "config"))
        self.cas = os.path.join(self.root, "cas")
        self.api = api if api is not None else {
            "schema_version": 1,
            "deployment": {"id": DEP, "issuer": "relayhall", "audience": "relaybrain", "chain": "c" * 32},
            "database": {"host": "relaybrain-pg", "hostaddr": "192.0.2.7", "dbname": "relaybrain",
                         "sslrootcert_file": self.root + "/public/pg-ca.pem"},
            "logins": {"native": {"user": "relaybrain_native", "password_file": self.root + "/secrets/native.pw"}},
            "cas": self.cas,
            "categories": ["relaybrain:note", "kf:private", "kf:shared", "kf:attachment"],
            "drivers": [{"type": "lexical"}, {"type": "kf"}],
            "kf": {"broker_url": "https://broker.invalid:8940", "credential_file": self.root + "/secrets/kf.cred",
                   "notes": True},
            "governor": {"target": "kf", "credential_file": self.root + "/secrets/kf-write.cred",
                         "documents": {"store": "native", "accounts": ["11111111-1111-4111-8111-111111111111"]}},
        }
        self.ingest = ingest if ingest is not None else {
            "schema_version": 1, "deployment": {"id": DEP, "issuer": None, "audience": None},
            "database": {"host": "relaybrain-pg", "hostaddr": "192.0.2.7", "dbname": "relaybrain"},
            "login": {"user": "relaybrain_ingest", "password_file": self.root + "/secrets/ingest.pw"},
            "cas": self.cas,
        }
        self.write("config/api.json", self.api)
        self.write("config/ingest.json", self.ingest)
        self.original = {rel: Path(self.root, rel).read_bytes() for rel in ("config/api.json", "config/ingest.json")}
        self.chowned = []
        self.estate = installer.Estate(self.root, chown=self.chown)
        self.runner = Recorder()
        self.output = io.StringIO()
        self.weights = os.path.join(self.base, "bge-m3.gguf")
        Path(self.weights).write_bytes(WEIGHTS)

    # The services' account: this (non-root) test account, or, when the suite runs as root (CI), a fixed non-root
    # uid the files are given, as an operator gives them to the service user.
    OWNER = (os.getuid(), os.getgid()) if os.geteuid() != 0 else (1002, 1002)

    def chown(self, fd, uid, gid):
        """The installer's ownership seam: recorded, and applied for real when the suite runs as root (CI), so a
        re-run reads the files as an install leaves them (owned by the services' account, not by root)."""
        self.chowned.append((uid, gid))
        if os.geteuid() == 0:
            os.fchown(fd, uid, gid)

    def write(self, rel, doc, mode=0o600):
        path = Path(self.root, rel)
        path.write_text(json.dumps(doc, indent=1))
        os.chmod(path, mode)
        if os.geteuid() == 0:
            os.chown(path, *self.OWNER)

    def args(self, **overrides):
        values = dict(keyword_only=False, pin=None, weights=self.weights, download=False, parity_report=None,
                      accept_licence=False, threads=8, adopt=True, api_unit=API_UNIT, ingest_unit=INGEST_UNIT,
                      embedder_unit=EMBEDDER_UNIT, ingest_config=None, venv="/opt/relaybrain/venv")
        values.update(overrides)
        return argparse.Namespace(**values)

    def run(self, **overrides):
        with mock.patch.object(installer, "check_venv", lambda venv: venv), \
                mock.patch.dict(embedding_models.DEFAULT_BGE_M3_PIN_DOCUMENT["weights"],
                                {"sha256": WEIGHTS_SHA, "size_bytes": len(WEIGHTS)}):
            return installer.run_embedder(self.args(**overrides), estate=self.estate, output=self.output,
                                          input_fn=None, runner=self.runner)

    def json(self, rel):
        return json.loads(Path(self.root, rel).read_text())

    def unchanged(self):
        return all(Path(self.root, rel).read_bytes() == data for rel, data in self.original.items())


class AdoptTurnsTheEmbedderOnBesideTheFabric(unittest.TestCase):
    def test_the_vector_driver_goes_in_beside_kf_and_nothing_else_in_the_configuration_changes(self):
        est = HandBuilt(self)
        result = est.run()
        self.assertEqual(result["parity"], "passed")
        api = est.json("config/api.json")
        self.assertEqual([d["type"] for d in api["drivers"]], ["lexical", "vector", "kf"])
        self.assertEqual(api["drivers"][1]["embedder_url"], "https://127.0.0.1:%d/v1/embeddings" % installer.EMBEDDER_PORT)
        self.assertEqual(api["embedder"]["endpoint"], api["drivers"][1]["embedder_url"])
        self.assertEqual(api["embedder"]["ca_file"], est.root + "/" + installer.EMBEDDER_CA_FILE)
        # A3: exactly `embedder` and `drivers` changed; the database, logins, governor and kf blocks are as they were
        self.assertEqual({k: v for k, v in api.items() if k not in ("embedder", "drivers")},
                         {k: v for k, v in est.api.items() if k != "drivers"})
        ingest = est.json("config/ingest.json")
        self.assertEqual(ingest["embedding"]["model"], "bge-m3")
        self.assertEqual(ingest["embedding"]["ca_file"], est.root + "/" + installer.EMBEDDER_CA_FILE)
        self.assertEqual({k: v for k, v in ingest.items() if k != "embedding"}, est.ingest)

    def test_the_configuration_as_it_was_is_kept_beside_it(self):
        est = HandBuilt(self)
        est.run()
        for rel, data in est.original.items():
            backup = Path(est.root, rel + installer.ADOPT_BACKUP_SUFFIX)
            self.assertEqual(backup.read_bytes(), data, rel)
            self.assertEqual(stat.S_IMODE(os.lstat(backup).st_mode), 0o600, rel)

    def test_no_install_state_is_written_and_the_adoption_is_recorded(self):
        est = HandBuilt(self)
        est.run()
        self.assertFalse(os.path.lexists(os.path.join(est.root, installer.STATE_FILE)))
        record = est.json(installer.ADOPTION_FILE)
        self.assertTrue(record["adopted"])
        self.assertEqual((record["api_unit"], record["ingest_unit"], record["embedder_unit"]),
                         (API_UNIT, INGEST_UNIT, EMBEDDER_UNIT))
        self.assertEqual(record["deployment_id"], DEP)
        self.assertEqual((record["puid"], record["pgid"]), HandBuilt.OWNER)
        self.assertEqual(record["embedder"]["generation_id"], "11111111-1111-4111-8111-111111111111")
        self.assertEqual(stat.S_IMODE(os.lstat(os.path.join(est.root, installer.ADOPTION_FILE)).st_mode), 0o600)

    def test_the_steps_run_in_order_with_the_estates_own_units_venv_owner_and_ingest_configuration(self):
        est = HandBuilt(self)
        seen_at_api_restart = []
        restart_api = ["systemctl", "try-restart", API_UNIT]
        est.runner.answers.insert(0, (lambda argv: argv == restart_api,
                                      lambda argv: seen_at_api_restart.append(est.json("config/api.json")) or b""))
        est.run()
        argvs = est.runner.argvs()
        emb = argvs.index(["systemctl", "restart", EMBEDDER_UNIT])
        act = next(i for i, a in enumerate(argvs) if "activate-embedder" in a)
        api = argvs.index(restart_api)
        ing = argvs.index(["systemctl", "try-restart", INGEST_UNIT])
        self.assertLess(emb, act)
        self.assertLess(act, api)
        self.assertLess(act, ing)
        activation = est.runner.calls[act]
        self.assertEqual(activation["argv"][0], "/opt/relaybrain/venv/bin/python")
        self.assertEqual(activation["user"], HandBuilt.OWNER)
        self.assertEqual(activation["argv"][activation["argv"].index("--ingest-config") + 1],
                         est.root + "/config/ingest.json")
        self.assertEqual([d["type"] for d in seen_at_api_restart[0]["drivers"]], ["lexical", "vector", "kf"])
        # the installer's own unit names are never used on an adopted estate
        self.assertNotIn(["systemctl", "try-restart", installer.HOST_UNITS[0]], argvs)
        self.assertFalse(any("compose" in a for a in argvs))

    def test_a_named_ingest_configuration_is_the_one_read_and_written(self):
        est = HandBuilt(self)
        os.makedirs(os.path.join(est.root, "etc"))
        est.write("etc/pg-ingest.json", est.ingest)
        os.unlink(os.path.join(est.root, "config/ingest.json"))
        est.run(ingest_config="etc/pg-ingest.json")
        self.assertIn("embedding", est.json("etc/pg-ingest.json"))
        act = next(c for c in est.runner.calls if "activate-embedder" in c["argv"])
        self.assertEqual(act["argv"][act["argv"].index("--ingest-config") + 1], est.root + "/etc/pg-ingest.json")

    def test_a_rerun_is_idempotent_and_keeps_the_first_backup(self):
        est = HandBuilt(self)
        est.run()
        first = est.json("config/api.json")
        est.run()
        self.assertEqual(est.json("config/api.json"), first)
        self.assertEqual([d["type"] for d in est.json("config/api.json")["drivers"]], ["lexical", "vector", "kf"])
        self.assertEqual(Path(est.root, "config/api.json" + installer.ADOPT_BACKUP_SUFFIX).read_bytes(),
                         est.original["config/api.json"])

    def test_the_embedder_unit_is_rendered_into_the_estate(self):
        est = HandBuilt(self)
        est.run(threads=6)
        unit = Path(est.root, installer.EMBEDDER_UNIT_RENDERED).read_text()
        self.assertNotRegex(unit, r"RELAYBRAIN_[A-Z_]+")
        self.assertIn(installer.LLAMACPP_IMAGE, unit)
        self.assertIn("--threads 6", unit)
        self.assertIn("--cpus 6", unit)
        self.assertIn("--user %d:%d" % HandBuilt.OWNER, unit)
        self.assertIn("--publish 127.0.0.1:%d:%d" % (installer.EMBEDDER_PORT, installer.EMBEDDER_PORT), unit)
        self.assertIn(est.root + "/tls/embedder.pem:/run/relaybrain-embedder/server.pem:ro", unit)
        self.assertIn(est.root + "/models/%s.gguf:/models/model.gguf:ro" % WEIGHTS_SHA, unit)

    def test_the_cli_reaches_the_adoption(self):
        est = HandBuilt(self)
        with mock.patch.object(installer, "check_venv", lambda venv: venv), \
                mock.patch.dict(embedding_models.DEFAULT_BGE_M3_PIN_DOCUMENT["weights"],
                                {"sha256": WEIGHTS_SHA, "size_bytes": len(WEIGHTS)}):
            code = installer.main(["install", "embedder", "--estate", est.root, "--weights", est.weights, "--adopt",
                                   "--api-unit", API_UNIT, "--ingest-unit", INGEST_UNIT,
                                   "--embedder-unit", EMBEDDER_UNIT, "--venv", "/opt/relaybrain/venv"],
                                  runner=est.runner, output=io.StringIO(), chown=lambda fd, uid, gid: None)
        self.assertEqual(code, 0)
        self.assertEqual([d["type"] for d in est.json("config/api.json")["drivers"]], ["lexical", "vector", "kf"])


class AdoptRefusesWhatItCannotVerify(unittest.TestCase):
    """A2/A1/A6: each refusal is named, and nothing in the configuration is changed by a refused run."""

    def refused(self, est, needle, **overrides):
        with self.assertRaises(installer.InstallerRefused) as caught:
            est.run(**overrides)
        self.assertIn(needle, str(caught.exception))
        self.assertTrue(est.unchanged(), "a refused adoption changed the configuration")
        self.assertFalse(os.path.lexists(os.path.join(est.root, installer.ADOPTION_FILE)))
        self.assertFalse(os.path.lexists(os.path.join(est.root, "config/api.json" + installer.ADOPT_BACKUP_SUFFIX)))
        self.assertFalse(any("systemctl" in c["argv"] or "activate-embedder" in c["argv"] for c in est.runner.calls))
        return caught.exception

    def test_an_installer_built_estate_is_refused(self):
        est = HandBuilt(self)
        Path(est.root, installer.STATE_FILE).write_text("{}")
        self.refused(est, "install-state.json")

    def test_an_estate_under_a_restore_is_refused(self):
        est = HandBuilt(self)
        Path(est.root, installer.RESTORE_DENY_LOCK).write_text("{}")
        self.refused(est, "denied posture")

    def test_keyword_only_is_not_an_adoption(self):
        self.refused(HandBuilt(self), "--keyword-only", keyword_only=True, weights=None)

    def test_units_must_be_named_and_distinct(self):
        for overrides, needle in (({"api_unit": None}, "--api-unit"), ({"ingest_unit": None}, "--ingest-unit"),
                                  ({"api_unit": "pg source.service"}, "--api-unit"),
                                  ({"ingest_unit": "../x.service"}, "--ingest-unit"),
                                  ({"embedder_unit": "embedder"}, "--embedder-unit"),
                                  ({"ingest_unit": API_UNIT}, "three units")):
            with self.subTest(overrides=overrides):
                self.refused(HandBuilt(self), needle, **overrides)

    def test_a_missing_or_linked_or_writable_configuration_is_refused(self):
        est = HandBuilt(self)
        os.unlink(os.path.join(est.root, "config/api.json"))
        est.original.pop("config/api.json")
        self.refused(est, "missing")
        est = HandBuilt(self)
        real = os.path.join(est.base, "elsewhere.json")
        os.rename(os.path.join(est.root, "config/api.json"), real)
        os.symlink(real, os.path.join(est.root, "config/api.json"))
        est.original.pop("config/api.json")
        self.refused(est, "symbolic link")
        for rel in ("config/api.json", "config/ingest.json"):
            for mode in (0o620, 0o602):
                with self.subTest(rel=rel, mode=oct(mode)):
                    est = HandBuilt(self)
                    os.chmod(os.path.join(est.root, rel), mode)
                    self.refused(est, "group- or other-writable")
        for bad in ("../ingest.json", "config/../config/ingest.json", "/etc/ingest.json", "config/api.json"):
            with self.subTest(ingest_config=bad):
                self.refused(HandBuilt(self), "ingest" if bad == "config/api.json" else "clean relative path",
                             ingest_config=bad)

    def test_a_root_owned_or_split_ownership_configuration_is_refused(self):
        real_lstat = os.lstat

        def lstat_as(owners):
            def fake(path, *a, **kw):
                info = real_lstat(path, *a, **kw)
                for suffix, (uid, gid) in owners.items():
                    if str(path).endswith(suffix):
                        values = list(info)
                        values[stat.ST_UID], values[stat.ST_GID] = uid, gid
                        return os.stat_result(values)
                return info
            return fake
        for owners, needle in (({"config/api.json": (0, 0), "config/ingest.json": (0, 0)}, "belongs to root"),
                               ({"config/ingest.json": (HandBuilt.OWNER[0] + 1, HandBuilt.OWNER[1])}, "different accounts")):
            with self.subTest(needle=needle):
                est = HandBuilt(self)
                with mock.patch.object(installer.os, "lstat", lstat_as(owners)):
                    self.refused(est, needle)

    def test_each_inconsistent_configuration_is_refused_by_name(self):
        cases = (
            ("api", lambda a: a.__setitem__("schema_version", 2), "config/api.json schema_version"),
            ("ingest", lambda i: i.__setitem__("schema_version", 2), "config/ingest.json schema_version"),
            ("api", lambda a: a["deployment"].__setitem__("id", "not-a-uuid"), "no deployment id"),
            ("api", lambda a: a.pop("deployment"), "no deployment id"),
            ("ingest", lambda i: i["deployment"].__setitem__("id", "6b0f3c55-0d3e-4b8f-9a51-2f7c6a1d9e02"),
             "names another deployment"),
            ("api", lambda a: a.pop("database"), "config/api.json has no database block"),
            ("ingest", lambda i: i.pop("database"), "config/ingest.json has no database block"),
            ("ingest", lambda i: i.__setitem__("cas", "/elsewhere/cas"), "same content store"),
            ("api", lambda a: a.__setitem__("cas", "relative/cas"), "same content store"),
            ("api", lambda a: a.__setitem__("drivers", [{"type": "lexical"}, {"type": "qdrant-fixture"}]),
             "drivers must be"),
            ("api", lambda a: a.__setitem__("drivers", ["lexical", "kf"]), "drivers must be"),
            ("api", lambda a: a.__setitem__("drivers", []), "drivers must be"),
            ("api", lambda a: a.__setitem__("drivers", [{"type": "kf"}]), "one lexical driver"),
            ("api", lambda a: a.__setitem__("drivers", [{"type": "lexical"}, {"type": "lexical"}]), "one lexical driver"),
            ("api", lambda a: a.__setitem__("embedder", {"endpoint": "https://embed.invalid/v1/embeddings"}),
             "already names another embedder"),
            ("ingest", lambda i: i.__setitem__("embedding", {"model": "bge-m3", "ca_file": "/other/ca.pem"}),
             "already names another embedding provider"),
        )
        for which, change, needle in cases:
            with self.subTest(needle=needle):
                probe = HandBuilt(self)
                api, ingest = json.loads(json.dumps(probe.api)), json.loads(json.dumps(probe.ingest))
                change(api if which == "api" else ingest)
                self.refused(HandBuilt(self, api=api, ingest=ingest), needle)

    def test_a_pin_without_a_passing_parity_check_changes_no_configuration(self):
        est = HandBuilt(self)
        pin_path = os.path.join(est.base, "pin.json")
        doc = json.loads(json.dumps(embedding_models.DEFAULT_BGE_M3_PIN_DOCUMENT))
        doc["weights"].update(sha256=WEIGHTS_SHA, size_bytes=len(WEIGHTS))
        Path(pin_path).write_text(json.dumps(doc))
        exc = self.refused(est, "passing parity check", pin=pin_path)
        self.assertIsInstance(exc, installer.InstallerRefused)

    def test_adopt_flags_without_adopt_are_refused(self):
        est = HandBuilt(self)
        Path(est.root, installer.STATE_FILE).write_text("{}")
        for flag, bad_val in (
                ("api_unit", "x.service"), ("ingest_unit", "x.service"), ("embedder_unit", "x.service"),
                ("ingest_config", "config/ingest.json"), ("venv", "config/ingest.json"), ("embedder_port", 8781)):
            with self.subTest(flag=flag):
                overrides = dict(adopt=False, api_unit=None, ingest_unit=None, embedder_unit=None, venv=None,
                                 embedder_port=None)
                overrides[flag] = bad_val
                with self.assertRaises(installer.InstallerRefused) as caught:
                    est.run(**overrides)
                self.assertIn("only with --adopt", str(caught.exception))

    def test_custom_embedder_port_updates_unit_endpoints_and_activation(self):
        est = HandBuilt(self)
        est.run(embedder_port=8781)
        api = est.json("config/api.json")
        self.assertEqual(api["drivers"][1]["embedder_url"], "https://127.0.0.1:8781/v1/embeddings")
        self.assertEqual(api["embedder"]["endpoint"], "https://127.0.0.1:8781/v1/embeddings")
        unit = Path(est.root, installer.EMBEDDER_UNIT_RENDERED).read_text()
        self.assertIn("--publish 127.0.0.1:8781:8781", unit)
        self.assertIn("--port 8781", unit)
        act_calls = [c for c in est.runner.calls if "activate-embedder" in c["argv"]]
        self.assertEqual(len(act_calls), 1)
        self.assertIn("https://127.0.0.1:8781/v1", act_calls[0]["argv"])

    def test_invalid_embedder_port_is_refused(self):
        for bad_port in (0, -1, 65536, True, "8781"):
            with self.subTest(bad_port=bad_port):
                self.refused(HandBuilt(self), "1 to 65535", embedder_port=bad_port)


class DriverMerge(unittest.TestCase):
    V = {"type": "vector", "embedder_url": "https://127.0.0.1:8081/v1/embeddings", "timeout_seconds": 2.0}

    def test_table(self):
        lex, kw, kf = {"type": "lexical"}, {"type": "keyword-only"}, {"type": "kf"}
        old_vector = {"type": "vector", "embedder_url": "https://old.invalid/v1/embeddings"}
        for drivers, expected in (
                (None, [lex, self.V]),
                ([], [lex, self.V]),
                ([lex, kw], [lex, self.V]),                       # a fresh install: unchanged behaviour
                ([lex, kf], [lex, self.V, kf]),                   # production today: the Fabric driver stays (act A)
                ([lex, kw, kf], [lex, self.V, kf]),
                ([kf, lex], [kf, lex, self.V]),
                ([lex, old_vector, kf], [lex, self.V, kf]),       # a re-run replaces, never duplicates
                ([lex, self.V, kf], [lex, self.V, kf]),
                ([kf], [lex, self.V, kf])):
            with self.subTest(drivers=drivers):
                self.assertEqual(installer.with_vector_driver(drivers, self.V), expected)


class EmbedderUnitTemplate(unittest.TestCase):
    STATE = {"puid": 1002, "pgid": 1003, "embedder": {"weights": "/srv/example/estate/models/%s.gguf" % ("a" * 64)}}

    def test_the_checked_in_template_is_the_text_the_installer_renders(self):
        self.assertEqual((ROOT / installer.EMBEDDER_UNIT_TEMPLATE).read_text(), installer.EMBEDDER_UNIT_TEXT)

    def test_a_rendered_unit_has_every_placeholder_replaced(self):
        unit = installer.render_embedder_unit(Path("/srv/example/estate"), self.STATE)
        self.assertNotRegex(unit, r"RELAYBRAIN_[A-Z_]+")
        self.assertIn("--user 1002:1003", unit)
        self.assertIn("--threads %d " % installer.EMBEDDER_DEFAULT_THREADS, unit)
        self.assertIn(" " + installer.LLAMACPP_IMAGE + " ", unit)
        self.assertIn("--pull never", unit)
        self.assertIn("--publish 127.0.0.1:", unit)
        self.assertIn("--health-cmd=\"curl -sf --cacert /run/relaybrain-embedder/server.pem https://127.0.0.1:%d/health || exit 1\"" % installer.EMBEDDER_PORT, unit)
        self.assertIn("--ubatch-size 2048", unit)
        self.assertNotIn("0.0.0.0:%d" % installer.EMBEDDER_PORT, unit.split("--publish", 1)[1].split("\n", 1)[0])

    def test_values_that_could_break_the_command_line_are_refused(self):
        for root, state, threads in (
                (Path("/srv/example/my estate"), self.STATE, 8),
                (Path("/srv/example/estate%i"), self.STATE, 8),
                (Path("/srv/example/estate"), dict(self.STATE, embedder={"weights": "/m/w.gguf\nExecStartPost=/bin/sh"}), 8),
                (Path("/srv/example/estate"), dict(self.STATE, embedder={}), 8),
                (Path("/srv/example/estate"), self.STATE, 0),
                (Path("/srv/example/estate"), self.STATE, 65),
                (Path("/srv/example/estate"), self.STATE, True)):
            with self.subTest(root=str(root), threads=threads):
                with self.assertRaises(installer.InstallerRefused):
                    installer.render_embedder_unit(root, state, threads=threads)


if __name__ == "__main__":
    unittest.main()
