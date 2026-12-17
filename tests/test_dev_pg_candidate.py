import importlib.util
import json
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("dev_pg_candidate", ROOT / "scripts/validate_dev_pg_candidate.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
SHIPPED = ROOT / "deployment" / "dev-pg"
# The pinned server image (S1): pgvector/pgvector:0.8.7-pg16, local image id. OLD_PG is postgres:16, the image
# DEV ran before the store needed pgvector (registered migration 0013).
PG = "sha256:f1447071e6c8449dcf4056aa0994c81d3566ce5ee232de36b04dc25696a116dd"
OLD_PG = "sha256:80f4c7a5e91618546dce5b4fe60cf03b14c0f9efa7e40157278d122772ced8d2"
ESTATE = "${RELAYBRAIN_DEV_PG_ESTATE:?private estate directory outside Git}"
UID = "${RELAYBRAIN_DEV_PG_SERVICE_UID:?service uid of the RelayBrain host units}"
GID = "${RELAYBRAIN_DEV_PG_SERVICE_GID:?service gid of the RelayBrain host units}"
USER_LINE = '    user: "' + UID + ':' + GID + '"\n'
DATA_BIND = ("      - type: bind\n        source: " + ESTATE + "/pgdata\n"
             "        target: /var/lib/postgresql/data\n        bind:\n          create_host_path: false\n")
PASSWD_BIND = ("      - type: bind\n        source: " + ESTATE + "/postgres/passwd\n"
               "        target: /etc/passwd\n        read_only: true\n        bind:\n          create_host_path: false\n")

# Synthetic "real" identifiers for the instantiated-estate tests: invented names of each class the validator
# refuses (no deployment's value). Built by concatenation so that no private-looking literal sits in the
# repository; they only exist inside the temp copy. Addresses are RFC 5737 documentation addresses.
PROBE_DOMAIN = "residue-probe" + ".eu"
REAL = {
    "issuer": "https://core." + PROBE_DOMAIN + "/api",
    "hostname": "core." + PROBE_DOMAIN,
    "audience": "123e4567-e89b-42d3-a456-426614174000",
    "kid": "dev-" + "lifecycle-1",
    "snapshot": "/srv/" + "estate-probe/ci/example/lifecycle-output/snapshot.jwt",
    "snapshot_token": "/srv/" + "estate-probe/ci/example/lifecycle-output/snapshot.jwt",
    "helper_sha256": "ab" * 32,
    "upstream": "198.51.100.1",
    "estate": "/opt/relaybrain-dev-pg-estate",
    "primary": "198.51.100.2",
    "subnet": "198.51.100.0/28",
    # The estate instantiates one numeric identity on BOTH sides (compose user:, unit User=).
    "uid": "4242",
    "gid": "4242",
}


class Copy:
    """A throw-away copy of the shipped template directory to mutate."""
    def __init__(self, case):
        self.tmp = tempfile.TemporaryDirectory(); case.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name) / "dev-pg"; shutil.copytree(SHIPPED, self.dir)
    def edit(self, name, old, new):
        path = self.dir / name; text = path.read_text()
        assert old in text, (name, old)
        path.write_text(text.replace(old, new, 1))
    def errors(self, strict=False, allowed=frozenset()):
        return [e for e in module.validate(self.dir, strict, allowed) if not e.startswith("manifest:")]
    def allow_file(self, identifiers):
        path = Path(self.tmp.name) / "allow.json"
        path.write_text(json.dumps({"identifiers": identifiers}))
        return path
    def instantiate(self):
        """Replace every placeholder with a synthetic real value, the way an estate does."""
        (self.dir / module.MANIFEST).unlink()  # an estate carries no manifest
        self.edit(module.COMPOSE, "${RELAYBRAIN_DEV_PG_PRIMARY_ADDR:?static primary address inside RELAYBRAIN_DEV_PG_SUBNET}", REAL["primary"])
        self.edit(module.COMPOSE, "${RELAYBRAIN_DEV_PG_SUBNET:?private /28 that collides with nothing on the host}", REAL["subnet"])
        text = (self.dir / module.COMPOSE).read_text().replace(ESTATE, REAL["estate"])
        text = text.replace(UID, REAL["uid"]).replace(GID, REAL["gid"])
        (self.dir / module.COMPOSE).write_text(text)
        for unit in (module.UNIT, module.UNIT_LIFECYCLE):
            # The units run as the SAME identity; an instantiated unit carries the numeric uid AND
            # gid, so the equality the same-uid topology rests on is checkable offline (S2, D9).
            self.edit(unit, "User=RELAYBRAIN_DEV_PG_SERVICE_USER", "User=" + REAL["uid"])
            self.edit(unit, "Group=RELAYBRAIN_DEV_PG_SERVICE_GROUP", "Group=" + REAL["gid"])
        for name in (module.API_EXAMPLE, module.LIFECYCLE_EXAMPLE):
            document = json.loads((self.dir / name).read_text())
            document["deployment"]["issuer"] = REAL["issuer"]; document["deployment"]["audience"] = REAL["audience"]
            if name == module.API_EXAMPLE:
                document["clock"]["helper_sha256"] = REAL["helper_sha256"]
                document["server"]["host"] = REAL["upstream"]
            else:
                document["public_key_files"] = {REAL["kid"]: REAL["estate"] + "/public/lifecycle.pem"}
                document["snapshot_file"] = REAL["snapshot"]
            (self.dir / name).write_text(json.dumps(document, indent=2) + "\n")
        text = (self.dir / module.GATEWAY).read_text().replace(module.BIND_ADDR_TOKEN, REAL["upstream"])
        (self.dir / module.GATEWAY).write_text(text)
        return [REAL["hostname"], REAL["audience"], REAL["kid"], REAL["snapshot_token"], REAL["helper_sha256"], REAL["upstream"]]


class ShippedTemplateTests(unittest.TestCase):
    def test_shipped_template_passes_offline_validation(self):
        self.assertEqual(module.validate(SHIPPED), [])
    def test_strict_mode_on_the_shipped_template_names_only_placeholders(self):
        errors = module.validate(SHIPPED, strict=True)
        self.assertTrue(errors)
        for error in errors:
            self.assertIn("placeholder left in strict mode", error)
    def test_manifest_freezes_every_shipped_file_and_companion(self):
        manifest = json.loads((SHIPPED / "candidate-manifest.json").read_text())
        self.assertEqual(manifest["status"], "PREPARED_NOT_EXECUTED")
        for name in module.SHIPPED:
            self.assertEqual(manifest["files"]["deployment/dev-pg/" + name], module.sha256(SHIPPED / name))
        for name in module.COMPANIONS:
            self.assertEqual(manifest["files"][name], module.sha256(ROOT / name), name)
    def test_document_and_template_carry_no_private_identifier(self):
        files = [SHIPPED / n for n in module.SHIPPED] + [ROOT / module.DOC]
        self.assertEqual(module.check_private(files), [])
    def test_no_shipped_file_hard_codes_the_listen_port(self):
        port = module.api_port(json.loads((SHIPPED / module.API_EXAMPLE).read_text()))
        self.assertGreaterEqual(port, module.MIN_PORT)
        for name in (module.UNIT, module.UNIT_LIFECYCLE, module.COMPOSE, module.PG_CONF, module.PG_HBA):
            self.assertNotIn(str(port), (SHIPPED / name).read_text(), name)
        self.assertNotIn("8766", (ROOT / "scripts/validate_dev_pg_candidate.py").read_text())
    def test_shipped_units_declare_an_empty_bounding_set_and_no_ambient(self):
        # Round 12: the ONE capability directive either unit may carry, and it must be empty.
        for unit in (module.UNIT, module.UNIT_LIFECYCLE):
            text = (SHIPPED / unit).read_text()
            directives = [line for line in text.splitlines() if not line.lstrip().startswith("#") and "Capabilit" in line]
            self.assertEqual(directives, ["CapabilityBoundingSet="], unit)
            self.assertNotIn("AmbientCapabilities", text.replace("# ", "X"), unit)
    def test_shipped_compose_declares_the_service_identity_and_its_mounts(self):
        import yaml
        compose = yaml.safe_load((SHIPPED / module.COMPOSE).read_text())
        units = {name: (SHIPPED / name).read_text() for name in (module.UNIT, module.UNIT_LIFECYCLE)}
        self.assertEqual(module.check_identity(compose, units), [])
        self.assertIn(USER_LINE, (SHIPPED / module.COMPOSE).read_text())
        self.assertNotIn('user: "999', (SHIPPED / module.COMPOSE).read_text())  # the in-image uid is gone
    def test_compose_runs_postgres_only(self):
        import yaml
        compose = yaml.safe_load((SHIPPED / module.COMPOSE).read_text())
        self.assertEqual(list(compose["services"]), ["postgres"])


class ServerImageTests(unittest.TestCase):
    """DEV stage stop S-A: the store at this tree's registered version needs pgvector (0013), so postgres:16 is refused
    and pgvector/pgvector:0.8.7-pg16 (the same PostgreSQL 16.15) accepted; a store below 13 may still run postgres:16."""
    def setUp(self):
        self.copy = Copy(self)
    def image_errors(self, version=None):
        return [e for e in module.validate(self.copy.dir, version=version) if "image" in e and not e.startswith("manifest:")]
    def test_the_template_pins_the_pgvector_image(self):
        self.assertIn("    image: %s\n" % PG, (SHIPPED / module.COMPOSE).read_text())
        self.assertEqual(module.PINNED_IMAGE["image_id"], PG[len("sha256:"):])
        self.assertEqual((module.PINNED_IMAGE["name"], module.PINNED_IMAGE["pgvector"]), ("pgvector/pgvector:0.8.7-pg16", "0.8.7"))
        self.assertEqual(module.PINNED_IMAGE["repo_digest"], "7b822b0aac60967beb1ea5e576b8602c94c300a157d187f385ae3e0da199b90a")
        self.assertGreaterEqual(module.store_version(), module.PGVECTOR_FROM_VERSION)
        self.assertEqual(self.image_errors(), [])
    def test_the_old_image_is_refused_for_this_store_in_both_forms(self):
        version = module.store_version()
        self.copy.edit(module.COMPOSE, "image: %s" % PG, "image: %s" % OLD_PG)
        errors = self.image_errors()
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("image-ID form: 80f4c7a5e916 is postgres:16 (PostgreSQL 16.15) without pgvector; a store at "
                      "registered version %d needs pgvector" % version, errors[0])
        self.copy.edit(module.COMPOSE, "image: %s" % OLD_PG,
                       "image: postgres@sha256:f1c3376c26f2609ab9f29f71f824103fe2fcd8ee0346485cb6122a4f93df6f94")
        errors = self.image_errors()
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("digest-reference form: f1c3376c26f2 is postgres:16 (PostgreSQL 16.15) without pgvector", errors[0])
    def test_control_the_old_image_is_accepted_for_a_store_below_0013_and_the_new_one_at_every_version(self):
        self.copy.edit(module.COMPOSE, "image: %s" % PG, "image: %s" % OLD_PG)
        self.assertEqual(self.image_errors(version=module.PGVECTOR_FROM_VERSION - 1), [])
        self.assertTrue(self.image_errors(version=module.PGVECTOR_FROM_VERSION))
        self.copy.edit(module.COMPOSE, "image: %s" % OLD_PG, "image: %s" % PG)
        for version in (1, module.PGVECTOR_FROM_VERSION - 1, module.PGVECTOR_FROM_VERSION, module.store_version()):
            self.assertEqual(self.image_errors(version=version), [], version)
    def test_both_known_images_are_postgresql_16_15_so_the_data_directory_needs_no_pg_upgrade(self):
        # Recorded from each image's own metadata (PG_MAJOR, PG_VERSION, `postgres --version`; S1a): the same server
        # release, built for two Debian releases (the package suffix), which is why S1a checks collation versions.
        self.assertEqual({i["postgres"] for i in module.KNOWN_IMAGES}, {"16.15"})
        self.assertEqual({i["package"].split("-", 1)[0] for i in module.KNOWN_IMAGES}, {"16.15"})
        self.assertEqual(len({i["image_id"] for i in module.KNOWN_IMAGES} | {i["repo_digest"] for i in module.KNOWN_IMAGES}), 4)


class MutationTests(unittest.TestCase):
    def setUp(self):
        self.copy = Copy(self)
    def test_published_port_is_red(self):
        self.copy.edit(module.COMPOSE, USER_LINE, USER_LINE + '    ports:\n      - "5432:5432"\n')
        self.assertTrue(any("published port" in e for e in self.copy.errors()))
    def test_unpinned_image_is_red(self):
        self.copy.edit(module.COMPOSE, "image: %s" % PG, "image: postgres:16")
        self.assertTrue(any("image must be pinned" in e for e in self.copy.errors()))
    def test_foreign_image_id_is_red(self):
        self.copy.edit(module.COMPOSE, PG[len("sha256:"):], "a" * 63 + "b")
        self.assertTrue(any("image-ID form: aaaaaaaaaaaa is not a known PostgreSQL 16 image" in e for e in self.copy.errors()))
    def test_digest_reference_form_is_accepted_only_for_the_recorded_repo_digest(self):
        self.copy.edit(module.COMPOSE, "image: %s" % PG, "image: postgres@sha256:" + module.sorted_repo_digest())
        self.assertEqual([e for e in self.copy.errors() if "image" in e], [])
        self.copy.edit(module.COMPOSE, "image: postgres@sha256:" + module.sorted_repo_digest(), "image: postgres@sha256:" + "c" * 64)
        self.assertTrue(any("digest-reference form: cccccccccccc is not a known PostgreSQL 16 image" in e for e in self.copy.errors()))
    def test_tag_and_digest_image_is_red(self):
        self.copy.edit(module.COMPOSE, "image: %s" % PG, "image: postgres:16@sha256:" + module.sorted_repo_digest())
        self.assertTrue(any("tag next to its digest" in e for e in self.copy.errors()))
    def test_cap_add_is_red_and_names_the_clock_path(self):
        # cap_drop ALL is load-bearing for the CLOCK path: commoncap wants the caller's caps to be
        # a superset of the target's permitted set, and both host units hold none (r9 NOTE-1).
        self.copy.edit(module.COMPOSE, "    cap_drop:\n", "    cap_add:\n      - NET_BIND_SERVICE\n    cap_drop:\n")
        errors = [e for e in self.copy.errors() if "cap_add refused" in e]
        self.assertEqual(len(errors), 1)
        self.assertIn("superset", errors[0])
        copy = Copy(self); copy.edit(module.COMPOSE, "      - ALL\n", "      - NET_RAW\n")
        self.assertTrue(any("cap_drop must be [ALL]" in e for e in copy.errors()))
    def test_extra_hosts_is_red(self):
        self.copy.edit(module.COMPOSE, USER_LINE, USER_LINE + '    extra_hosts:\n      - "host.docker.internal:host-gateway"\n')
        self.assertTrue(any("extra_hosts refused" in e for e in self.copy.errors()))
    def test_list_form_environment_with_inline_secret_is_a_fail_line_not_a_crash(self):
        self.copy.edit(module.COMPOSE,
                       "    environment:\n      POSTGRES_DB: relaybrain\n      POSTGRES_USER: relaybrain_superuser\n      POSTGRES_PASSWORD_FILE: /run/secrets/pg_superuser_password\n"
                       "      POSTGRES_INITDB_ARGS: \"--auth-host=scram-sha-256 --auth-local=scram-sha-256 --data-checksums\"\n      PGDATA: /var/lib/postgresql/data/pgdata\n",
                       "    environment:\n      - POSTGRES_DB=relaybrain\n      - POSTGRES_USER=relaybrain_superuser\n      - POSTGRES_PASSWORD=not-a-real-secret\n      - PGDATA=/var/lib/postgresql/data/pgdata\n")
        self.assertTrue(any("inline secret value in environment: POSTGRES_PASSWORD" in e for e in self.copy.errors()))
    def test_bare_private_domain_and_project_path_are_red(self):
        self.copy.edit(module.GATEWAY, "server_name relaybrain-dev-gateway;", "server_name " + PROBE_DOMAIN + ";")
        self.copy.edit(module.UNIT, "Description=RelayBrain", "Description=/srv/" + "estate-probe/projects/relaybrain RelayBrain")
        errors = self.copy.errors()
        self.assertTrue(any("private hostname" in e for e in errors)); self.assertTrue(any("DEV estate path" in e for e in errors))
    def test_inline_password_is_red(self):
        self.copy.edit(module.COMPOSE, "      POSTGRES_PASSWORD_FILE: /run/secrets/pg_superuser_password\n",
                       "      POSTGRES_PASSWORD: not-a-real-secret\n")
        self.assertTrue(any("inline secret value" in e for e in self.copy.errors()))
    def test_secret_from_value_instead_of_file_is_red(self):
        self.copy.edit(module.COMPOSE, "  pg_superuser_password:\n    file:", "  pg_superuser_password:\n    environment:")
        self.assertTrue(any("host file path only" in e for e in self.copy.errors()))
    def test_over_budget_connections_is_red(self):
        self.copy.edit(module.PG_CONF, "max_connections = 40", "max_connections = 32")
        self.assertTrue(any("exceeds max_connections" in e for e in self.copy.errors()))
    def test_config_topology_over_budget_is_red(self):
        self.copy.edit(module.API_EXAMPLE, '"replicas": 1,', '"replicas": 3,')
        self.assertTrue(any("Resources.validate" in e for e in self.copy.errors()))
    def test_private_hostname_is_red(self):
        self.copy.edit(module.GATEWAY, "server_name relaybrain-dev-gateway;", "server_name relaybrain-dev-gateway." + PROBE_DOMAIN + ";")
        self.assertTrue(any("private hostname" in e for e in self.copy.errors()))
    def test_private_hostname_after_underscore_or_before_dash_or_paren_is_red(self):
        for value in ("x_core." + PROBE_DOMAIN, "core." + PROBE_DOMAIN + "-1", "core." + PROBE_DOMAIN + "(x)"):
            with self.subTest(value=value):
                copy = Copy(self)
                copy.edit(module.GATEWAY, "server_name relaybrain-dev-gateway;", "server_name " + value + ";")
                self.assertTrue(any("private hostname" in e for e in copy.errors()), value)

    def test_private_address_and_estate_path_are_red(self):
        self.copy.edit(module.API_EXAMPLE, '"hostaddr": "0.0.0.0"', '"hostaddr": "192.168.0.2"')
        self.copy.edit(module.PG_CONF, "# Mounted read-only", "# /srv/" + "estate-probe/ci copy; mounted read-only")
        errors = self.copy.errors()
        self.assertTrue(any("private address" in e for e in errors)); self.assertTrue(any("DEV estate path" in e for e in errors))
    def test_real_uuid_is_red(self):
        self.copy.edit(module.API_EXAMPLE, "00000000-0000-4000-8000-000000000001", REAL["audience"])
        self.assertTrue(any("(UUID" in e for e in self.copy.errors()))
    def test_docker_socket_mount_and_hardening_loss_are_red(self):
        self.copy.edit(module.COMPOSE, "        source: " + ESTATE + "/postgres/conf", "        source: /var/run/docker.sock")
        self.copy.edit(module.COMPOSE, "    read_only: true\n", "    read_only: false\n")
        errors = self.copy.errors()
        self.assertTrue(any("Docker socket" in e for e in errors)); self.assertTrue(any("read_only must be true" in e for e in errors))
    def test_inline_secret_key_in_config_example_is_red(self):
        self.copy.edit(module.LIFECYCLE_EXAMPLE, '"renewal_seconds": 10', '"renewal_seconds": 10, "password": "x"')
        self.assertTrue(any("refused by the reviewed loader" in e for e in self.copy.errors()))
    def test_plain_hba_rule_is_red(self):
        self.copy.edit(module.PG_HBA, "hostssl relaybrain  relaybrain_native             samenet        scram-sha-256",
                       "host    relaybrain  relaybrain_native             samenet        md5")
        self.assertTrue(any("hostssl + scram-sha-256" in e for e in self.copy.errors()))
    def test_local_socket_rule_for_another_role_is_red(self):
        self.copy.edit(module.PG_HBA, "local   all         relaybrain_superuser                         scram-sha-256",
                       "local   all         relaybrain_native                            scram-sha-256")
        self.assertTrue(any("hostssl + scram-sha-256" in e for e in self.copy.errors()))
    def test_wildcard_bind_is_red(self):
        self.copy.edit(module.API_EXAMPLE, '"host": "127.0.0.1",', '"host": "0.0.0.0",')
        self.assertTrue(any("never a wildcard" in e for e in self.copy.errors()))
    def test_manifest_drift_is_red(self):
        self.copy.edit(module.PG_CONF, "work_mem = 8MB", "work_mem = 9MB")
        self.assertTrue(any(e.startswith("manifest:") for e in module.validate(self.copy.dir)))
    # Round 3: the listen port is configuration (D6).
    def test_gateway_upstream_port_must_equal_the_api_port(self):
        self.copy.edit(module.GATEWAY, "RELAYBRAIN_DEV_PG_SOURCE_BIND_ADDR:8768/knowledge/get", "RELAYBRAIN_DEV_PG_SOURCE_BIND_ADDR:8769/knowledge/get")
        self.assertTrue(any("does not equal the configured api server.port" in e for e in self.copy.errors()))
    def test_privileged_or_missing_api_port_is_red(self):
        self.copy.edit(module.API_EXAMPLE, '"port": 8768', '"port": 80')
        self.copy.edit(module.GATEWAY, ":8768/knowledge/search", ":80/knowledge/search")
        errors = self.copy.errors()
        self.assertTrue(any("privileged or out of range" in e for e in errors))
        self.assertTrue(any("does not equal" in e for e in errors))  # two of three upstreams still say 8768
    def test_unit_hard_coding_a_port_is_red(self):
        self.copy.edit(module.UNIT, "--config RELAYBRAIN_DEV_PG_ESTATE/config/api.json", "--config RELAYBRAIN_DEV_PG_ESTATE/config/api.json --port 8768")
        self.assertTrue(any("listen port lives only in api.json" in e for e in self.copy.errors()))
    def test_literal_upstream_address_without_allow_file_is_red(self):
        self.copy.edit(module.GATEWAY, "RELAYBRAIN_DEV_PG_SOURCE_BIND_ADDR:8768/healthz", REAL["upstream"] + ":8768/healthz")
        self.assertTrue(any("neither the bind-address token nor an allowed identifier" in e for e in self.copy.errors()))
    # Round 3: the lifecycle singleton is a host unit (D5).
    def test_lifecycle_unit_hardening_loss_is_red(self):
        self.copy.edit(module.UNIT_LIFECYCLE, "NoNewPrivileges=yes", "NoNewPrivileges=no")
        self.copy.edit(module.UNIT_LIFECYCLE, "ProtectSystem=strict", "ProtectSystem=full")
        errors = [e for e in self.copy.errors() if module.UNIT_LIFECYCLE in e]
        self.assertEqual(len(errors), 2)
    # Round 4: per-unit hardening controls (reviewer mutants L1-L3, C1).
    def test_lifecycle_unit_with_docker_group_is_red(self):
        self.copy.edit(module.UNIT_LIFECYCLE, "Group=RELAYBRAIN_DEV_PG_SERVICE_GROUP\n", "Group=RELAYBRAIN_DEV_PG_SERVICE_GROUP\nSupplementaryGroups=docker\n")
        errors = [e for e in self.copy.errors() if module.UNIT_LIFECYCLE in e]
        self.assertTrue(any("SupplementaryGroups must be absent" in e for e in errors))
        self.assertTrue(any("docker group refused" in e for e in errors))
    def test_lifecycle_unit_with_visible_proc_is_red(self):
        self.copy.edit(module.UNIT_LIFECYCLE, "ProtectProc=invisible", "ProtectProc=default")
        self.assertTrue(any("ProtectProc=invisible required" in e for e in self.copy.errors()))
    def test_lifecycle_unit_without_restart_prevent_is_red(self):
        self.copy.edit(module.UNIT_LIFECYCLE, "RestartPreventExitStatus=3\n", "")
        self.assertTrue(any(module.UNIT_LIFECYCLE in e and "RestartPreventExitStatus=3 required" in e for e in self.copy.errors()))
    def test_source_unit_losing_its_stated_shape_is_red(self):
        self.copy.edit(module.UNIT, "SupplementaryGroups=docker\n", "")
        self.copy.edit(module.UNIT, "ProtectProc=default", "ProtectProc=invisible")
        self.copy.edit(module.UNIT, "RestartPreventExitStatus=3\n", "")
        errors = [e for e in self.copy.errors() if module.UNIT in e]
        self.assertTrue(any("SupplementaryGroups=docker required" in e for e in errors))
        self.assertTrue(any("ProtectProc=default required" in e for e in errors))
        self.assertTrue(any("RestartPreventExitStatus=3 required" in e for e in errors))
    def test_unit_with_write_paths_is_red(self):
        self.copy.edit(module.UNIT_LIFECYCLE, "ReadWritePaths=\n", "ReadWritePaths=/var/lib/relaybrain\n")
        self.assertTrue(any("ReadWritePaths must be empty" in e for e in self.copy.errors()))
    # Round 5: libpq client-certificate probe under ProtectHome=yes (D8).
    def test_unit_missing_a_pgssl_environment_line_is_red(self):
        for unit, line in ((module.UNIT, "Environment=PGSSLCERT=/nonexistent/postgresql.crt\n"),
                           (module.UNIT_LIFECYCLE, "Environment=PGSSLKEY=/nonexistent/postgresql.key\n")):
            with self.subTest(unit=unit):
                copy = Copy(self); copy.edit(unit, line, "")
                errors = [e for e in copy.errors() if unit in e]
                self.assertEqual(len(errors), 1)
                self.assertIn(line.strip() + " required", errors[0])
    def test_unit_home_override_instead_of_pgssl_is_red(self):
        self.copy.edit(module.UNIT_LIFECYCLE, "Environment=PGSSLCERT=/nonexistent/postgresql.crt\nEnvironment=PGSSLKEY=/nonexistent/postgresql.key\n",
                       "Environment=HOME=RELAYBRAIN_DEV_PG_ESTATE/state\n")
        errors = [e for e in self.copy.errors() if module.UNIT_LIFECYCLE in e]
        self.assertTrue(any("Environment=HOME override refused" in e for e in errors))
        self.assertEqual(len([e for e in errors if "required" in e]), 2)
    def test_later_environment_override_wins_and_is_red(self):
        # systemd applies the LAST assignment: an appended override must fail even though the exact line is still present.
        for unit in (module.UNIT, module.UNIT_LIFECYCLE):
            with self.subTest(unit=unit):
                copy = Copy(self)
                copy.edit(unit, "Restart=on-failure\n", "Restart=on-failure\nEnvironment=PGSSLCERT=/root/.postgresql/postgresql.crt\n")
                errors = [e for e in copy.errors() if unit in e]
                self.assertEqual(len(errors), 1)
                self.assertIn("PGSSLCERT=/nonexistent/postgresql.crt required as the effective (last) assignment", errors[0])
                self.assertIn("/root/.postgresql/postgresql.crt", errors[0])
    def test_later_directive_override_wins_for_value_checked_keys(self):
        self.copy.edit(module.UNIT_LIFECYCLE, "\n[Install]\n", "\nProtectHome=read-only\nProtectProc=default\n\n[Install]\n")
        errors = [e for e in self.copy.errors() if module.UNIT_LIFECYCLE in e]
        self.assertTrue(any("ProtectHome=yes required" in e for e in errors))
        self.assertTrue(any("ProtectProc=invisible required" in e for e in errors))
    def test_unit_keeps_protect_home(self):
        for unit in (module.UNIT, module.UNIT_LIFECYCLE):
            self.assertIn("ProtectHome=yes\n", (SHIPPED / unit).read_text())
        self.copy.edit(module.UNIT, "\nProtectHome=yes\n", "\nProtectHome=read-only\n")
        self.assertTrue(any("ProtectHome=yes required" in e for e in self.copy.errors()))
    # Round 9 (owner direction): the capability route is withdrawn. NEITHER unit may carry a
    # capability key -- PostgreSQL runs as the service uid instead (D9/G1c, check_identity).
    def test_any_capability_on_either_unit_is_red(self):
        for unit in (module.UNIT, module.UNIT_LIFECYCLE):
            for line in ("AmbientCapabilities=CAP_SYS_PTRACE\n", "CapabilityBoundingSet=CAP_SYS_PTRACE\n",
                         "AmbientCapabilities=CAP_NET_BIND_SERVICE\n", "CapabilityBoundingSet=~CAP_SYS_ADMIN\n"):
                with self.subTest(unit=unit, line=line):
                    copy = Copy(self); copy.edit(unit, "Restart=on-failure\n", line + "Restart=on-failure\n")
                    errors = [e for e in copy.errors() if unit in e]
                    self.assertTrue(errors and all("must be absent" in e or "capabilit" in e.lower() for e in errors))
    def test_both_capability_keys_at_once_are_red_on_the_source_unit(self):
        self.copy.edit(module.UNIT, "Restart=on-failure\n",
                       "AmbientCapabilities=CAP_SYS_PTRACE\nCapabilityBoundingSet=CAP_SYS_PTRACE\nRestart=on-failure\n")
        errors = [e for e in self.copy.errors() if module.UNIT in e]
        self.assertEqual(len(errors), 2)
        self.assertTrue(any("AmbientCapabilities must be absent" in e for e in errors))
        self.assertTrue(any("CapabilityBoundingSet= must be present and EMPTY" in e for e in errors))
    # Round 12: empty is not absent. The bounding set must be DECLARED and EMPTY on both units.
    def test_an_absent_bounding_set_is_red(self):
        for unit in (module.UNIT, module.UNIT_LIFECYCLE):
            with self.subTest(unit=unit):
                copy = Copy(self); copy.edit(unit, "CapabilityBoundingSet=\n", "")
                errors = [e for e in copy.errors() if unit in e]
                self.assertEqual(len(errors), 1)
                self.assertIn("must be present and EMPTY -- found no such directive", errors[0])
                self.assertIn("cap_sys_ptrace", errors[0])
    def test_a_non_empty_bounding_set_is_red_on_either_unit(self):
        for unit in (module.UNIT, module.UNIT_LIFECYCLE):
            for value in ("CAP_SYS_PTRACE", "~CAP_SYS_ADMIN", "CAP_CHOWN CAP_SETUID"):
                with self.subTest(unit=unit, value=value):
                    copy = Copy(self)
                    copy.edit(unit, "Restart=on-failure\n", "CapabilityBoundingSet=" + value + "\nRestart=on-failure\n")
                    errors = [e for e in copy.errors() if unit in e]
                    self.assertEqual(len(errors), 1)
                    self.assertIn("must be present and EMPTY -- found " + value, errors[0])
    def test_an_empty_bounding_set_is_green_on_both_units(self):
        # The control for the three RED cases above: the shipped shape itself passes.
        self.assertEqual([e for e in self.copy.errors() if "Capabilit" in e], [])
    def test_a_later_empty_assignment_resets_the_list_and_is_green(self):
        # systemd semantics, not a loophole: an empty assignment resets a list directive and makes
        # all prior settings have no effect, so `CAP_SYS_PTRACE` followed by the shipped `=` is
        # empty -- observed on transient units by the r12 review, not only read from the spec.
        # The checker keeps the LAST assignment, which decides the empty/non-empty predicate
        # correctly in both orders (the reverse order is the previous test's RED case) without
        # claiming to model the effective VALUE of two non-empty assignments, which systemd ORs.
        for unit in (module.UNIT, module.UNIT_LIFECYCLE):
            with self.subTest(unit=unit):
                copy = Copy(self)
                copy.edit(unit, "CapabilityBoundingSet=\n", "CapabilityBoundingSet=CAP_SYS_PTRACE\nCapabilityBoundingSet=\n")
                self.assertEqual([e for e in copy.errors() if unit in e], [])
    def test_an_empty_ambient_line_is_still_red(self):
        # Ambient is never declared at all: one canonical shape per unit.
        self.copy.edit(module.UNIT_LIFECYCLE, "Restart=on-failure\n", "AmbientCapabilities=\nRestart=on-failure\n")
        self.assertTrue(any("AmbientCapabilities must be absent" in e for e in self.copy.errors()))
    # Round 9: the same-uid topology itself (S2/D9).
    def test_missing_user_on_the_postgres_service_is_red(self):
        self.copy.edit(module.COMPOSE, USER_LINE, "")
        errors = self.copy.errors()
        self.assertTrue(any("must declare user:" in e for e in errors))
        self.assertTrue(any("must run as a non-root user" in e for e in errors))
    def instantiate_units(self, copy, uid="4242", gid="4242"):
        for unit in (module.UNIT, module.UNIT_LIFECYCLE):
            copy.edit(unit, "User=RELAYBRAIN_DEV_PG_SERVICE_USER", "User=" + uid)
            copy.edit(unit, "Group=RELAYBRAIN_DEV_PG_SERVICE_GROUP", "Group=" + gid)
    def test_uid_mismatch_between_the_server_and_the_units_is_red(self):
        self.copy.edit(module.COMPOSE, USER_LINE, '    user: "4242:4242"\n')
        self.instantiate_units(self.copy, uid="4243")
        errors = [e for e in self.copy.errors() if "same-uid topology broken" in e]
        self.assertEqual(len(errors), 2)
        self.assertTrue(all("uid 4242" in e and "uid 4243" in e for e in errors))
    # R9-MAJOR-1: the ptrace access mode compares the GID too, so the gid half is a control of
    # its own -- a matching uid with a mismatched gid is exactly the Lane E1 r3 failure.
    def test_gid_mismatch_between_the_server_and_the_units_is_red(self):
        self.copy.edit(module.COMPOSE, USER_LINE, '    user: "4242:4242"\n')
        self.instantiate_units(self.copy, gid="5000")
        errors = [e for e in self.copy.errors() if "same-uid topology broken" in e]
        self.assertEqual(len(errors), 2)
        self.assertTrue(all("gid 4242" in e and "gid 5000" in e for e in errors))
        self.assertTrue(all("uid AND gid" in e for e in errors))
    def test_a_group_name_that_cannot_be_resolved_offline_is_red(self):
        # The r9 instantiation delta blessed a group NAME; nothing offline can turn it into a gid.
        self.copy.edit(module.COMPOSE, USER_LINE, '    user: "4242:4242"\n')
        for unit in (module.UNIT, module.UNIT_LIFECYCLE):
            self.copy.edit(unit, "User=RELAYBRAIN_DEV_PG_SERVICE_USER", "User=4242")
            self.copy.edit(unit, "Group=RELAYBRAIN_DEV_PG_SERVICE_GROUP", "Group=docker")
        errors = [e for e in self.copy.errors() if "Group=docker" in e]
        self.assertEqual(len(errors), 2)
        self.assertTrue(all("cannot be compared with the compose gid" in e for e in errors))
    def test_a_missing_group_is_red(self):
        self.copy.edit(module.UNIT, "Group=RELAYBRAIN_DEV_PG_SERVICE_GROUP\n", "")
        errors = [e for e in self.copy.errors() if module.UNIT in e and "Group=" in e]
        self.assertEqual(len(errors), 1)
        self.assertIn("is required", errors[0])
    def test_a_root_group_on_either_side_is_red(self):
        self.copy.edit(module.UNIT_LIFECYCLE, "Group=RELAYBRAIN_DEV_PG_SERVICE_GROUP", "Group=0")
        self.assertTrue(any("Group=0 refused" in e for e in self.copy.errors()))
    def test_half_instantiated_identity_is_red(self):
        # The server instantiated, the units still on the placeholders: nothing proves the equality.
        self.copy.edit(module.COMPOSE, USER_LINE, '    user: "4242:4242"\n')
        errors = [e for e in self.copy.errors() if "same-uid topology broken" in e]
        self.assertEqual(len(errors), 4)  # uid and gid, on each of the two units
    def test_a_foreign_uid_placeholder_is_red(self):
        self.copy.edit(module.COMPOSE, UID, "${RELAYBRAIN_DEV_PG_OTHER_UID:?another identity}")
        self.assertTrue(any("uid placeholder must be RELAYBRAIN_DEV_PG_SERVICE_UID" in e for e in self.copy.errors()))
    def test_root_or_gidless_user_is_red(self):
        self.copy.edit(module.COMPOSE, USER_LINE, '    user: "0:0"\n')
        self.assertTrue(any("must run as a non-root user" in e for e in self.copy.errors()))
        copy = Copy(self); copy.edit(module.COMPOSE, USER_LINE, '    user: "' + UID + '"\n')
        self.assertTrue(any("both explicit" in e for e in copy.errors()))
        copy = Copy(self); copy.edit(module.COMPOSE, USER_LINE, '    user: "4242:0"\n')
        self.assertTrue(any("gid 0 refused" in e for e in copy.errors()))
    def test_data_directory_outside_the_estate_is_red(self):
        self.copy.edit(module.COMPOSE, "        source: " + ESTATE + "/pgdata\n", "        source: /var/lib/relaybrain-pgdata\n")
        errors = self.copy.errors()
        self.assertTrue(any("must be <estate>/pgdata, not /var/lib/relaybrain-pgdata" in e for e in errors))
    def test_named_volume_for_the_data_directory_is_red(self):
        self.copy.edit(module.COMPOSE, DATA_BIND,
                       "      - type: volume\n        source: pgdata\n        target: /var/lib/postgresql/data\n")
        self.copy.edit(module.COMPOSE, "\nsecrets:\n", "\nvolumes:\n  pgdata:\n    driver: local\n\nsecrets:\n")
        errors = self.copy.errors()
        self.assertTrue(any("named volume refused" in e for e in errors))
        self.assertTrue(any("top-level volumes refused" in e for e in errors))
        self.assertTrue(any("must be a bind of <estate>/pgdata" in e for e in errors))
    def test_read_only_data_bind_is_red(self):
        self.copy.edit(module.COMPOSE, "        target: /var/lib/postgresql/data\n",
                       "        target: /var/lib/postgresql/data\n        read_only: true\n")
        self.assertTrue(any("is the data directory and must be writable" in e for e in self.copy.errors()))
    def test_missing_user_database_mount_is_red(self):
        self.copy.edit(module.COMPOSE, PASSWD_BIND, "")
        self.assertTrue(any("must bind-mount <estate>/postgres/passwd at /etc/passwd" in e for e in self.copy.errors()))
    def test_writable_or_undeclared_mount_is_red(self):
        self.copy.edit(module.COMPOSE, "    tmpfs:\n",
                       "      - type: bind\n        source: " + ESTATE + "/extra\n        target: /var/lib/extra\n"
                       "        bind:\n          create_host_path: false\n    tmpfs:\n")
        errors = self.copy.errors()
        self.assertTrue(any("undeclared mount target /var/lib/extra" in e for e in errors))
        self.assertTrue(any("must be read_only" in e for e in errors))
    def test_secret_file_outside_the_estate_is_red(self):
        self.copy.edit(module.COMPOSE, "    file: " + ESTATE + "/secrets/pg_superuser.pw",
                       "    file: /var/lib/relaybrain/pg_superuser.pw")
        self.assertTrue(any("must be the estate file <estate>/secrets/pg_superuser.pw" in e for e in self.copy.errors()))
    def test_compose_with_a_second_service_is_red(self):
        self.copy.edit(module.COMPOSE, "\nsecrets:\n",
                       "\n  lifecycle:\n    image: %s\n    user: \"1000:1000\"\n    read_only: true\n    cap_drop: [ALL]\n"
                       "    security_opt: [\"no-new-privileges:true\"]\n    pull_policy: never\n    networks: [pgnet]\n\nsecrets:\n" % PG)
        self.assertTrue(any("must run the postgres service only" in e for e in self.copy.errors()))


class EstateInterpreterTests(unittest.TestCase):
    """D7: the estate ships its own CPython tree; ProtectHome=yes hides anything under /home."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.estate = Path(self.tmp.name) / "estate"
        (self.estate / "python" / "bin").mkdir(parents=True)
        self.interpreter = self.estate / "python" / "bin" / "python3.11"; self.interpreter.write_text("#!/bin/true\n")
        (self.estate / "python" / "SHA256SUMS").write_text(module.sha256(self.interpreter) + "  bin/python3.11\n")
        (self.estate / "venv" / "bin").mkdir(parents=True)
        (self.estate / "venv" / "bin" / "python3.11").symlink_to(self.interpreter)
        (self.estate / "venv" / "bin" / "python").symlink_to("python3.11")
        self.write_cfg(str(self.estate / "python" / "bin"))
    def write_cfg(self, home):
        (self.estate / "venv" / "pyvenv.cfg").write_text("home = " + home + "\ninclude-system-site-packages = false\nversion = 3.11.15\n")
    def test_self_contained_estate_passes(self):
        self.assertEqual(module.check_estate_interpreter(self.estate), [])
    def test_home_outside_the_estate_is_red(self):
        self.write_cfg("/home/someone/.local/share/uv/python/cpython-3.11.15-linux-x86_64-gnu/bin")
        errors = module.check_estate_interpreter(self.estate)
        self.assertTrue(any("home= resolves outside the estate" in e for e in errors))
    def test_interpreter_symlink_outside_the_estate_is_red(self):
        outside = Path(self.tmp.name) / "outside-python"; outside.write_text("#!/bin/true\n")
        link = self.estate / "venv" / "bin" / "python3.11"; link.unlink(); link.symlink_to(outside)
        errors = module.check_estate_interpreter(self.estate)
        self.assertTrue(any("resolves outside the estate" in e and "python" in e for e in errors))
    def test_missing_hash_manifest_or_venv_is_red(self):
        (self.estate / "python" / "SHA256SUMS").unlink()
        self.assertTrue(any("SHA256SUMS" in e for e in module.check_estate_interpreter(self.estate)))
        (self.estate / "venv" / "pyvenv.cfg").unlink()
        self.assertTrue(any("pyvenv.cfg missing" in e for e in module.check_estate_interpreter(self.estate)))
    def test_validate_wires_the_estate_check(self):
        self.write_cfg("/home/someone/python/bin")
        errors = module.validate(SHIPPED, estate=self.estate)
        self.assertTrue(errors and all(e.startswith("estate:") for e in errors))


class EstatePasswdTests(unittest.TestCase):
    """R9-MINOR-1: `<estate>/postgres/passwd` is the one estate file whose content is known."""
    GOOD = ["root:x:0:0:root:/nonexistent:/sbin/nologin",
            "postgres:x:999:999:postgres:/nonexistent:/sbin/nologin",
            "relaybrain-pg:x:4242:4242::/tmp:/sbin/nologin"]
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.estate = Path(self.tmp.name) / "estate"
        (self.estate / "postgres").mkdir(parents=True)
        self.write(self.GOOD)
    def write(self, lines):
        (self.estate / "postgres" / "passwd").write_text("\n".join(lines) + "\n")
    def document(self, uid=REAL["uid"], gid=REAL["gid"]):
        return {"services": {"postgres": {"user": uid + ":" + gid}}}
    def errors(self, **kw):
        return module.check_estate_passwd(self.estate, self.document(**kw))
    def test_the_expected_three_entries_pass(self):
        self.assertEqual(self.errors(), [])
    def test_a_fourth_entry_is_red(self):
        self.write(self.GOOD + ["extra:x:4300:4300::/tmp:/sbin/nologin"])
        self.assertTrue(any("exactly 3 entries" in e for e in self.errors()))
    def test_a_second_root_is_red(self):
        self.write(self.GOOD[:2] + ["backdoor:x:0:0::/tmp:/sbin/nologin"])
        errors = self.errors()
        self.assertTrue(any("only root may carry uid or gid 0" in e for e in errors))
    def test_the_service_entry_must_be_the_compose_identity(self):
        for bad, label in (("relaybrain-pg:x:4243:4242::/tmp:/sbin/nologin", "uid"),
                           ("relaybrain-pg:x:4242:5000::/tmp:/sbin/nologin", "gid")):
            with self.subTest(label=label):
                self.write(self.GOOD[:2] + [bad])
                errors = self.errors()
                self.assertTrue(any("service entry " + label in e and "is not the compose " + label in e
                                    for e in errors), errors)
    def test_a_login_shell_is_red(self):
        self.write(self.GOOD[:2] + ["relaybrain-pg:x:4242:4242::/tmp:/bin/bash"])
        self.assertTrue(any("must have a nologin shell" in e for e in self.errors()))
    def test_a_password_field_that_is_not_x_is_red(self):
        self.write(["root:$6$salt$hash:0:0:root:/nonexistent:/sbin/nologin"] + self.GOOD[1:])
        errors = self.errors()
        self.assertTrue(any("literal password field x" in e for e in errors))
        self.assertFalse(any("$6$salt$hash" in e for e in errors), errors)
    def test_the_image_postgres_entry_must_keep_its_ids(self):
        self.write([self.GOOD[0], "postgres:x:1000:1000:postgres:/nonexistent:/sbin/nologin", self.GOOD[2]])
        self.assertTrue(any("postgres entry must be 999:999" in e for e in self.errors()))
    def test_a_malformed_line_or_a_missing_file_is_red(self):
        self.write(self.GOOD[:2] + ["relaybrain-pg:x:4242:4242:/tmp:/sbin/nologin"])
        errors = self.errors()
        self.assertTrue(any("not a 7-field passwd entry" in e for e in errors))
        self.assertFalse(any("relaybrain-pg:x:4242" in e for e in errors), errors)
        (self.estate / "postgres" / "passwd").unlink()
        self.assertEqual(len(self.errors()), 1)
        self.assertIn("missing", self.errors()[0])
    def test_main_stderr_does_not_echo_password_field_prefix(self):
        import contextlib, io
        copy = Copy(self); copy.instantiate()
        self.write(["root:$6$SecretSaltHash:0:0:root:/nonexistent:/sbin/nologin"] + self.GOOD[1:])
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            rc = module.main(["--estate", str(self.estate), str(copy.dir)])
        self.assertEqual(rc, 1)
        err_text = stderr.getvalue()
        self.assertIn("literal password field x", err_text)
        self.assertNotIn("$6$SecretSalt", err_text)
        self.assertNotIn("SecretSalt", err_text)
    def test_a_padded_or_empty_name_is_red(self):
        # r10 MINOR-1, the reviewer's own variants: ` root` is not `root`, so it was taken for the
        # service entry and the file passed as root + postgres + a padded root.
        for bad in (" root:x:" + REAL["uid"] + ":" + REAL["gid"] + "::/tmp:/sbin/nologin",
                    ":x:" + REAL["uid"] + ":" + REAL["gid"] + "::/tmp:/sbin/nologin",
                    " relaybrain-pg:x:" + REAL["uid"] + ":" + REAL["gid"] + "::/tmp:/sbin/nologin",
                    "relaybrain pg:x:" + REAL["uid"] + ":" + REAL["gid"] + "::/tmp:/sbin/nologin"):
            with self.subTest(entry=bad):
                self.write(self.GOOD[:2] + [bad])
                errors = self.errors()
                self.assertTrue(any("is not a portable user name" in e for e in errors), errors)
    def test_the_expected_service_name_is_not_the_thing_being_checked(self):
        # Control: another well-formed name is fine -- the rule is the shape, not one literal.
        self.write(self.GOOD[:2] + ["relaybrain_pg9:x:" + REAL["uid"] + ":" + REAL["gid"] + "::/tmp:/sbin/nologin"])
        self.assertEqual(self.errors(), [])
    def test_a_templated_compose_identity_is_refused_not_skipped(self):
        # r10 NOTE-1: --estate against the SHIPPED template cannot compare the service entry.
        import yaml
        template = yaml.safe_load((SHIPPED / module.COMPOSE).read_text())
        self.assertTrue(any("still carries the uid/gid placeholders" in e
                            for e in module.check_estate_passwd(self.estate, template)))
        self.write(self.GOOD[:2] + ["relaybrain-pg:x:9999:9999::/tmp:/sbin/nologin"])
        self.assertTrue(module.check_estate_passwd(self.estate, template))
    def test_validate_wires_the_user_database_check(self):
        # Crosses the seam: the real compose file feeds the identity the passwd entry must match.
        copy = Copy(self); copy.instantiate()
        self.assertEqual([e for e in module.validate(copy.dir, estate=self.estate) if "postgres/passwd" in e], [])
        self.write(self.GOOD[:2] + ["relaybrain-pg:x:4243:4242::/tmp:/sbin/nologin"])
        errors = [e for e in module.validate(copy.dir, estate=self.estate) if "postgres/passwd" in e]
        self.assertTrue(any("is not the compose uid " + REAL["uid"] in e for e in errors), errors)


class SourceCategoriesTests(unittest.TestCase):
    """N1 finding 6 / S5: the PG source serves the EXISTING source config's category list, checked by equality with
    the config the existing (kf) source runs with; required whenever the instantiated estate is validated."""
    KF = ["relaybrain:note", "kf:private", "kf:project", "kf:shared", "kf:source"]

    def setUp(self):
        self.copy = Copy(self)
        self.copy.instantiate()
        self.api = self.copy.dir / module.API_EXAMPLE

    def source(self, document):
        path = Path(self.copy.tmp.name) / "source-config.json"
        path.write_text(document if isinstance(document, str) else json.dumps(document))
        return path

    def served(self, categories):
        document = json.loads(self.api.read_text())
        document["categories"] = categories
        self.api.write_text(json.dumps(document, indent=2) + "\n")

    def category_errors(self, source):
        return [e for e in module.validate(self.copy.dir, source_config=source) if e.startswith("categories")]

    def test_the_same_list_as_the_existing_source_config_passes(self):
        self.served(self.KF)
        self.assertEqual(self.category_errors(self.source({"categories": self.KF, "drivers": [{"type": "kf"}]})), [])

    def test_a_list_of_its_own_is_red_and_named(self):
        # The DEV state the N1 and stage-2 receipts recorded: the PG config serves one category, the source five.
        self.served(["relaybrain:note"])
        errors = self.category_errors(self.source({"categories": self.KF}))
        self.assertEqual(len(errors), 1)
        self.assertIn("are not the existing source config's", errors[0])
        self.assertIn("missing kf:private, kf:project, kf:shared, kf:source", errors[0])
        self.served(self.KF + ["relaybrain:extra"])
        self.assertIn("not in the source config relaybrain:extra", self.category_errors(self.source({"categories": self.KF}))[0])
        self.served(list(reversed(self.KF)))
        self.assertIn("same entries, other order or count", self.category_errors(self.source({"categories": self.KF}))[0])

    def test_an_unreadable_or_listless_source_config_is_red(self):
        self.served(self.KF)
        for document in ("{not json", {"drivers": []}, {"categories": []}, {"categories": "relaybrain:note"}, [self.KF]):
            with self.subTest(document=document):
                self.assertEqual(len(self.category_errors(self.source(document))), 1)
        self.assertTrue(self.category_errors(Path(self.copy.tmp.name) / "absent.json"))

    def test_the_estate_mode_requires_the_source_config(self):
        errors = [e for e in module.validate(self.copy.dir, estate=Path(self.copy.tmp.name) / "estate") if "--source-config" in e]
        self.assertEqual(len(errors), 1)
        self.assertTrue(errors[0].startswith("estate: --source-config"))
        with_source = module.validate(self.copy.dir, estate=Path(self.copy.tmp.name) / "estate",
                                      source_config=self.source({"categories": ["relaybrain:note"]}))
        self.assertFalse(any("--source-config" in e for e in with_source))

    def test_the_command_line_wires_the_source_config(self):
        source = self.source({"categories": ["relaybrain:note"]})
        self.assertEqual(module.main(["--source-config", str(source), str(SHIPPED)]), 0)
        source = self.source({"categories": self.KF})
        self.assertEqual(module.main(["--source-config", str(source), str(SHIPPED)]), 1)
        self.assertEqual(module.main(["--source-config"]), 2)


class AllowFileTests(unittest.TestCase):
    """Strict mode on an instantiated estate: refuses real identifiers unless listed exactly."""
    def setUp(self):
        self.copy = Copy(self)
        self.identifiers = self.copy.instantiate()
    def test_strict_fails_without_an_allow_file(self):
        errors = self.copy.errors(strict=True)
        self.assertTrue(errors)
        self.assertTrue(any("not in the allow-file" in e for e in errors))
        self.assertTrue(any("neither the bind-address token nor an allowed identifier" in e for e in errors))
        self.assertFalse(any("placeholder left" in e for e in errors))  # fully instantiated
    def test_strict_passes_with_the_exact_allow_file(self):
        allowed, digest = module.load_allow_file(self.copy.allow_file(self.identifiers))
        self.assertEqual(len(digest), 64)
        self.assertEqual(module.validate(self.copy.dir, strict=True, allowed=allowed), [])
    def test_allow_file_with_a_wildcard_is_refused(self):
        for bad in ["*." + PROBE_DOMAIN, "/srv/" + "estate-probe/.*", "dev-lifecycle-[0-9]", "two words"]:
            with self.subTest(entry=bad):
                with self.assertRaises(module.AllowFileRefused):
                    module.load_allow_file(self.copy.allow_file(self.identifiers + [bad]))
        with self.assertRaises(module.AllowFileRefused):
            module.load_allow_file(self.copy.allow_file(self.identifiers + [self.identifiers[0]]))  # duplicate
        shape = Path(self.copy.tmp.name) / "shape.json"; shape.write_text(json.dumps({"identifiers": "x", "extra": 1}))
        with self.assertRaises(module.AllowFileRefused):
            module.load_allow_file(shape)
    def test_an_extra_unlisted_identifier_still_fails(self):
        allowed, _ = module.load_allow_file(self.copy.allow_file(self.identifiers))
        self.copy.edit(module.API_EXAMPLE, "00000000-0000-4000-8000-000000000002", "9b2f7a10-5c3d-4e21-8f0a-1d2e3f4a5b6c")
        errors = module.validate(self.copy.dir, strict=True, allowed=allowed)
        self.assertEqual(len(errors), 1)
        self.assertIn("(UUID: 9b2f7a10-5c3", errors[0])
    def test_an_allow_file_never_widens_beyond_its_literal_entries(self):
        allowed, _ = module.load_allow_file(self.copy.allow_file(self.identifiers))
        self.copy.edit(module.GATEWAY, REAL["upstream"] + ":8768/healthz", "198.51.100.9:8768/healthz")
        self.assertTrue(any("198.51.100.9 is neither" in e for e in module.validate(self.copy.dir, strict=True, allowed=allowed)))


if __name__ == "__main__":
    unittest.main()
