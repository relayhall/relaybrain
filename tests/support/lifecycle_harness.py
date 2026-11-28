"""One relaybrain-pg-lifecycle PROCESS for the lapse drill (tests/test_lifecycle_lapse_live.py).

    python tests/support/lifecycle_harness.py <drill.json>

It runs the real entrypoint, `runtime_pg_lifecycle.main`: the real Singleton, the real
CapabilityLifecycleConsumer over one real connection under the lifecycle login (its session advisory lease and
the login's CONNECTION LIMIT 1), the real snapshot reader (read_snapshot_file: owner-only, no symlink, bounded),
the real verifier, the real signal handling and the real exit code and stderr lines. One input is replaced:

* `load_lifecycle_config`: the drill passes a LifecycleConfig built from <drill.json> (a 0600 file in a 0700
  directory the test owns): the deployment, the lifecycle login and its password, the drill's Ed25519 public key
  (kid "control"), the config version, the Admission, the snapshot file the test's writer replaces and
  renewal_seconds. In "prod" mode the conninfo is the production builder's own (deployment_config.conninfo: TLS
  verify-full against the drill CA, gssencmode disable, connect_timeout); in "ci" mode it is the CI server's DSN
  with the lifecycle login, as tests/support/assoc_source_harness.py does for the source.

The first stdout line is {"pid": <this process>}; everything else the entrypoint writes goes to stderr.
"""
import json
import os
import sys
from pathlib import Path


def main(argv):
    drill = json.loads(Path(argv[1]).read_text("utf-8"))
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from relaybrain import runtime_pg_lifecycle as rl
    from relaybrain.foundation.postgres.deployment_config import Database, LifecycleConfig
    from relaybrain.foundation.postgres.lifecycle import Admission
    from relaybrain.foundation.postgres.protocols import Deployment

    d = drill["database"]
    database = Database(d["host"], d["hostaddr"], d["port"], d["dbname"], d["sslrootcert_file"] or "/nonexistent", 3)

    class DrillConfig(LifecycleConfig):
        @property
        def conninfo(self):
            if drill["mode"] == "prod":
                return LifecycleConfig.conninfo.fget(self)
            return drill["ci_conninfo"]

    dep = drill["deployment"]
    admission = Admission(*drill["admission"])
    admission.validate()
    config = DrillConfig(Deployment(dep["id"], dep["issuer"], dep["audience"]), database, drill["user"],
                         drill["password"], {"control": load_pem_public_key(drill["public_key"].encode())},
                         drill["config_version"], admission, drill["snapshot_file"], drill["renewal_seconds"])
    rl.load_lifecycle_config = lambda path: config
    sys.stdout.write(json.dumps({"pid": os.getpid()}) + "\n")
    sys.stdout.flush()
    rl.main(["--config", "/nonexistent/drill-lifecycle.json"])


if __name__ == "__main__":
    main(sys.argv)
