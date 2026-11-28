"""The four files of the ratified erasure proposal 0014, pinned to the bytes the owner ratified (pure, no database).

The owner ratified the 0014 erasure proposal, with the rollback reconciliation verifier, at these exact sha256s; any
byte change to any of the four files needs a new ruling, so a change here must go red rather than be re-pinned. On
registration two of them moved, byte-identically (git mv): the migration into the migrations directory and its
provisioning into deployment/target-roles/. The proposal's README and docs/erasure.md stay where they were and are the
ratified record; docs/rollback-verifier.md and docs/migration-runner.md describe the registered state.
"""
import hashlib
import unittest
from pathlib import Path

from relaybrain.foundation.postgres import migrations

ROOT = Path(__file__).resolve().parents[1]
RATIFIED = {
    "src/relaybrain/foundation/postgres/sql/0014_erasure.sql": "7497cb516b02eaacfddf24ff9bc43b035cd970c25b7e3a87727e235d72ca115e",
    "deployment/target-roles/provision-erasure.sql": "4e4019ccfc5b00b621957278c25e6a611347a772d60e44e191ac14d7c47a3b7d",
    "docs/proposals/0014-erasure/README.md": "006c3cbd50a6879cbf84e3dda43027d35697d2af5196faf823dce45e52c90e7f",
    "docs/erasure.md": "fb649a575f73983d6f2ffaf66b7a1a1e6a270f6e6136b386dff6c20545890a76",
}


class Ratified0014(unittest.TestCase):
    def test_the_four_ratified_files_keep_their_ratified_bytes(self):
        for path, digest in RATIFIED.items():
            with self.subTest(path=path):
                self.assertEqual(hashlib.sha256((ROOT / path).read_bytes()).hexdigest(), digest)

    def test_the_registry_pins_the_ratified_migration(self):
        name, digest = migrations.REGISTRY[14]
        self.assertEqual("src/relaybrain/foundation/postgres/sql/" + name, next(iter(RATIFIED)))
        self.assertEqual(digest, RATIFIED["src/relaybrain/foundation/postgres/sql/0014_erasure.sql"])
        self.assertEqual(migrations.registered_migration(14).sha256, digest)

    def test_no_second_copy_of_a_ratified_file(self):
        for path in RATIFIED:
            name = Path(path).name
            copies = sorted(str(p.relative_to(ROOT)).replace("\\", "/") for top in ("src", "deployment", "docs", "scripts", "tests")
                            for p in (ROOT / top).rglob(name) if p.is_file())
            if name == "README.md":
                copies = [c for c in copies if "0014" in c]
            with self.subTest(name=name):
                self.assertEqual(copies, [path])


if __name__ == "__main__":
    unittest.main()
