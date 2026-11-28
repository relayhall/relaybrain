#!/usr/bin/env python3
"""Measure an embedding runtime's parity and CPU latency (default store N3; design section 6.2 (b) and (c)).

The runtime must already be serving OpenAI-compatible `/v1/embeddings` over https (llama.cpp, or the sentence-transformers
sidecar). This script starts nothing and downloads nothing. It:

1. reads the operator's runtime pin (`embedding_models.load_pin`: runtime, version, weights by source and sha256) and builds
   the provider configuration the pin yields for `--endpoint` (`config_from_pin`);
2. REGISTERS that configuration in a disposable PostgreSQL 16 + pgvector database it creates for the run (RB_TEST_PG_DSN,
   guarded by tests/support/pg_live.py: loopback, local socket or the CI service only; the database is dropped at the end),
   and builds the adapter from the registry (`Embedder.for_registered`): drill F11 holds for the harness too, the runtime is
   called only as a registered provider;
3. embeds the frozen eval set through the adapter, compares with the reference vectors (`embedder_reference_vectors.py`,
   fp32 or bf16), measures query latency at concurrency 1, 2, 4 and 10, and writes the report (`embedder_parity.measure`).

`--approve-egress` is the operator's explicit act (R-e): without it nothing is registered or called. The runtime's API key,
when it has one, is read from the environment variable `--token-env` names, at call time; it is never printed or written.
`--hardware cpu` is the operator's statement that the runtime runs on CPU only (the design asks for a CPU figure); the
script cannot see the runtime's hardware.

    RB_TEST_PG_DSN='host=127.0.0.1 port=<port> user=postgres password=<random> dbname=postgres' \\
        PYTHONPATH=src python scripts/measure_embedder_parity.py --pin pin.json --endpoint https://127.0.0.1:8443/v1 \\
        --ca-file ca.pem --eval-set eval.jsonl --reference reference.jsonl --hardware cpu --approve-egress --out report.json

Exit 0 when the report passes `verify_report`, 1 when it does not (the report is written either way), 2 when the run was
refused before any call.
"""
import argparse
import json
import os
import re
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

ENV_NAME = re.compile(r"[A-Z][A-Z0-9_]{0,63}")


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--pin", required=True)
    parser.add_argument("--endpoint", required=True, help="the runtime's https /v1 base")
    parser.add_argument("--ca-file", help="the CA the runtime's certificate is signed by (else the system store)")
    parser.add_argument("--token-env", help="environment variable holding the runtime's API key")
    parser.add_argument("--eval-set", required=True)
    parser.add_argument("--reference", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--hardware", required=True, choices=("cpu", "gpu"))
    parser.add_argument("--levels", default="1,2,4,10")
    parser.add_argument("--requests", type=int, default=40)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--concurrency", type=int, default=1)
    parser.add_argument("--timeout-ms", type=int, default=60000)
    parser.add_argument("--approve-egress", action="store_true")
    return parser.parse_args(argv)


class Refused(Exception):
    """Refused before anything was registered or called."""


def run(argv, environ=os.environ):
    """(report, problems). Raises Refused before any registration or call when the run is not allowed."""
    from relaybrain.foundation import embedder, embedder_parity as parity, embedding_models as models
    from relaybrain.foundation.postgres import migration_runner, provider_registry
    from relaybrain.foundation.postgres.transaction_bridge import SETUP, _Transaction
    from support import pg_live

    args = arguments(argv)
    if not args.approve_egress:
        raise Refused("--approve-egress is the operator's explicit act: nothing is registered or called without it")
    if not pg_live.dsn():
        raise Refused("set RB_TEST_PG_DSN to a disposable PostgreSQL with pgvector")
    if args.token_env is not None and ENV_NAME.fullmatch(args.token_env) is None:
        raise Refused("--token-env: an environment variable name")
    try:
        levels = tuple(int(x) for x in args.levels.split(","))
    except ValueError:
        raise Refused("--levels: comma-separated integers") from None
    if not levels or any(not 1 <= level <= 64 for level in levels):
        raise Refused("--levels: each 1..64")
    pin = models.load_pin(args.pin)
    profile = pin.model_profile
    eval_set = parity.parse_eval_set(Path(args.eval_set).read_bytes())
    reference = parity.parse_reference(Path(args.reference).read_bytes(), eval_set)
    secret_ref = "secret-ref:env/" + (args.token_env or "NONE")
    config = models.config_from_pin(pin, endpoint_identity=args.endpoint, secret_ref=secret_ref,
                                    egress_policy="explicit-approved", activation="fixture", batch_size=args.batch_size,
                                    concurrency=args.concurrency, timeout_ms=args.timeout_ms, retry_budget=0)

    def resolve(ref):
        if ref != secret_ref:
            raise LookupError("unknown reference")
        if args.token_env is None:
            return "none"                    # a runtime without an API key ignores the bearer
        return environ[args.token_env]

    context = embedder.tls_context(ca_file=args.ca_file)
    deployment = str(uuid.uuid4())
    db = pg_live.DisposableDatabase("rb_parity_")
    try:
        with db.connect() as owner:
            migration_runner.Runner(owner).upgrade()
            owner.commit()
            with owner.transaction():
                cursor = owner.cursor()
                for statement in SETUP:
                    cursor.execute(statement)
                tx = _Transaction(cursor)
                ref = provider_registry.register(tx, deployment, config)
                adapter = embedder.Embedder.for_registered(tx, deployment, ref.config_digest, templates=profile.templates,
                                                           resolve_secret=resolve, context=context)
    finally:
        db.drop()
    report = parity.measure(adapter, profile.name, eval_set, reference, hardware=args.hardware, levels=levels,
                            requests=args.requests)
    Path(args.out).write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return report, parity.verify_report(report)


def main(argv=None):
    from relaybrain.foundation.embedder_parity import ParityError
    from relaybrain.foundation.provider_config import Invalid      # PinInvalid is an Invalid
    try:
        report, problems = run(sys.argv[1:] if argv is None else argv)
    except (Refused, ParityError, Invalid) as refused:
        # Every one of these is raised before the runtime is called: the pin, the eval set, the reference, the
        # configuration (an http endpoint), the profile and the latency levels are all checked first.
        print("REFUSED (before any call): %s: %s" % (type(refused).__name__, refused))
        return 2
    summary = {"profile": report["profile"], "config_fingerprint": report["config_fingerprint"][:12],
               "passed": report["passed"], "problems": problems, "parity": report["parity"],
               "latency_p95_ms": {str(e["concurrency"]): e.get("p95_ms") for e in report["latency"]["levels"]},
               "report_digest": report["report_digest"][:12]}
    print(json.dumps(summary, indent=1))
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
