"""PostgreSQL ingest & post-commit document digestion daemon (relaybrain-pg-ingest)."""
from __future__ import annotations

import argparse
import signal
import sys
import threading

from . import digester, ingest
from .foundation.postgres.deployment_config import ConfigRefused, load_ingest_config
from .foundation.postgres.readiness import reason_of

EXIT_VERDICT = 3
EXIT_CONNECTION_LOST = 4


def build_worker(cfg, connection, *, digester_client=None, context=None, cas_backend=None, s3_backend_factory=None) -> ingest.DocumentDigestWorker:
    """The production document-digest worker of one configuration on one connection.

    With an `embedding` block the worker carries the S2 embedding pipeline (publication.Pipeline over the CAS root, vector
    blobs in the same root, the model profile's input templates, the configured secret files and CA): derived text is
    chunked, keyword-indexed and embedded under every write target in its publishing transaction (design 7.5). Without
    one, a deployment that has a write target refuses to publish derived text (ingest.EmbeddingNotConfigured) instead of
    leaving it unembedded; with no write target there is nothing to embed into and the text is keyword-indexed."""
    from .foundation import blobstore, cas_backend as cas_mod, embedder, embedding_models
    from .foundation.postgres import publication, reembedding

    if cas_backend is None and getattr(cfg, "s3", None) is not None:
        factory = s3_backend_factory or cas_mod.S3CasBackend
        cas_backend = factory(cfg.s3)
        cas_backend.verify_r_d()
    writer = blobstore.CasWriter(cfg.cas, cas_backend=cas_backend)
    pipeline = None
    if cfg.embedding is not None:
        pipeline = publication.Pipeline(
            connection,
            cfg.deployment.id,
            cas_writer=writer,
            blobs=reembedding.CasBlobs(writer),
            templates=embedding_models.PROFILES[cfg.embedding.model].templates,
            resolve_secret=cfg.embedding.resolve_secret,
            context=context if context is not None else embedder.tls_context(ca_file=cfg.embedding.ca_file),
        )
    if digester_client is None:
        digester_client = digester.DigesterClient(cfg.digester_socket, expected_supervisor_uid=cfg.digester_uid)
    settings = ingest.DocumentsDigestSettings(
        ocr=cfg.documents.ocr,
        digest_timeout_seconds=float(cfg.documents.digest_timeout_seconds),
        min_free_bytes=int(cfg.documents.min_free_bytes),
    )
    worker = ingest.DocumentDigestWorker(
        connection,
        cfg.deployment.id,
        cas_root=cfg.cas,
        cas_backend=cas_backend,
        digester_client=digester_client,
        pipeline=pipeline,
        config=settings,
    )
    worker.cas_writer = writer
    return worker


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RelayBrain PostgreSQL ingest & document digestion worker")
    parser.add_argument("--config", required=True)
    parser.add_argument("--once", action="store_true", help="run one digestion cycle and exit")
    args = parser.parse_args(argv)

    from .foundation.cas_backend import CasError
    try:
        cfg = load_ingest_config(args.config)
    except ConfigRefused as error:
        sys.stderr.write(f"relaybrain-pg-ingest refused configuration: {error}\n")
        return EXIT_VERDICT

    import psycopg

    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())

    try:
        conn = psycopg.connect(cfg.conninfo, autocommit=False)
    except Exception as error:
        sys.stderr.write(f"relaybrain-pg-ingest connection refused ({reason_of(error) or 'connect'}): {error}\n")
        return EXIT_CONNECTION_LOST

    try:
        worker = build_worker(cfg, conn)
        while True:
            worker.cycle()
            if args.once or stop.wait(cfg.poll_seconds):
                return 0
    except CasError as error:
        sys.stderr.write(f"relaybrain-pg-ingest refused CAS policy: {error}\n")
        return EXIT_VERDICT
    except Exception as error:
        if reason_of(error) is not None:
            sys.stderr.write(f"relaybrain-pg-ingest lost database connection: {error}\n")
            return EXIT_CONNECTION_LOST
        sys.stderr.write(f"relaybrain-pg-ingest stopped: {error}\n")
        return EXIT_VERDICT
    finally:
        try:
            conn.close()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
