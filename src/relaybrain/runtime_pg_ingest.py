"""PostgreSQL ingest & post-commit document digestion daemon (relaybrain-pg-ingest)."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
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
    local_asr_endpoint = getattr(cfg.documents, "asr_endpoint", None) or os.environ.get("RB_LOCAL_ASR_ENDPOINT") or None
    local_asr_model = getattr(cfg.documents, "asr_model", None) or os.environ.get("RB_LOCAL_ASR_MODEL") or None
    asr_ca_file = getattr(cfg.documents, "asr_ca_file", None) or os.environ.get("RB_ASR_CA_FILE") or None
    tx_state_path = getattr(cfg.documents, "transcription_state_file", None)
    if tx_state_path is None and cfg.cas is not None:
        tx_state_path = Path(cfg.cas).parent / "transcription-quota.json"
    quota_state = ingest.StateFile(tx_state_path) if tx_state_path is not None else None
    def _resolve_doc_secret(ref: str) -> str:
        if getattr(cfg.documents, "secret_files", None) and ref in cfg.documents.secret_files:
            return cfg.documents.resolve_secret(ref)
        if cfg.embedding is not None:
            return cfg.embedding.resolve_secret(ref)
        raise ConfigRefused("no secret_files entry for secret reference")

    has_secrets = bool(getattr(cfg.documents, "secret_files", None)) or cfg.embedding is not None
    resolve_asr_secret = _resolve_doc_secret if has_secrets else None
    ocr_cfg = None
    if cfg.documents.ocr and cfg.documents.ocr_provider in ("local", "external"):
        from . import ocr_vision_client as ov_mod
        ocr_cfg = ov_mod.OcrVisionConfig(
            provider=cfg.documents.ocr_provider,
            endpoint=cfg.documents.ocr_endpoint,
            model=cfg.documents.ocr_model,
            mode=cfg.documents.ocr_mode,
            egress_rule=cfg.documents.ocr_egress_rule,
            secret_ref=cfg.documents.ocr_secret_ref,
            ca_file=cfg.documents.ocr_ca_file,
            timeout_seconds=min(float(cfg.documents.digest_timeout_seconds), ov_mod.OCR_VISION_DEFAULT_TIMEOUT_SECONDS),
        )
    vision_cfg = None
    if cfg.documents.vision_enabled and cfg.documents.vision_provider in ("local", "external"):
        from . import ocr_vision_client as ov_mod
        vision_cfg = ov_mod.OcrVisionConfig(
            provider=cfg.documents.vision_provider,
            endpoint=cfg.documents.vision_endpoint,
            model=cfg.documents.vision_model,
            mode="openai-vision",
            egress_rule=cfg.documents.vision_egress_rule,
            secret_ref=cfg.documents.vision_secret_ref,
            ca_file=cfg.documents.vision_ca_file,
            timeout_seconds=min(float(cfg.documents.digest_timeout_seconds), ov_mod.OCR_VISION_DEFAULT_TIMEOUT_SECONDS),
            max_tokens=int(cfg.documents.vision_max_tokens),
            prompt=cfg.documents.vision_prompt,
        )
    worker = ingest.DocumentDigestWorker(
        connection,
        cfg.deployment.id,
        cas_root=cfg.cas,
        cas_backend=cas_backend,
        digester_client=digester_client,
        pipeline=pipeline,
        config=settings,
        local_asr_endpoint=local_asr_endpoint,
        local_asr_model=local_asr_model,
        asr_ca_file=asr_ca_file,
        resolve_asr_secret=resolve_asr_secret,
        transcription_quota_state=quota_state,
        external_daily_spend_cap_microusd=cfg.documents.external_daily_spend_cap_microusd,
        ocr_config=ocr_cfg,
        vision_config=vision_cfg,
        resolve_ocr_vision_secret=resolve_asr_secret,
        ocr_max_pages=int(cfg.documents.ocr_max_pages),
        ocr_microusd_per_page=int(cfg.documents.ocr_microusd_per_page),
        vision_microusd_per_image=int(cfg.documents.vision_microusd_per_image),
    )
    worker.cas_writer = writer
    # E1126 / Item 13: the governor's 'notes/index' outbox is consumed here, on the same connection and login
    # (relaybrain_ingest), so a committed native note reaches rb_lexical.lexical_chunks and (when embedding is active)
    # rb_model.projections within one poll.
    worker.notes_indexer = ingest.NoteIndexWorker(
        connection, cfg.deployment.id, cas_root=cfg.cas, cas_backend=cas_backend, pipeline=pipeline,
    )
    return worker


def run_notes_index(worker, log=None) -> dict | None:
    """One note-indexing pass (E1126). A refusal other than a lost connection is logged and never stops document
    digestion; a lost connection propagates so the daemon exits EXIT_CONNECTION_LOST and is restarted."""
    indexer = getattr(worker, "notes_indexer", None)
    if indexer is None:
        return None
    try:
        return indexer.cycle()
    except Exception as error:
        if reason_of(error) in ("connection", "closed"):
            raise
        (log or sys.stderr.write)(f"relaybrain-pg-ingest: note indexing refused this pass ({type(error).__name__})\n")
        return None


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
            run_notes_index(worker)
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
