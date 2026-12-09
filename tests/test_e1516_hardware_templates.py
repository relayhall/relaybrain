"""E1516 Gap #3 hardware-profile parameterization tests (CPU, CUDA, remote-api)."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
import unittest

import test_installer as ti
from relaybrain import installer
from relaybrain.foundation import embedder_parity, embedding_models


REPO_ROOT = Path(__file__).resolve().parents[1]


def _passing_parity(pin, cfg):
    fp = embedding_models.fingerprint(cfg)
    report = {
        "report_schema": embedder_parity.REPORT_SCHEMA,
        "harness": embedder_parity.HARNESS,
        "profile": pin.profile,
        "config_fingerprint": fp,
        "input_template_version": cfg["input_template_version"],
        "dimensions": cfg["dimensions"],
        "eval_set": {"sha256": "a" * 64, "queries": 100, "documents": 1000},
        "reference": {"dtype": "fp32", "sha256": "b" * 64},
        "thresholds": {"min_cosine": 0.99, "mean_cosine": 0.995, "topk_agreement": 0.9, "top_k": 10},
        "parity": {"min_cosine": 0.999, "mean_cosine": 0.9995, "topk_agreement": 1.0, "top_k": 10, "items": 1100},
        "latency": {
            "hardware": "cpu",
            "levels": [{"concurrency": c, "errors": 0, "p50_ms": 5.0, "p95_ms": 10.0, "max_ms": 15.0} for c in embedder_parity.LEVELS],
        },
        "passed": True,
    }
    report["report_digest"] = hashlib.sha256(embedder_parity._canonical(report)).hexdigest()
    return report


class E1516HardwareTemplatesTests(unittest.TestCase):
    def test_load_ingest_template_profiles_and_overrides(self):
        for profile in ("cpu", "cuda", "remote-api"):
            doc = installer.load_ingest_template(profile)
            self.assertEqual(doc["schema_version"], 1)
            if (REPO_ROOT / "deployment" / "templates").is_dir():
                src_doc = installer.load_ingest_template(profile, source_dir=REPO_ROOT)
                self.assertEqual(doc, src_doc)
                self.assertEqual(
                    (REPO_ROOT / "deployment" / "templates" / f"ingest.{profile}.template.json").read_bytes(),
                    (REPO_ROOT / "src" / "relaybrain" / "templates" / f"ingest.{profile}.template.json").read_bytes(),
                )
            self.assertIn("documents", doc)
            self.assertIn("embedding", doc)
            raw = json.dumps(doc)
            self.assertNotIn("sk-", raw)
            self.assertNotIn("ghp_", raw)

        overridden = installer.load_ingest_template(
            "cuda",
            overrides={"documents": {"vision_max_tokens": 1024}, "deployment": {"id": "11111111-1111-4111-8111-111111111111"}},
        )
        self.assertEqual(overridden["documents"]["vision_max_tokens"], 1024)
        self.assertEqual(overridden["documents"]["vision_provider"], "local")
        self.assertEqual(overridden["deployment"]["id"], "11111111-1111-4111-8111-111111111111")

        with self.assertRaises(installer.InstallerRefused):
            installer.load_ingest_template("tpu")

        cuda_tpl = (REPO_ROOT / "deployment" / "templates" / "relaybrain-embedder-cuda.service.template").read_text(encoding="utf-8")
        for token in (
            "RELAYBRAIN_GPU_DEVICE",
            "RELAYBRAIN_LLAMACPP_CUDA_IMAGE",
            "RELAYBRAIN_EMBEDDER_THREADS",
            "RELAYBRAIN_EMBEDDER_PORT",
            "--n-gpu-layers 99",
        ):
            self.assertIn(token, cuda_tpl)

    def test_solo_compose_render_overlay_cuda_and_all_gpus(self):
        base_state = {
            "deployment_id": "11111111-1111-4111-8111-111111111111",
            "chain": "22222222-2222-4222-8222-222222222222",
            "profile": "solo-compose",
            "puid": 1002,
            "pgid": 1003,
            "pg_address": "192.0.2.10",
            "subnet": "192.0.2.0/24",
            "core_network": "core_net",
            "image_tag": "v1",
            "images": {"pg": installer.PG_IMAGE, "gateway": installer.GATEWAY_IMAGE, "llamacpp": installer.LLAMACPP_IMAGE},
            "embedder": {
                "mode": "pinned",
                "parity": "passed",
                "weights": "/srv/example/models/" + ("a" * 64) + ".gguf",
                "accelerator": "cuda",
                "threads": 8,
                "gpu_device": "0,1",
                "gpu_layers": 64,
                "image": "ghcr.io/ggml-org/llama.cpp:server-cuda@sha256:" + ("c" * 64),
                "start_period_seconds": 90,
                "memory": "8g",
            },
        }
        overlay = json.loads(installer.render_overlay("/srv/example", base_state).decode("utf-8"))
        emb_svc = overlay["services"][installer.EMBEDDER_SERVICE]
        self.assertEqual(emb_svc["image"], base_state["embedder"]["image"])
        self.assertEqual(emb_svc["mem_limit"], "8g")
        self.assertEqual(emb_svc["cpus"], 8)
        self.assertEqual(emb_svc["healthcheck"]["start_period"], "90s")
        self.assertIn("--threads", emb_svc["command"])
        self.assertEqual(emb_svc["command"][emb_svc["command"].index("--threads") + 1], "8")
        self.assertIn("--n-gpu-layers", emb_svc["command"])
        self.assertEqual(emb_svc["command"][emb_svc["command"].index("--n-gpu-layers") + 1], "64")
        devices = emb_svc["deploy"]["resources"]["reservations"]["devices"]
        self.assertEqual(devices, [{"driver": "nvidia", "capabilities": ["gpu"], "device_ids": ["0", "1"]}])

        all_state = json.loads(json.dumps(base_state))
        all_state["embedder"]["gpu_device"] = "all"
        overlay_all = json.loads(installer.render_overlay("/srv/example", all_state).decode("utf-8"))
        self.assertEqual(
            overlay_all["services"][installer.EMBEDDER_SERVICE]["deploy"]["resources"]["reservations"]["devices"],
            [{"driver": "nvidia", "capabilities": ["gpu"], "count": "all"}],
        )

    def test_solo_compose_run_embedder_persists_cuda_and_refuses_bad_hw_inputs(self):
        inst = ti.Installed(self, profile="solo-compose")
        inst.run()
        inst.estate.ensure_dir("models", 0o750)
        base = Path(ti.tmpdir(self))
        weights = base / "pinned.gguf"
        data = b"solo-cuda-weights"
        weights.write_bytes(data)
        pin = base / "pin.json"
        pin.write_text(json.dumps({
            "pin_schema": 1, "profile": "bge-m3", "model_id": "gpustack/bge-m3-GGUF",
            "tokenizer": "BAAI/bge-m3", "tokenizer_version": "rev1",
            "runtime": {"name": "llama.cpp", "version": "b12826"},
            "weights": {
                "source": "https://huggingface.co/gpustack/bge-m3-GGUF/resolve/2d48f1737679ad900d5c26c5aad5410e9c70fdca/bge-m3-Q8_0.gguf",
                "sha256": hashlib.sha256(data).hexdigest(), "format": "gguf", "dtype": "q8_0", "size_bytes": len(data),
            },
            "licence": {"terms": ["MIT"]},
        }))
        args = argparse.Namespace(
            keyword_only=False,
            pin=str(pin),
            weights=str(weights),
            download=False,
            accept_licence=False,
            parity_report=None,
            threads=6,
            accelerator="cuda",
            gpu_device="0",
            gpu_layers=48,
            embedder_image="ghcr.io/ggml-org/llama.cpp:server-cuda@sha256:" + ("d" * 64),
            start_period_seconds=80,
        )
        res = installer.run_embedder(
            args,
            estate=inst.estate,
            output=io.StringIO(),
            parity_fn=_passing_parity,
        )
        self.assertEqual(res["accelerator"], "cuda")
        self.assertEqual(res["gpu_layers"], 48)
        overlay = json.loads(inst.estate.read(installer.OVERLAY_FILE).decode("utf-8"))
        self.assertIn("--n-gpu-layers", overlay["services"][installer.EMBEDDER_SERVICE]["command"])

        bad_args = argparse.Namespace(**vars(args))
        bad_args.gpu_device = "0;id"
        with self.assertRaises(installer.InstallerRefused):
            installer.run_embedder(bad_args, estate=inst.estate, output=io.StringIO())


if __name__ == "__main__":
    unittest.main()
