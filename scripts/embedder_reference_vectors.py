#!/usr/bin/env python3
"""Write the reference vectors a runtime's parity is measured against (default store N3; design section 6.2 (c)).

"The runtime's vectors against reference sentence-transformers vectors (bf16/fp32, never fp16) on the frozen eval set."

This runs OUTSIDE RelayBrain's locked environment, on a host that already has sentence-transformers, torch and the model's
original weights in a local directory: none of them is a RelayBrain dependency, and this script downloads nothing (it sets
HF_HUB_OFFLINE and TRANSFORMERS_OFFLINE before the import and loads with local_files_only). It embeds EXACTLY the strings
the adapter sends (`embedder_parity.rendered_inputs`: the profile's task-prefix templates applied) with no prompt of the
library's own (`prompt=""`, so a model's default prompt is not added twice), normalised, in fp32 or bf16; fp16 is refused.

    PYTHONPATH=src python scripts/embedder_reference_vectors.py --profile embeddinggemma2-768 --model-dir <local dir> \\
        --model-id <id> --model-revision <revision> --dtype fp32 --eval-set eval.jsonl --out reference.jsonl [--device cpu]
"""
import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def write_reference(encode, *, profile: str, eval_raw: bytes, model_id: str, model_revision: str, dtype: str,
                    library: str, library_version: str) -> bytes:
    """The reference file's bytes; `encode(list of str) -> list of vectors` is the reference model (injected)."""
    from relaybrain.foundation import embedder_parity as parity, embedding_models as models
    if dtype not in parity.REFERENCE_DTYPES:
        raise parity.ReferenceInvalid("reference dtype: fp32 or bf16 (never fp16)")
    model = models.PROFILES.get(profile)
    if model is None:
        raise parity.ParityError("unknown profile")
    eval_set = parity.parse_eval_set(eval_raw)
    inputs = parity.rendered_inputs(eval_set, model.templates)
    vectors = encode([text for _, _, text in inputs])
    if len(vectors) != len(inputs):
        raise parity.ReferenceInvalid("the encoder returned another number of vectors")
    header = {"reference_schema": parity.REFERENCE_SCHEMA, "dtype": dtype, "library": library,
              "library_version": library_version, "model_id": model_id, "model_revision": model_revision,
              "eval_set_sha256": eval_set.sha256, "input_template_version": model.templates.version,
              "dimensions": model.dimensions}
    lines = [json.dumps(header, sort_keys=True)]
    for (ident, _, _), vector in zip(inputs, vectors):
        lines.append(json.dumps({"id": ident, "vector": [float(x) for x in vector]}, sort_keys=True))
    raw = ("\n".join(lines) + "\n").encode("utf-8")
    parity.parse_reference(raw, eval_set)          # the file this writes is one the harness accepts
    return raw


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--profile", required=True)
    parser.add_argument("--model-dir", required=True)
    parser.add_argument("--model-id", required=True)
    parser.add_argument("--model-revision", required=True)
    parser.add_argument("--dtype", required=True, choices=("fp32", "bf16"))
    parser.add_argument("--eval-set", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--batch-size", type=int, default=16)
    args = parser.parse_args(argv)
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["TRANSFORMERS_OFFLINE"] = "1"
    if not Path(args.model_dir).is_dir():
        parser.error("--model-dir: a local directory holding the model's original weights")
    import sentence_transformers  # noqa: PLC0415 - not a RelayBrain dependency
    import torch  # noqa: PLC0415
    dtype = {"fp32": torch.float32, "bf16": torch.bfloat16}[args.dtype]
    model = sentence_transformers.SentenceTransformer(args.model_dir, device=args.device, local_files_only=True,
                                                      model_kwargs={"torch_dtype": dtype})

    def encode(texts):
        out = model.encode(texts, prompt="", batch_size=args.batch_size, normalize_embeddings=True, convert_to_tensor=True)
        return out.float().cpu().tolist()           # numpy has no bf16: widen the tensor first

    raw = write_reference(encode, profile=args.profile, eval_raw=Path(args.eval_set).read_bytes(), model_id=args.model_id,
                          model_revision=args.model_revision, dtype=args.dtype, library="sentence-transformers",
                          library_version=sentence_transformers.__version__)
    Path(args.out).write_bytes(raw)
    print(json.dumps({"out": args.out, "bytes": len(raw), "dtype": args.dtype, "profile": args.profile}))
    return 0


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT / "src"))
    sys.exit(main())
