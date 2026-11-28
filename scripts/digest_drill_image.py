#!/usr/bin/env python3
"""Build the relaybrain-digest image and its escape-drill image (document door design 7.3).

    python scripts/digest_drill_image.py base  --tag <image>
    python scripts/digest_drill_image.py drill --base <image> --tag <image> [--overlay <dir>]

`base` builds Dockerfile.digest from this checkout (the shipped image). `drill` builds tests/support/
Dockerfile.digest-drill on top of it from an assembled context: the test build of the worker
(tests/support/digest_drill_hostile.py) copied over relaybrain/digest_worker.py, any module files in --overlay
(a mutant's mutated relaybrain modules) copied over theirs, the caller script, the host-unit-shape harness
(tests/support/digest_drill_host_shape.py) and the parser suite for running it inside the image. Prints the image id.
"""
import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUPPORT = ROOT / "tests" / "support"


def build_base(tag: str) -> None:
    subprocess.run(["docker", "build", "-q", "-f", str(ROOT / "Dockerfile.digest"), "-t", tag, str(ROOT)], check=True)


def build_drill(base: str, tag: str, overlay: str | None) -> None:
    with tempfile.TemporaryDirectory(prefix="rbdrill-ctx-") as ctx:
        ctx_path = Path(ctx)
        (ctx_path / "overlay").mkdir()
        (ctx_path / "drill" / "tests" / "support").mkdir(parents=True)
        shutil.copy(SUPPORT / "digest_drill_hostile.py", ctx_path / "overlay" / "digest_worker.py")
        if overlay:
            for path in Path(overlay).iterdir():
                if path.suffix == ".py":
                    if path.name == "digest_worker.py":
                        raise SystemExit("an overlay may not replace the test build of the worker")
                    shutil.copy(path, ctx_path / "overlay" / path.name)
        shutil.copy(SUPPORT / "digest_drill_caller.py", ctx_path / "drill" / "digest_drill_caller.py")
        shutil.copy(SUPPORT / "digest_drill_host_shape.py", ctx_path / "drill" / "digest_drill_host_shape.py")
        shutil.copy(ROOT / "tests" / "test_digest_parsers.py", ctx_path / "drill" / "tests" / "test_digest_parsers.py")
        (ctx_path / "drill" / "tests" / "__init__.py").write_text("")
        subprocess.run(["docker", "build", "-q", "--build-arg", f"BASE_IMAGE={base}", "-f",
                        str(SUPPORT / "Dockerfile.digest-drill"), "-t", tag, ctx], check=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("base")
    b.add_argument("--tag", required=True)
    d = sub.add_parser("drill")
    d.add_argument("--base", required=True)
    d.add_argument("--tag", required=True)
    d.add_argument("--overlay")
    args = ap.parse_args(argv)
    if args.cmd == "base":
        build_base(args.tag)
    else:
        build_drill(args.base, args.tag, args.overlay)
    return 0


if __name__ == "__main__":
    sys.exit(main())
