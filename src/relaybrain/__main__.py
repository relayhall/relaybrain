"""Operator entry point: `relaybrain install ...` (the installer) and `relaybrain doctor ...` (budget drift); no
server is exposed."""
import argparse
import sys

from relaybrain import __version__


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "install":
        from relaybrain.installer import main as install_main  # noqa: PLC0415
        return install_main(args[1:])
    if args and args[0] == "doctor":
        from relaybrain.timing_harness import main as harness_main  # noqa: PLC0415
        return harness_main(args)
    if args and args[0] == "erasure":
        from relaybrain.foundation.postgres import erasure
        return erasure.main(args[1:])
    if args and args[0] == "cas":
        from relaybrain.foundation import blobstore  # noqa: PLC0415
        return blobstore.main(args[1:])
    parser = argparse.ArgumentParser(description="RelayBrain private bootstrap")
    parser.add_argument("--version", action="version", version=__version__)
    parser.parse_args(args)
    parser.error("No runtime is implemented. Reviewed contracts must precede service activation.")


if __name__ == "__main__":
    raise SystemExit(main())
