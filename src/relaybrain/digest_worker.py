"""Entry point the digester supervisor execs for every request: `python -I -m relaybrain.digest_worker`.

Kept to these lines so that the escape drill's test build of the worker can replace this one file and nothing
else (tests/support/digest_drill_hostile.py)."""
import sys

from relaybrain.digest_work import main

if __name__ == "__main__":
    sys.exit(main())
