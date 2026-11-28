#!/usr/bin/env python3
"""Content directory preflight (owner ruling E584). Read-only: it changes nothing and prints no secret.

Three processes of the default store act on vector blobs and original bytes in the CAS root (docs/ingest-pipeline.md):

  pipeline  the ingest pipeline and worker, which writes new documents' files and vector blobs (foundation/blobstore.py
            CasWriter, the root its CasBlobs are bound to);
  catch-up  the re-embedding catch-up, which writes the vector blobs of a new generation (reembedding.Reembedding, whose
            blob store must be the pipeline's CAS root);
  erasure   the erasure clean-up, which removes an erased reference's files and vector blobs from the directory it is
            given (erasure.Eraser cas_dir).

Nothing in the code binds the three to one directory: each is given its own path when it starts. If they differ, the
erasure clean-up removes nothing the other two wrote, and erased content stays on disk. So the deployment runs this
check before it starts any of them, and does not start one unless the check passes:

  - each of the three paths names an existing directory;
  - all three resolve (os.path.realpath: every symbolic link and every `..` resolved) to the SAME path;
  - a path that differs only in spelling (a trailing slash, `.`/`..`, a symbolic link to the same directory) passes; a
    symbolic link to another directory, a bind of another directory or a missing directory fails.

Verdict lines PASS / FAIL; exit 0 only when every line passes, else 1 (2 for a usage error). With `--` and a command
after it, the command is started (exec, same process) only when every line passes, so the check can sit in front of a
start command (an entrypoint or a unit's ExecStart); as a unit's ExecStartPre it refuses the start by its exit status.

Usage: python3 -I preflight_content_dir.py --pipeline DIR --catch-up DIR --erasure DIR [-- COMMAND [ARG ...]]
The directories are the ones the deployment gives each process, as seen from where this check runs (the host paths of
the binds, when the processes run in containers).
"""
import argparse
import os
import stat
import sys

ROLES = ("pipeline", "catch-up", "erasure")


def check(paths):
    """[(verdict, name, detail)] for {role: path}: every path an existing directory, and one directory for all three."""
    lines = []
    resolved = {}
    for role in ROLES:
        path = paths.get(role)
        if not isinstance(path, str) or not path:
            lines.append(("FAIL", "%s: a directory is given" % role, ""))
            continue
        real = os.path.realpath(path)
        try:
            st = os.stat(real)
        except OSError as error:
            lines.append(("FAIL", "%s: the directory exists" % role, type(error).__name__))
            continue
        if not stat.S_ISDIR(st.st_mode):
            lines.append(("FAIL", "%s: the path is a directory" % role, ""))
            continue
        lines.append(("PASS", "%s: an existing directory" % role, ""))
        resolved[role] = real
    if len(resolved) != len(ROLES):
        lines.append(("FAIL", "pipeline, catch-up and erasure resolve to the same content directory",
                      "not every path names a directory"))
        return lines
    reference = resolved[ROLES[0]]
    for role in ROLES[1:]:
        same = resolved[role] == reference
        lines.append(("PASS" if same else "FAIL", "%s resolves to the pipeline's content directory" % role,
                      "" if same else "another directory"))
    agreed = all(verdict == "PASS" for verdict, _, _ in lines)
    lines.append(("PASS" if agreed else "FAIL", "pipeline, catch-up and erasure resolve to the same content directory",
                  reference if agreed else ""))
    return lines


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    command = []
    if "--" in argv:
        at = argv.index("--")
        argv, command = argv[:at], argv[at + 1:]
    ap = argparse.ArgumentParser(description="the content directory preflight (E584)")
    ap.add_argument("--pipeline", required=True)
    ap.add_argument("--catch-up", required=True, dest="catch_up")
    ap.add_argument("--erasure", required=True)
    a = ap.parse_args(argv)
    lines = check({"pipeline": a.pipeline, "catch-up": a.catch_up, "erasure": a.erasure})
    for verdict, name, detail in lines:
        print(f"{verdict:8} {name}" + (f"  [{detail}]" if detail else ""), flush=True)
    if any(verdict != "PASS" for verdict, _, _ in lines):
        print("REFUSED: not started" if command else "REFUSED", flush=True)
        return 1
    if command:
        os.execvp(command[0], command)
    return 0


if __name__ == "__main__":
    sys.exit(main())
