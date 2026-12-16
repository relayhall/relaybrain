"""The recorded clean-install drill (stand-alone design v0.2 section 9, slice S6; success criterion 3).

    clean_install_drill.py check-plan --plan deployment/clean-install/drill-plan.json --doc docs/installer.md
    clean_install_drill.py run --plan deployment/clean-install/drill-plan.json --doc docs/installer.md \
        --receipt-dir <empty dir> --var ESTATE=/var/lib/relaybrain --var SOURCE_DIR=... [--answers answers.json]

The drill proves that someone given only the shipped docs can install RelayBrain beside a RelayHall core on a fresh
host and reach Search by Meaning (the E1150 proof), then back up, restore and resume. This script is the recorder,
not an automation of the install: it runs exactly the doc's commands, in the design's order, and writes the record.

- The plan (`deployment/clean-install/drill-plan.json`) lists the steps of design section 9. A RelayBrain command
  step quotes its command VERBATIM from docs/installer.md (continuation lines included); `check-plan` refuses a plan
  whose quote is not in the doc, so the drill cannot drift from the page. The doc's example values (estate path,
  source tree, clock probe, bundle and backup paths) are replaced by run-time values only where the plan declares
  the replacement, and the receipt lists every replacement. A replacement value may hold only the characters a path,
  a digest or a name needs (and may not start with "-"), so it can never add a command or an option to the doc's.
  Core steps quote the core's install doc, which is not in this tree, and are recorded the same way. Steps that happen in a browser or need a person (Service upload,
  fingerprint, writing a note, the meaning search, the screenshots) are manual: the operator types `done` or
  `finding: <text>`.
- Every command runs with the operator's terminal as stdin (the licence `yes` of `embedder --download` is typed by
  the operator, never by this script); its output is shown live and kept, redacted, in one log per step.
- The first failing command or the first finding stops the drill: that is the result. A doc gap is fixed in
  docs/installer.md and the drill is run again from step 1 on a fresh host (design section 9), so a record covers an
  unedited run. `--from` exists only to continue a run in the same receipt directory after a pause.
- The receipt: `receipt.json` (plan and doc sha256, the RelayBrain commit, host facts, per step: the command as run,
  replacements, exit status, start, duration, log sha256), `RECEIPT.md`, the step logs and `SHA256SUMS`. Secrets are
  never written: `rh_` credentials, Bearer values, private-key blocks and `password|secret|token = value` pairs are
  redacted in every file this script writes.

Creating and destroying the host is the owner's act (design section 10). This script changes nothing by itself
beyond what the doc's commands change, and writes only inside the receipt directory.
"""
import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import time

PLAN_FORMAT = "relaybrain-clean-install-plan/1"
RECEIPT_FORMAT = "relaybrain-clean-install-receipt/1"
KINDS = ("command", "manual")
SOURCES = ("relaybrain-doc", "core-doc", "none")
VAR_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
STEP_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
# A --var value replaces a doc example value inside a `bash -c` command line, so it may hold only what a path, a digest
# or a name needs: no space, quote, `;`, `$`, backtick, parenthesis, redirection, glob or newline can reach the shell.
VALUE_RE = re.compile(r"[A-Za-z0-9/][A-Za-z0-9._/:@%+=,-]{0,1023}")

REDACTIONS = (
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[REDACTED KEY]"),
    (re.compile(r"\brh_[A-Za-z0-9]+_[A-Za-z0-9]+\.[A-Za-z0-9_-]+"), "rh_[REDACTED]"),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)\b([A-Za-z_-]*(?:password|passwd|secret|token)[A-Za-z_-]*)(\s*[=:]\s*)(?!\[REDACTED)"
                r"(\"[^\"]*\"|'[^']*'|[^\s,;]+)"), r"\1\2[REDACTED]"),
)


class DrillError(Exception):
    """A refusal with a named reason (exit status 2)."""


def redact(text):
    for pattern, replacement in REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    with open(path, "rb") as handle:
        return sha256_bytes(handle.read())


# ---------------------------------------------------------------- plan

def load_plan(path):
    with open(path, encoding="utf-8") as handle:
        plan = json.load(handle)
    if not isinstance(plan, dict) or plan.get("format") != PLAN_FORMAT or not isinstance(plan.get("steps"), list):
        raise DrillError("plan is not a %s document" % PLAN_FORMAT)
    seen = set()
    for step in plan["steps"]:
        if not isinstance(step, dict) or not isinstance(step.get("id"), str) or not STEP_RE.match(step["id"]):
            raise DrillError("a plan step has no valid id")
        if step["id"] in seen:
            raise DrillError("plan step %s is repeated" % step["id"])
        seen.add(step["id"])
        if step.get("kind") not in KINDS or step.get("source") not in SOURCES:
            raise DrillError("plan step %s: kind or source unknown" % step["id"])
        if not isinstance(step.get("title"), str) or not step["title"]:
            raise DrillError("plan step %s has no title" % step["id"])
        if step["kind"] == "command":
            if not isinstance(step.get("doc_command"), str) or not step["doc_command"].strip():
                raise DrillError("plan step %s has no doc_command" % step["id"])
            subs = step.get("substitute", {})
            if not isinstance(subs, dict) or not all(isinstance(k, str) and k and isinstance(v, str)
                                                     and VAR_RE.match(v) for k, v in subs.items()):
                raise DrillError("plan step %s: substitute must map doc text to VAR names" % step["id"])
            for literal in subs:
                if literal not in step["doc_command"]:
                    raise DrillError("plan step %s: %r is not in its doc_command" % (step["id"], literal))
            if step["source"] == "none":
                raise DrillError("plan step %s: a command must quote a doc" % step["id"])
        elif not isinstance(step.get("instructions"), str) or not step["instructions"].strip():
            raise DrillError("manual step %s has no instructions" % step["id"])
    return plan


def doc_commands(doc_text):
    """Every logical command line of the doc's code blocks: continuation lines (ending in a backslash) joined."""
    out, block, current = [], False, []
    for line in doc_text.splitlines():
        if line.startswith("```"):
            block = not block
            current = []
            continue
        if not block:
            continue
        current.append(line.rstrip())
        if not line.rstrip().endswith("\\"):
            out.append("\n".join(current))
            current = []
    return out


def check_plan(plan, doc_text):
    """Problems (empty = the plan quotes the doc): each relaybrain-doc command must be a logical doc command."""
    commands = set(doc_commands(doc_text))
    problems = []
    for step in plan["steps"]:
        if step["kind"] == "command" and step["source"] == "relaybrain-doc" and step["doc_command"] not in commands:
            problems.append("step %s: its command is not in the doc verbatim" % step["id"])
    return problems


def render(step, values):
    command, used = step["doc_command"], []
    for literal, var in sorted(step.get("substitute", {}).items(), key=lambda kv: -len(kv[0])):
        if var not in values:
            raise DrillError("step %s needs --var %s (it replaces the doc's %r)" % (step["id"], var, literal))
        if literal not in command:  # a longer literal already replaced it
            continue
        command = command.replace(literal, values[var])
        used.append({"doc": literal, "var": var, "value": values[var]})
    return command, used


# ---------------------------------------------------------------- facts

def _read(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        return ""


def _cmd(argv):
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.strip() if done.returncode == 0 else None


def host_facts():
    os_release = dict(re.findall(r'^([A-Z_]+)="?([^"\n]*)"?$', _read("/etc/os-release"), re.M))
    mem = re.search(r"^MemTotal:\s+(\d+) kB", _read("/proc/meminfo"), re.M)
    try:
        st = os.statvfs("/")
        disk_free = st.f_bavail * st.f_frsize
    except (OSError, AttributeError):
        disk_free = None
    return {"os": os_release.get("PRETTY_NAME"), "cpus": os.cpu_count(),
            "mem_kib": int(mem.group(1)) if mem else None, "root_disk_free_bytes": disk_free,
            "uid": os.getuid() if hasattr(os, "getuid") else None,
            "systemd": os.path.isdir("/run/systemd/system"),
            "docker_security_options": _cmd(["docker", "info", "--format", "{{json .SecurityOptions}}"]),
            "docker_server_version": _cmd(["docker", "version", "--format", "{{.Server.Version}}"])}


def tree_commit(source_dir):
    if not source_dir:
        return None
    return _cmd(["git", "-C", source_dir, "rev-parse", "HEAD"])


def image_digests():
    raw = _cmd(["docker", "image", "ls", "--digests", "--format", "{{.Repository}}:{{.Tag}} {{.Digest}} {{.ID}}"])
    return sorted(line for line in (raw or "").splitlines() if line.strip())


# ---------------------------------------------------------------- run

def run_command(command, log_path, stdin=None, echo=None):
    """Run one doc command under bash with the operator's stdin; show output live, keep it redacted in log_path."""
    echo = echo if echo is not None else sys.stdout.buffer
    started = time.monotonic()
    proc = subprocess.Popen(["bash", "-o", "pipefail", "-c", command], stdin=stdin, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT)
    chunks = []
    try:
        while True:
            data = os.read(proc.stdout.fileno(), 4096)
            if not data:
                break
            chunks.append(data)
            echo.write(data)
            echo.flush()
    finally:
        proc.stdout.close()
    rc = proc.wait()
    text = redact(b"".join(chunks).decode("utf-8", "replace"))
    with open(log_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("$ " + redact(command) + "\n" + text)
    return rc, round(time.monotonic() - started, 1)


def manual_answer(step, answers, ask):
    if step["id"] in answers:
        answer = answers[step["id"]]
    elif ask is not None:
        answer = ask("\n[%s] %s\n%s\nType 'done', or 'finding: <what went wrong>': " % (
            step["id"], step["title"], step["instructions"]))
    else:
        raise DrillError("manual step %s needs a terminal or an --answers entry" % step["id"])
    answer = (answer or "").strip()
    if answer == "done":
        return "done", None
    if answer.startswith("finding:") and answer[len("finding:"):].strip():
        return "finding", answer[len("finding:"):].strip()
    raise DrillError("manual step %s: answer must be 'done' or 'finding: <text>'" % step["id"])


def write_receipt(receipt_dir, receipt):
    body = redact(json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=False)) + "\n"
    with open(os.path.join(receipt_dir, "receipt.json"), "w", encoding="utf-8", newline="\n") as handle:
        handle.write(body)
    with open(os.path.join(receipt_dir, "RECEIPT.md"), "w", encoding="utf-8", newline="\n") as handle:
        handle.write(redact(render_markdown(receipt)))
    sums = []
    for name in sorted(os.listdir(receipt_dir)):
        path = os.path.join(receipt_dir, name)
        if name != "SHA256SUMS" and os.path.isfile(path):
            sums.append("%s  %s" % (sha256_file(path), name))
    with open(os.path.join(receipt_dir, "SHA256SUMS"), "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(sums) + "\n")


def render_markdown(receipt):
    lines = ["# RelayBrain clean-install drill: %s" % receipt["result"], "",
             "Design: %s. Started %s, ended %s." % (receipt["design"], receipt["started_at"], receipt.get("ended_at")),
             "Plan sha256 `%s`; doc `%s` sha256 `%s`; RelayBrain commit `%s`." % (
                 receipt["plan_sha256"], receipt["doc"], receipt["doc_sha256"], receipt["relaybrain_commit"]),
             "Host: %s, %s CPUs, %s KiB memory, systemd %s, uid %s." % (
                 receipt["host"].get("os"), receipt["host"].get("cpus"), receipt["host"].get("mem_kib"),
                 receipt["host"].get("systemd"), receipt["host"].get("uid")), "",
             "| step | title | kind | result | seconds |", "|---|---|---|---|---|"]
    for step in receipt["steps"]:
        lines.append("| %s | %s | %s | %s | %s |" % (step["id"], step["title"], step["kind"], step["result"],
                                                    step.get("seconds", "")))
    if receipt.get("finding"):
        lines += ["", "Finding: " + receipt["finding"]]
    if receipt.get("replacements"):
        lines += ["", "Doc example values replaced at run time:"]
        lines += ["- `%s` -> `%s` (%s)" % (r["doc"], r["value"], r["var"]) for r in receipt["replacements"]]
    if receipt.get("images"):
        lines += ["", "Images:"] + ["- `%s`" % i for i in receipt["images"]]
    return "\n".join(lines) + "\n"


def run_drill(plan_path, doc_path, receipt_dir, values, answers=None, start_from=None, ask=None, stdin=None,
              echo=None, facts=host_facts):
    plan = load_plan(plan_path)
    with open(doc_path, encoding="utf-8") as handle:
        doc_text = handle.read()
    problems = check_plan(plan, doc_text)
    if problems:
        raise DrillError("the plan does not quote the doc: " + "; ".join(problems))
    for name, value in values.items():
        if not VAR_RE.match(name):
            raise DrillError("--var %s: names are upper case" % name)
        if not isinstance(value, str) or not VALUE_RE.fullmatch(value) or ".." in value.split("/"):
            raise DrillError("--var %s: the value may hold only letters, digits and ._/:@%%+=,- (a path, a digest or"
                             " a name), and no '..' segment" % name)
    for step in plan["steps"]:  # every value the plan needs, before anything runs
        if step["kind"] == "command":
            render(step, values)
    for step in plan["steps"]:  # every manual step can be answered, before anything runs
        if step["kind"] == "manual":
            if step["id"] in (answers or {}):
                manual_answer(step, answers, None)
            elif ask is None and (start_from is None or [s["id"] for s in plan["steps"]].index(step["id"])
                                  >= [s["id"] for s in plan["steps"]].index(start_from)):
                raise DrillError("manual step %s needs a terminal or an --answers entry" % step["id"])
    ids = [s["id"] for s in plan["steps"]]
    receipt_json = os.path.join(receipt_dir, "receipt.json")
    if start_from is None:
        os.makedirs(receipt_dir, exist_ok=True)
        if os.listdir(receipt_dir):
            raise DrillError("receipt directory is not empty: a record covers one unedited run")
        receipt = {"format": RECEIPT_FORMAT, "design": plan.get("design"), "result": "RUNNING",
                   "started_at": _utc(), "plan_sha256": sha256_file(plan_path), "doc": plan.get("doc"),
                   "doc_sha256": sha256_file(doc_path), "relaybrain_commit": tree_commit(values.get("SOURCE_DIR")),
                   "host": facts(), "steps": [], "replacements": []}
        todo = plan["steps"]
    else:
        if start_from not in ids:
            raise DrillError("--from %s is not a step of the plan" % start_from)
        with open(receipt_json, encoding="utf-8") as handle:
            receipt = json.load(handle)
        if receipt.get("plan_sha256") != sha256_file(plan_path) or receipt.get("doc_sha256") != sha256_file(doc_path):
            raise DrillError("the plan or the doc changed since this run started: start again on a fresh host")
        done = [s["id"] for s in receipt["steps"] if s["result"] == "done"]
        if done != ids[:ids.index(start_from)]:
            raise DrillError("--from %s does not follow the last completed step" % start_from)
        receipt["steps"] = [s for s in receipt["steps"] if s["result"] == "done"]
        receipt.pop("finding", None)
        todo = plan["steps"][ids.index(start_from):]
    receipt["result"] = "RUNNING"
    for step in todo:
        number = ids.index(step["id"]) + 1
        entry = {"id": step["id"], "title": step["title"], "kind": step["kind"], "source": step["source"],
                 "started_at": _utc()}
        if step["kind"] == "manual":
            outcome, finding = manual_answer(step, answers or {}, ask)
            entry["result"] = outcome
            if finding:
                entry["finding"] = finding
        else:
            command, used = render(step, values)
            log_name = "%02d-%s.log" % (number, step["id"])
            rc, seconds = run_command(command, os.path.join(receipt_dir, log_name), stdin=stdin, echo=echo)
            entry.update({"command": command, "exit_status": rc, "seconds": seconds, "log": log_name,
                          "log_sha256": sha256_file(os.path.join(receipt_dir, log_name)),
                          "result": "done" if rc == 0 else "failed"})
            for item in used:
                if item not in receipt["replacements"]:
                    receipt["replacements"].append(item)
        receipt["steps"].append(entry)
        if entry["result"] != "done":
            receipt["result"] = "STOPPED"
            receipt["finding"] = entry.get("finding") or "step %s exited %s" % (step["id"], entry.get("exit_status"))
            break
    else:
        receipt["result"] = "COMPLETE"
    receipt["ended_at"] = _utc()
    receipt["images"] = image_digests()
    write_receipt(receipt_dir, receipt)
    return receipt


def _utc():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def parse_vars(items):
    values = {}
    for item in items or ():
        name, sep, value = item.partition("=")
        if not sep or not value:
            raise DrillError("--var %s: use NAME=value" % item)
        values[name] = value
    return values


def main(argv=None):
    p = argparse.ArgumentParser(prog="clean_install_drill.py", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="command", required=True)
    c = sub.add_parser("check-plan", help="refuse a plan whose commands are not in the doc verbatim")
    c.add_argument("--plan", required=True)
    c.add_argument("--doc", required=True)
    r = sub.add_parser("run", help="run the drill and write the receipt")
    r.add_argument("--plan", required=True)
    r.add_argument("--doc", required=True)
    r.add_argument("--receipt-dir", required=True)
    r.add_argument("--var", action="append", default=[])
    r.add_argument("--answers", help="JSON {step id: 'done' | 'finding: ...'} for manual steps without a terminal")
    r.add_argument("--from", dest="start_from")
    args = p.parse_args(argv)
    try:
        if args.command == "check-plan":
            with open(args.doc, encoding="utf-8") as handle:
                problems = check_plan(load_plan(args.plan), handle.read())
            for problem in problems:
                print(problem)
            print("plan %s quotes %s: %s" % (args.plan, args.doc, "no" if problems else "yes"))
            return 1 if problems else 0
        answers = None
        if args.answers:
            with open(args.answers, encoding="utf-8") as handle:
                answers = json.load(handle)
        ask = input if sys.stdin.isatty() else None
        receipt = run_drill(args.plan, args.doc, args.receipt_dir, parse_vars(args.var), answers=answers,
                            start_from=args.start_from, ask=ask)
    except (DrillError, OSError, ValueError) as exc:
        print("refused: %s" % exc, file=sys.stderr)
        return 2
    print("drill %s; receipt in %s" % (receipt["result"], shlex.quote(args.receipt_dir)))
    return 0 if receipt["result"] == "COMPLETE" else 1


if __name__ == "__main__":
    sys.exit(main())
