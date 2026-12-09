#!/usr/bin/env python3
"""RB-11 Governor v0 preflight additions (D-11) + DD-2 streaming document propose and status read (§3.4, §9.3).
Read-only: it starts, changes and prints nothing secret.

Checks a deployment tree for the Governor, in the deployment preflight's verdict style
(PASS / PENDING / FAIL; exit 1 on any FAIL; --strict turns PENDING into FAIL for the go-live run):

  1. config.json: a `governor` block with only known keys; credential_file is the mounted target and differs
     from kf.credential_file (N6: two credentials); TTL <= 540; open_total <= 49; exactly one kf driver;
     `shared_notes` (RB-11 A1, E258) absent (nobody writes the shared area: fail closed) or exactly
     {"accounts": [1-64 distinct lowercase UUIDs]} (the count is printed, never an id).
  2. compose (rendered: `docker compose ... config --format json`): the source service binds the governor
     credential ALONE, read-only, create_host_path false, from the expected host file; no other service does.
  3. the governor credential file on the host: regular, owned by the source uid (default 1002), mode 0400;
     absent = PENDING until it is minted (DEV: the disposable broker's; PROD: owner hand H-G1).
  4. the gateway config (census C5 + DD-2 §3.4, §9.3): six POST-only `location =` blocks (two read, three write
     with `client_max_body_size 1m;` (NM D-2), the document status read) plus the PUT-only streaming `/knowledge/write/document/propose` location (`client_max_body_size 16m;`,
     `proxy_request_buffering off;`), each proxied to the same source path, the catch-all 404, the server-level
     64k body cap, and with --allow the server-level `allow <addr>; deny all;` before the first location.

Usage: python3 -I preflight_governor.py --config C --compose-json J --nginx N --credential HOSTFILE
                                        [--uid 1002] [--allow ADDR] [--strict]
"""
import argparse, json, os, re, stat, sys

TARGET = "/run/relaybrain-kf-governor/credential"
KNOWN = {"credential_file", "proposal_ttl_seconds", "kf_timeout_seconds", "request_deadline_seconds",
         "open_per_account", "open_total", "daily_commits_per_account", "shared_notes"}
ACCOUNT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
POST_LOCATIONS = ["/knowledge/search", "/knowledge/get", "/knowledge/documents/resolve", "/knowledge/write/propose", "/knowledge/write/preview",
                  "/knowledge/write/commit", "/knowledge/document/status"]
DOC_PROPOSE_LOCATION = "/knowledge/write/document/propose"
MEDIA_PROPOSE_LOCATION = "/knowledge/write/media/propose"
# NM D-2 (E499 (2)): the three POST write locations raise the body cap to 1m for 256 KiB note bodies; the read pair
# and the document status read keep the server-level 64k.
WRITE_1M_LOCATIONS = ("/knowledge/write/propose", "/knowledge/write/preview", "/knowledge/write/commit")
LOCATIONS = [*POST_LOCATIONS, DOC_PROPOSE_LOCATION, MEDIA_PROPOSE_LOCATION]


class Report:
    def __init__(self, strict):
        self.strict, self.lines, self.failed = strict, [], False

    def ok(self, cond, name, detail=""):
        self.lines.append(("PASS" if cond else "FAIL", name, detail))
        self.failed |= not cond

    def pend(self, name, detail):
        self.lines.append(("FAIL" if self.strict else "PENDING", name, detail))
        self.failed |= self.strict


def check_config(rep, config):
    gov = config.get("governor")
    rep.ok(isinstance(gov, dict), "config: governor block present")
    if not isinstance(gov, dict):
        return
    rep.ok(set(gov) <= KNOWN, "config: governor keys are known", ",".join(sorted(set(gov) - KNOWN)))
    rep.ok(gov.get("credential_file") == TARGET, "config: governor.credential_file is the mounted target " + TARGET)
    rep.ok(gov.get("credential_file") != (config.get("kf") or {}).get("credential_file"),
           "config: the governor credential is not the kf read credential (N6)")
    rep.ok(isinstance(gov.get("proposal_ttl_seconds", 540), int) and gov.get("proposal_ttl_seconds", 540) <= 540,
           "config: proposal TTL <= 540 s (below the broker's 600 s)")
    rep.ok(gov.get("open_total", 40) <= 49, "config: open_total <= 49 (below the broker preview cap 50)")
    shared = gov.get("shared_notes")
    if shared is None:
        rep.ok(True, "config: governor.shared_notes absent: no account writes the shared area (fail closed)")
    else:
        accounts = shared.get("accounts") if isinstance(shared, dict) and set(shared) == {"accounts"} else None
        ok = (isinstance(accounts, list) and 1 <= len(accounts) <= 64 and len(set(map(str, accounts))) == len(accounts)
              and all(isinstance(a, str) and ACCOUNT_ID.fullmatch(a) for a in accounts))
        rep.ok(ok, "config: governor.shared_notes is {accounts: 1-64 distinct lowercase UUIDs}",
               "%d account(s)" % len(accounts) if ok else "invalid shape")
    kf = [d for d in config.get("drivers", []) if isinstance(d, dict) and d.get("type") == "kf"]
    rep.ok(len(kf) == 1 and isinstance(config.get("kf"), dict) and config["kf"].get("broker_url"),
           "config: exactly one kf driver and a kf block with broker_url (the governor inherits it)")


def check_compose(rep, compose, credential):
    services = compose.get("services", {})
    binds = {name: [v for v in s.get("volumes", []) if v.get("type") == "bind" and v.get("target") == TARGET]
             for name, s in services.items()}
    src = binds.get("source", [])
    rep.ok(len(src) == 1 and src[0].get("source") == credential and src[0].get("read_only") is True
           and (src[0].get("bind") or {}).get("create_host_path") is False,
           "compose: source binds the governor credential alone, read-only, create_host_path false",
           json.dumps(src)[:200])
    others = [n for n, v in binds.items() if n != "source" and v]
    leak = [n for n, s in services.items() if n != "source"
            for v in s.get("volumes", []) if v.get("source") == credential]
    rep.ok(not others and not leak, "compose: no other service mounts the governor credential", ",".join(others + leak))


def check_credential(rep, path, uid):
    if not os.path.lexists(path):
        rep.pend("governor credential absent", "expected until it is minted (DEV: disposable broker; PROD: H-G1)")
        return
    st = os.lstat(path)
    rep.ok(stat.S_ISREG(st.st_mode) and st.st_uid == uid and stat.S_IMODE(st.st_mode) == 0o400,
           "governor credential installed: regular, uid %d, 0400" % uid, "size=%d" % st.st_size)


def check_nginx(rep, text, allow):
    # comments never count: a commented-out location or catch-all is not configuration
    text = "\n".join(line for line in text.splitlines() if not line.strip().startswith("#")) + "\n"
    blocks = re.findall(r"location = (\S+) \{(.*?)\n    \}", text, re.S)
    rep.ok(sorted(p for p, _ in blocks) == sorted(LOCATIONS) and len(re.findall(r"location = ", text)) == len(LOCATIONS),
           "nginx (C5): exact `location =` blocks (two read, three POST write, one POST document status, "
           "one PUT streaming document propose)",
           ",".join(p for p, _ in blocks))
    for path, body in blocks:
        if path == DOC_PROPOSE_LOCATION:
            rep.ok("limit_except PUT { deny all; }" in body
                   and "client_max_body_size 16m;" in body
                   and "proxy_request_buffering off;" in body
                   and ("proxy_pass http://source:8765%s;" % path) in body,
                   "nginx: %s is PUT-only, 16m unbuffered, and proxied to the same source path" % path)
        elif path == MEDIA_PROPOSE_LOCATION:
            rep.ok("limit_except PUT { deny all; }" in body
                   and "client_max_body_size 256m;" in body
                   and "proxy_request_buffering off;" in body
                   and ("proxy_pass http://source:8765%s;" % path) in body,
                   "nginx: %s is PUT-only, 256m unbuffered, and proxied to the same source path" % path)
        else:
            caps = re.findall(r"client_max_body_size [^;]*;", body)
            rep.ok("limit_except POST { deny all; }" in body
                   and caps == (["client_max_body_size 1m;"] if path in WRITE_1M_LOCATIONS else [])
                   and ("proxy_pass http://source:8765%s;" % path) in body,
                   "nginx: %s is POST-only and proxied to the same source path" % path)
    rep.ok("location / { return 404; }" in text, "nginx: catch-all 404 retained")
    rep.ok("client_max_body_size 64k;" in text, "nginx: 64k body cap")
    if allow:
        head = text.split("location", 1)[0]
        rep.ok(("allow %s;" % allow) in head and "deny all;" in head, "nginx: server-level allow %s + deny all" % allow)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--compose-json", required=True)
    ap.add_argument("--nginx", required=True)
    ap.add_argument("--credential", required=True, help="host path of the governor credential file")
    ap.add_argument("--uid", type=int, default=1002)
    ap.add_argument("--allow")
    ap.add_argument("--strict", action="store_true")
    a = ap.parse_args(argv)
    rep = Report(a.strict)
    with open(a.config) as f:
        check_config(rep, json.load(f))
    with open(a.compose_json) as f:
        check_compose(rep, json.load(f), a.credential)
    check_credential(rep, a.credential, a.uid)
    with open(a.nginx) as f:
        check_nginx(rep, f.read(), a.allow)
    for verdict, name, detail in rep.lines:
        print(f"{verdict:8} {name}" + (f"  [{detail}]" if detail else ""))
    return 1 if rep.failed else 0


if __name__ == "__main__":
    sys.exit(main())
