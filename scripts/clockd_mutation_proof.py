#!/usr/bin/env python3
"""Mutation proof for the Solo-Compose clock evidence (D1-a): relaybrain-clockd, its protocol, the API's evidence
client, the daemon selection, the paired supervisor and the configuration and entrypoint branches.

    python scripts/clockd_mutation_proof.py            # every mutant against the unit suites
    python scripts/clockd_mutation_proof.py --live     # the mutants whose proof is the rootful drill, against it
                                                       # (root on a disposable rootful Docker host; the
                                                       # RB_TEST_CLOCKD_* environment of tests/test_clockd_rootful_live.py)

The control runs every named suite unmutated and must be green with nothing skipped (with --live: the live
scenarios the live mutants name; the drill needs only the standard library, so --live runs no unit suite). Each mutant then changes one guard (exact text that must occur once), the suites
of its expected tests run, every expected test must be FAIL or ERROR, and the file is restored byte for byte
(sha256 checked, in a finally block) before the next mutant. Exit 0 only when the control is green, every mutant is
red on each expected test and every file is back to its original bytes.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "relaybrain"
PG = SRC / "foundation" / "postgres"
CLIENT = PG / "clockd_client.py"
PROTOCOL = PG / "clockd_protocol.py"
COLLECTOR = PG / "clock_collector.py"
DOMAIN = PG / "clock_domain.py"
SUPERVISION = PG / "supervision.py"
CONFIG = PG / "deployment_config.py"
SERVER = SRC / "clockd.py"
SERVICE = SRC / "runtime_pg_service.py"

A = "test_clockd_client.AcceptedPair."
CA = "test_clockd_client.ConditionA."
CB = "test_clockd_client.ConditionB."
OD = "test_clockd_client.OwnDomain."
CC = "test_clockd_client.ConditionC."
CD = "test_clockd_client.ConditionD."
CE = "test_clockd_client.ConditionE."
H = "test_clockd_client.HostPart."
F = "test_clockd_client.Framing."
R = "test_clockd_client.Resolve."
DR = "test_clockd.Resolve."
DA = "test_clockd.Account."
DS = "test_clockd.Server."
DB = "test_clockd.Bind."
OS = "test_clockd.OwnDomainServer."
PD = "test_clockd.PeerDomain."
SEL = "test_clock_daemons.Selection."
CH = "test_clock_daemons.Chrony."
CO = "test_clock_daemons.CollectorDaemon."
DG = "test_clock_daemons.DockerGet."
PS = "test_clockd_profile.PairedSupervisor."
PC = "test_clockd_profile.ClockdConfig."
PV = "test_clockd_profile.ClockdService."
L = "test_clockd_rootful_live.ClockdRootful."

# (id, file, ((exact old text (must occur once), new text), ...), guard removed, unit tests that must go red,
#  live tests that must go red under --live)
MUTANTS = (
    # the API client: the five acceptance conditions of a pair
    ("A1", CLIENT, (("            require(p.peer_uid(connection) == self.uid)\n", "            pass\n"),),
     "(a) no SO_PEERCRED check: any server's answer is accepted",
     {CA + "test_a_server_of_another_uid_is_refused_before_any_message",
      CA + "test_a_sample_from_a_server_of_another_uid_is_refused"},
     {L + "test_b_a_socket_served_by_another_uid_is_refused_by_so_peercred"}),
    ("B1", CLIENT, (('            require(begin["boot_id"] == self.boot)\n', ""),),
     "(b) clockd's boot id is not compared", {CB + "test_another_boot_id_is_refused"}, set()),
    ("B4", CLIENT, (("        require(Path(self.boot_id_file).read_text().strip() == self.boot)\n", ""),),
     "(b) this process's own boot id is not re-read on every sample",
     {CB + "test_this_process_must_still_be_on_the_same_boot_on_every_sample"}, set()),
    ("B5", CLIENT, (('            require(begin["domain"] == "host" and begin["peer_domain"] == "host")\n', ""),),
     "(b) clockd's own and peer domain results in begin are not required",
     {CB + "test_clockd_must_report_its_own_and_the_peer_s_domain_as_the_host_s"}, set()),
    # (b) as amended by A1: each end proves its own domain (links equal, offsets exactly zero), per sample
    ("T1", CLIENT, (("        self.namespace, _ = read_domain(proc_self)\n",
                     '        self.namespace = os.readlink(proc_self + "/ns/time"); require(self.namespace == os.readlink(proc_self + "/ns/time_for_children"))\n'),
                    ("        own, _ = read_domain(self.proc_self)\n",
                     '        own = os.readlink(self.proc_self + "/ns/time"); require(own == os.readlink(self.proc_self + "/ns/time_for_children"))\n')),
     "the API skips the offsets check (links only)",
     {OD + "test_a_non_zero_offset_refuses_at_start", OD + "test_a_boottime_only_offset_refuses",
      OD + "test_the_domain_is_re_read_before_every_sample"},
     {L + "test_c_the_clock_domain_check_of_amendment_a1"}),
    ("T2", DOMAIN, (("    if fields != EXPECTED:\n", "    if fields[0] != EXPECTED[0]:\n"),),
     "only the monotonic line is checked", {OD + "test_a_boottime_only_offset_refuses"}, set()),
    ("T3", CLIENT, (("        self.namespace, _ = read_domain(proc_self)\n",
                     '        from .clock_domain import parse_offsets; self.namespace = os.readlink(proc_self + "/ns/time"); parse_offsets(open(proc_self + "/timens_offsets", "rb").read())\n'),),
     "the API drops ns/time == ns/time_for_children (offsets only): the F3 trap",
     {OD + "test_the_trap_zero_offsets_for_children_but_another_own_namespace_refuses"},
     {L + "test_c_the_clock_domain_check_of_amendment_a1"}),
    ("T4", CLIENT, (("        own, _ = read_domain(self.proc_self)\n        require(own == self.namespace)\n",
                     "        own = self.namespace\n"),),
     "the API's self-check runs only at process start, not per sample",
     {OD + "test_the_domain_is_re_read_before_every_sample", OD + "test_the_domain_is_re_read_after_end",
      OD + "test_a_namespace_other_than_the_one_it_started_in_refuses"}, set()),
    ("T4b", CLIENT, (("            # (b) after end: this process is still in the host's domain (a setns during the exchange refuses).\n"
                      "            self._domain()\n", ""),),
     "the API's re-check after end is dropped", {OD + "test_the_domain_is_re_read_after_end"}, set()),
    ("C1", CLIENT, (('            require(sent <= first["captured_ns"] <= now)\n', ""),),
     "(c) begin's inspection may predate the sample",
     {CC + "test_an_inspection_captured_before_the_sample_began_is_refused"}, set()),
    ("C2", CLIENT, (('            require(after <= second["captured_ns"] <= time.monotonic_ns())\n', ""),),
     "(c) end's inspection may predate the end of the SQL receipt",
     {CC + "test_an_end_inspection_captured_before_the_receipt_ended_is_refused"}, set()),
    ("C3", CLIENT, (("            require(p.identity_of(second) == p.identity_of(first))\n", ""),),
     "(c) the two inspections are not compared",
     {CC + "test_any_difference_between_the_two_inspections_is_refused"}, set()),
    ("C4", CLIENT, (('            require(first["id"] == container_id)\n', ""),),
     "(c) the inspection may be of another container",
     {CC + "test_an_inspection_of_another_container_or_network_is_refused"}, set()),
    ("C5", CLIENT, (("            require([pair for pair in first[\"networks\"] if pair == [network_id, address]] == [[network_id, address]])\n",
                     ""),),
     "(c) the inspection's network and address are not checked",
     {CC + "test_an_inspection_of_another_container_or_network_is_refused"}, set()),
    ("D1", CLIENT, (("            require(receipt.address == address and receipt.postmaster == postmaster and receipt.port == 5432)\n",
                     ""),),
     "(d) the receipt is not matched", {CD + "test_the_receipt_must_match_address_postmaster_and_port"},
     {L + "test_g_a_restarted_primary_fails_the_pinned_process_and_a_new_one_samples"}),
    ("E1", CLIENT, (("            require(done < expiry)\n", ""),),
     "(e) a pair that completed after its window is accepted",
     {CE + "test_a_host_sample_that_expires_during_the_exchange_is_refused"}, set()),
    ("P1", CLIENT, (("        require(self.primary == (container_id, network_id, address))\n", ""),),
     "a sample for an identity other than the pinned one",
     {A + "test_a_sample_for_another_identity_than_the_pinned_one_is_refused_before_any_connection"}, set()),
    ("P2", CLIENT, (("        if self.primary is not None:\n            return self.primary\n", ""),),
     "identity re-resolved on every warm-up call (not once per process)",
     {A + "test_the_primary_is_resolved_once_per_process"}, set()),
    ("P3", CLIENT, (("                if refused.reason in IDENTITY_VERDICTS:\n", "                if False:\n"),),
     "an identity verdict (several, outside, account) is taken as a not-yet",
     {R + "test_identity_verdicts_end_the_warm_up"},
     {L + "test_e_two_labelled_containers_are_refused"}),
    ("P4", CLIENT, (("        if address != self.address:\n", "        if False:\n"),),
     "a resolved address other than database.hostaddr is pinned",
     {R + "test_a_resolved_address_other_than_the_configured_hostaddr_is_a_verdict"}, set()),
    ("H1", CLIENT, (('        previous = None if part["previous"] is None else check_sample(part["previous"])\n',
                     "        previous = None\n"),),
     "the host baseline is dropped: never synchronized, never checked for steps",
     {A + "test_a_sample_yields_the_host_and_the_primary_of_one_exchange",
      H + "test_an_inconsistent_previous_sample_is_refused"}, set()),
    ("H2", CLIENT, (('        require(data["m1"] <= now)\n', ""),),
     "a host sample from this domain's future is accepted",
     {H + "test_a_sample_from_this_domain_s_future_is_refused"}, set()),
    ("H3", CLIENT, (('        require(part["daemon"] in DAEMONS)\n', ""),),
     "a host part from any daemon is accepted", {H + "test_an_unknown_daemon_or_a_malformed_sample_is_refused"},
     set()),
    ("H4", CLIENT, (("                error.clock_host = host\n", "                pass\n"),),
     "a primary-side failure does not carry the valid host (the watchdog would never end the process)",
     {H + "test_an_inspection_failure_after_a_valid_host_carries_the_host",
      CC + "test_any_difference_between_the_two_inspections_is_refused"}, set()),
    # No mutant for `require(not buffer)` after begin: an end answer sent ahead of the request was captured before
    # the SQL receipt, so (c) refuses it on its own (C2); the framing rule is defence in depth.
    # the protocol
    ("W1", PROTOCOL, (("        require(key not in out)\n", "        pass\n"),),
     "duplicate keys are accepted (the last wins)", {F + "test_malformed_answers_are_refused"}, set()),

    ("W2", PROTOCOL, (('        require(set(message) == {"v", "ok", "reason"} and message["reason"] in REASONS)\n', ""),),
     "a refusal with an unknown reason or extra fields is a named refusal",
     {R + "test_an_unknown_refusal_reason_is_a_protocol_error_never_a_named_refusal"}, set()),
    ("W3", PROTOCOL, (('    require(type(message) is dict and type(message.get("v")) is int and message["v"] == VERSION)\n',
                       "    require(type(message) is dict)\n"),),
     "any protocol version is accepted", {F + "test_malformed_answers_are_refused"}, set()),
    ("W4", PROTOCOL, (('                 for key in sorted(INSPECTION_KEYS - {"captured_ns"}))\n',
                       '                 for key in sorted(INSPECTION_KEYS - {"captured_ns", "pid", "starttime"}))\n'),),
     "a changed main process (pid, starttime) between the inspections goes unseen",
     {CC + "test_any_difference_between_the_two_inspections_is_refused"}, set()),
    # clockd: resolve, the account census, the server
    ("S1", SERVER, (("            if p.peer_uid(connection) != self.uid:\n", "            if False:\n"),),
     "clockd answers a peer of any uid", {DS + "test_a_peer_of_another_uid_is_refused"}, set()),
    ("S2", SERVER, (('        if len(listed) > 1:\n            return "several_matches"\n', ""),),
     "two labelled containers: the first is taken", {DR + "test_two_matches_are_refused"},
     {L + "test_e_two_labelled_containers_are_refused"}),
    ("S3", SERVER, (("        if len(attached) != 1 or attached[0][0] != network_id:\n",
                     "        if not attached:\n"),),
     "a labelled container outside (or also outside) the installer's network is taken",
     {DR + "test_a_match_outside_the_installer_network_is_refused"},
     {L + "test_f_a_labelled_container_outside_the_installer_network_is_refused"}),
    ("S4", SERVER, (("        cc.require(labels.get(LABEL_PROJECT) == config.project and labels.get(LABEL_SERVICE) == config.service)\n",
                     ""),),
     "the labels are not re-read on the inspected container",
     {DR + "test_labels_that_changed_between_the_list_and_the_inspection_are_refused"}, set()),
    ("S5", SERVER, (("        if len(networks) != 1:\n", "        if not networks:\n"),),
     "an ambiguous compose network is taken", {DR + "test_the_network_must_resolve_to_exactly_one"}, set()),
    ("S6", SERVER, (("        if entry[6] not in NOLOGIN_SHELLS:\n", "        if False:\n"),),
     "a login account may run clockd", {DA + "test_a_login_shell_is_refused"}, set()),
    ("S7", SERVER, (('        if entry[1] not in ("x", "*", "!", "!!", "") and not entry[1].startswith(("!", "*")):\n',
                     "        if False:\n"),),
     "an account with a password in passwd may run clockd", {DA + "test_a_password_is_refused"}, set()),
    ("S8", SERVER, (("        if len(found) != 1:\n", "        if False:\n"),),
     "a host process of the uid outside any container is accepted",
     {DA + "test_a_host_process_of_the_uid_is_refused",
      DA + "test_only_a_saved_or_filesystem_uid_match_still_counts"},
     {L + "test_d_a_host_process_of_the_uid_makes_resolve_refuse"}),
    ("S9", SERVER, (("        if container_project(found.pop()) is not True:\n", "        if False:\n"),),
     "a process of the uid in a foreign compose project's container is accepted",
     {DA + "test_container_processes_count_only_in_the_allowed_projects"}, set()),
    ("S10", SERVER, (("            if pid not in mine and _ppid(text) in mine:\n", "            if False:\n"),),
     "clockd's own children (the helper) count as foreign processes",
     {DA + "test_a_non_login_account_with_only_clockd_and_its_children_passes"}, set()),
    ("S11", SERVER, (("            return set(int(x) for x in line.split()[1:5])\n",
                      "            return set(int(x) for x in line.split()[1:2])\n"),),
     "only the real uid is matched (a process with the uid as saved or filesystem uid is missed)",
     {DA + "test_only_a_saved_or_filesystem_uid_match_still_counts"}, set()),
    ("S12", SERVER, (("                refused = self.account()\n", "                refused = None\n"),),
     "resolve without the account census", {DS + "test_an_account_refusal_refuses_resolve"},
     {L + "test_d_a_host_process_of_the_uid_makes_resolve_refuse"}),
    ("S13", SERVER, (('        if last is None or time.monotonic_ns() >= last[3]["m0"] + cc.TTL_NS:\n',
                      "        if last is None:\n"),),
     "an expired host sample is served", {DS + "test_a_stale_host_sample_is_not_served"}, set()),
    ("S14", SERVER, (("        if not stat.S_ISDIR(info.st_mode) or info.st_uid != self.uid or stat.S_IMODE(info.st_mode) != 0o755:\n",
                      "        if not stat.S_ISDIR(info.st_mode) or info.st_uid != self.uid:\n"),),
     "a socket directory of any mode", {DB + "test_the_directory_must_be_0755_owned_and_real"}, set()),
    ("S15", SERVER, (("        old = os.umask(0o177)\n", "        old = os.umask(0o022)\n"),),
     "a socket other users could connect to", {DS + "test_the_socket_is_owner_only_in_a_0755_directory"}, set()),
    ("S16", SERVER, (("        if os.geteuid() == 0:\n", "        if False:\n"),),
     "clockd runs as root", {DB + "test_main_refuses_root"}, set()),
    ("S17", SERVER, (('                                "peer_domain": "host", "host": self.host_part(),\n'
                      '                                "inspection": self.inspect(container)}, deadline)\n',
                      '                                "peer_domain": "host", "host": self.host_part(),\n'
                      '                                "inspection": first}, deadline)\n'),
                     ('            p.send(connection, {"v": p.VERSION, "ok": True, "op": "begin", "boot_id": boot, "domain": "host",\n',
                      '            first = self.inspect(container)\n'
                      '            p.send(connection, {"v": p.VERSION, "ok": True, "op": "begin", "boot_id": boot, "domain": "host",\n'),
                     ('            p.send(connection, {"v": p.VERSION, "ok": True, "op": "end", "domain": "host", "peer_domain": "host",\n'
                      '                                "inspection": self.inspect(container)}, deadline)\n',
                      '            p.send(connection, {"v": p.VERSION, "ok": True, "op": "end", "domain": "host", "peer_domain": "host",\n'
                      '                                "inspection": first}, deadline)\n')),
     "end answers begin's inspection again instead of a fresh one",
     {DS + "test_a_client_resolves_and_samples_against_the_real_server"}, set()),
    ("S19", SERVER, (("            cc.require(labels.get(LABEL_PROJECT) == self.config.project\n"
                      "                       and labels.get(LABEL_SERVICE) == self.config.service)\n", ""),),
     "begin inspects any container a client names (a Docker read oracle)",
     {DS + "test_a_container_without_the_installer_labels_is_never_inspected_for_a_client"}, set()),
    ("S18", SERVER, (("            if not self.slots.acquire(blocking=False):\n",
                      "            if not self.slots.acquire(timeout=5):\n"),),
     "no bound on concurrent clients (an accept waits for a free slot)",
     {DS + "test_more_than_max_clients_at_once_are_answered_busy"}, set()),
    # A1-C1 rule 2 on clockd's side, and rule 3: the bound peer read
    ("T5", SERVER, (("        own, _ = read_domain(self.proc_self)\n        cc.require(own == self.namespace)\n",
                     "        own = self.namespace\n"),),
     "clockd skips its own per-answer self-check", {OS + "test_clockd_re_reads_its_own_domain_for_every_answer"}, set()),
    ("T5s", SERVER, (("            self.namespace, _ = read_domain(proc_self)\n",
                      '            self.namespace = os.readlink(proc_self + "/ns/time")\n'),),
     "clockd starts outside the host's domain", {OS + "test_clockd_refuses_to_start_outside_the_host_s_domain"}, set()),
    ("T6", SERVER, (("        why = self.peer_ok(connection, accept_ns)\n", "        why = None\n"),),
     "clockd's peer read is skipped",
     {DS + "test_a_connecting_process_outside_the_host_s_domain_is_refused_by_name",
      OS + "test_clockd_re_reads_its_own_domain_for_every_answer"},
     {L + "test_c_the_clock_domain_check_of_amendment_a1"}),
    ("T3b", SERVER, (("    read_domain(os.path.join(proc_root, str(pid)))\n",
                      '    from .foundation.postgres.clock_domain import parse_offsets; parse_offsets(open(os.path.join(proc_root, str(pid), "timens_offsets"), "rb").read())\n'),),
     "clockd's peer read drops its link equality (offsets only)",
     {PD + "test_the_peer_trap_zero_offsets_for_children_but_another_own_namespace_refuses",
      DS + "test_a_connecting_process_outside_the_host_s_domain_is_refused_by_name"},
     {L + "test_c_the_clock_domain_check_of_amendment_a1"}),
    ("T1b", SERVER, (("    read_domain(os.path.join(proc_root, str(pid)))\n",
                      '    cc.require(os.readlink(os.path.join(proc_root, str(pid), "ns", "time")) == os.readlink(os.path.join(proc_root, str(pid), "ns", "time_for_children")))\n'),),
     "clockd's peer read drops the offsets (links only)",
     {PD + "test_a_peer_with_offsets_refuses",
      DS + "test_a_connecting_process_outside_the_host_s_domain_is_refused_by_name"}, set()),
    ("T7", SERVER, (("    cc.require(starttime(proc_root, pid) == before)\n", ""),),
     "the peer's starttime is not compared after the reads", {PD + "test_a_pid_that_changes_during_the_reads_refuses"},
     set()),
    ("T7b", SERVER, (("    cc.require(before <= accept_ticks(accept_ns, hz))\n", ""),),
     "the peer's starttime is not compared with the accept time",
     {PD + "test_a_peer_started_after_the_accept_is_a_reused_pid_and_refuses",
      PD + "test_the_accept_time_bound_truncates_like_the_kernel"}, set()),
    ("T7r", SERVER, (("    return accept_ns * (hz or CLK_TCK) // 1_000_000_000\n",
                      "    return -(-accept_ns * (hz or CLK_TCK) // 1_000_000_000)\n"),),
     "the accept time is rounded up to ticks (a two-tick window)",
     {PD + "test_the_accept_time_bound_truncates_like_the_kernel"}, set()),
    ("T7p", SERVER, (("        cc.require(pidfd_pid(pidfd, fdinfo) == pid)\n", "        pass\n"),),
     "a pidfd of another process is accepted", {PD + "test_a_pidfd_must_name_the_peer_and_still_be_alive"}, set()),
    ("T7a", SERVER, (("        (alive or signal.pidfd_send_signal)(pidfd, 0)  # ProcessLookupError once the connector has exited\n",
                      "        pass\n"),),
     "the pidfd is not checked alive after the reads", {PD + "test_a_pidfd_must_name_the_peer_and_still_be_alive"}, set()),
    # the offsets parse (F3a)
    ("T8a", DOMAIN, (('    lines = text[:-1].split("\\n")\n', '    lines = text[:-1].split("\\n")[:2]\n'),),
     "an extra line is accepted", {OD + "test_malformed_offsets_refuse"}, set()),
    ("T8b", DOMAIN, (("    if fields != EXPECTED:\n",
                      "    if tuple(f[:2] for f in fields) != tuple(e[:2] for e in EXPECTED):\n"),),
     "non-zero nanoseconds are accepted",
     {OD + "test_a_non_zero_offset_refuses_at_start", OD + "test_a_boottime_only_offset_refuses"}, set()),
    ("T8c", DOMAIN, (('    if len(fields) != 2 or any(len(f) != 3 for f in fields) or (fields[0][0], fields[1][0]) != ("monotonic", "boottime"):\n',
                      "    if len(fields) != 2 or any(len(f) != 3 for f in fields):\n"),
                     ("    if fields != EXPECTED:\n", "    if sorted(fields) != sorted(EXPECTED):\n")),
     "reordered lines are accepted", {OD + "test_malformed_offsets_refuse"}, set()),
    ("T8d", DOMAIN, (("    fields = tuple(tuple(line.split()) for line in lines)\n",
                      '    fields = tuple(tuple(line.split()) for line in lines) if raw == b"monotonic 0 0\\nboottime 0 0\\n" else ()\n'),),
     "a byte-exact comparison: the kernel's padded zero lines are refused",
     {OD + "test_the_kernel_s_padded_zero_lines_are_accepted"}, set()),
    # the daemon
    ("G1", COLLECTOR, (("    require(len(active)==1)\n", "    require(len(active)>=1)\n"),),
     "two active discipline daemons are accepted", {SEL + "test_two_active_daemons_refuse"}, set()),
    ("G2", COLLECTOR, (('        require(active.get(values["Id"],values["InvocationID"])==values["InvocationID"])\n', ""),),
     "an alias answering another invocation is accepted", {SEL + "test_an_alias_with_another_invocation_refuses"},
     set()),
    ("G3", COLLECTOR, (('        require(values["Id"]==asked or (asked in CHRONY_UNITS and values["Id"] in CHRONY_UNITS))\n', ""),),
     "a block naming another unit is accepted", {SEL + "test_malformed_output_refuses"}, set()),
    ("G4", COLLECTOR, (("                require(chrony_rtcsync(self.chrony_configs));self.rtcsync_checked=invocation\n",
                        "                self.rtcsync_checked=invocation\n"),),
     "chrony without rtcsync is accepted", {CO + "test_chrony_without_rtcsync_refuses"}, set()),
    ("G5", COLLECTOR, (("                require(self.service is None or unit==self.service)\n", ""),),
     "a configured daemon is not enforced", {CO + "test_a_configured_service_must_be_the_active_one"}, set()),
    ("G6", COLLECTOR, (('        words=line.split("#",1)[0].split("!",1)[0].split()\n', "        words=line.split()\n"),),
     "comments are not stripped from chrony directives",
     {CH + "test_rtcsync_directly_through_include_or_confdir"}, set()),
    ("G7", COLLECTOR, (("            require(service_identity()==invocation)\n",
                        "            require(service_identity()[1]==invocation[1])\n"),),
     "a daemon switch with an equal invocation id during the helper goes unseen",
     {CO + "test_a_daemon_switch_during_a_sample_refuses_and_resets"}, set()),
    ("G8", COLLECTOR, (('    require(type(path) is str and path.startswith("/") and len(path)<=2048 and all(33<=ord(ch)<=126 for ch in path))\n',
                        "    require(type(path) is str)\n"),),
     "any text is sent as the Docker request path", {DG + "test_the_request_line_is_the_given_path_on_the_local_socket_only"},
     set()),
    # the paired supervisor
    ("U1", SUPERVISION, (('                    if type(host) is Observation and host.synchronized:state["host_ns"]=time.monotonic_ns()\n', ""),),
     "a valid host next to a failed primary is not counted: a re-created primary never ends the process",
     {PS + "test_a_primary_that_stays_unavailable_next_to_a_valid_host_ends_the_supervisor"},
     set()),  # the live client drives ClockdEvidence, not the supervisor: no live kill (A1-C3)
    ("U2", SUPERVISION, (('                    now=time.monotonic_ns();state["progress_ns"]=now\n'
                          "                    if not host.synchronized:self._invalidate_locked()\n",
                          '                    now=time.monotonic_ns();state["progress_ns"]=now\n'
                          "                    if False:self._invalidate_locked()\n"),),
     "an unsynchronized host leaves the old evidence standing", {PS + "test_any_failure_invalidates_at_once"}, set()),
    ("U3", SUPERVISION, (('                    if type(host) is Observation and host.synchronized:state["host_ns"]=time.monotonic_ns()\n'
                          "                    self._invalidate_locked()\n",
                          '                    if type(host) is Observation and host.synchronized:state["host_ns"]=time.monotonic_ns()\n'),),
     "a failed exchange leaves the old evidence standing", {PS + "test_any_failure_invalidates_at_once"}, set()),
    ("U4", SUPERVISION, (('                            self.monitor.update(host,primary);state["publications"]+=1\n'
                          "            except AssociationPinsRefused as error:\n",
                          '                            self.monitor.update(host,primary);state["publications"]+=1\n'
                          "            except ZeroDivisionError as error:\n"),),
     "changed association pins in paired mode are an ordinary failure", {PS + "test_changed_association_pins_end_it_at_once"},
     set()),
    ("U5", SUPERVISION, (("        if self.paired is not None:\n", "        if False:\n"),),
     "paired mode runs the host loop and local_primary", {PS + "test_one_exchange_publishes_the_pair_and_no_host_loop_runs"},
     set()),
    # the configuration and the entrypoint
    ("K1", CONFIG, (('        clock=_object(d["clock"],"clock",("clockd","bounds"))\n',
                     '        clock=_object(d["clock"],"clock",("clockd","bounds"),("helper","helper_sha256","primary"))\n'),),
     "a clock block mixing both profiles", {PC + "test_the_two_profiles_never_mix_and_the_block_is_strict"}, set()),
    ("K2", CONFIG, (('        clockd_uid=_int(k["uid"],"clock.clockd.uid",1,2**31-1)\n',
                     '        clockd_uid=_int(k["uid"],"clock.clockd.uid",0,2**31-1)\n'),),
     "root as the pinned clockd uid", {PC + "test_the_two_profiles_never_mix_and_the_block_is_strict"}, set()),
    ("V1", SERVICE, (('                extra={"paired":self.collector.sample}\n', "                extra={}\n"),),
     "the clockd profile without the paired exchange",
     {PV + "test_the_primary_is_resolved_through_clockd_and_sampled_in_pairs"}, set()),
    ("V2", SERVICE, (("                association=PrimaryAssociation(*self.collector.primary,stamp)\n",
                      "                association=PrimaryAssociation(\"a\"*64,\"b\"*64,c.database.hostaddr,stamp)\n"),),
     "the primary identity is not the one clockd resolved",
     {PV + "test_the_primary_is_resolved_through_clockd_and_sampled_in_pairs"}, set()),
)

UNIT_SUITES = ("test_clockd_client", "test_clockd", "test_clock_daemons", "test_clockd_profile")
RESULT_LINE = re.compile(r"^(test_\w+) \(([\w.]+)\)\S* \.\.\. (ok|FAIL|ERROR|skipped.*)$", re.M)
STARTED_LINE = re.compile(r"^(test_\w+) \(([\w.]+)\)\S* \.\.\. ", re.M)
SUMMARY_LINE = re.compile(r"^(FAIL|ERROR): (test_\w+) \(([\w.]+)\)", re.M)


def run_tests(names, timeout=900):
    # A fresh bytecode cache for every run: a mutant of the same size restored within the same second leaves a .pyc
    # that still validates (mtime in whole seconds plus size), and every later run would test the mutant.
    import tempfile
    cache = tempfile.mkdtemp(prefix="clockd-proof-pyc-")
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONPYCACHEPREFIX=cache)
    try:
        proc = subprocess.run([sys.executable, "-m", "unittest", "-v", *names], cwd=ROOT / "tests", env=env,
                              capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    finally:
        import shutil
        shutil.rmtree(cache, ignore_errors=True)
    outcomes = {}
    # A test's verbose line can be split by stderr lines the code under test writes (clockd logs a refusal), so a
    # started test counts as ok unless unittest's summary names it FAIL or ERROR (or its own line says skipped).
    for name, where in STARTED_LINE.findall(proc.stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = "ok"
    for name, where, status in RESULT_LINE.findall(proc.stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status.split()[0]
    for status, name, where in SUMMARY_LINE.findall(proc.stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status
    return proc.returncode, outcomes, proc.stderr


def main():
    live = "--live" in sys.argv[1:]
    if live and os.environ.get("RB_TEST_CLOCKD_ROOTFUL") != "1":
        print("--live needs RB_TEST_CLOCKD_ROOTFUL=1 on the rootful test host: refusing (the drill would skip)")
        return 2
    report = {"live": live, "control": None, "mutants": []}
    mutants = [m for m in MUTANTS if m[5]] if live else list(MUTANTS)
    if live:
        expected = set().union(*(m[5] for m in mutants))
        code, outcomes, log = run_tests(sorted(expected), timeout=3600)
    else:
        expected = set().union(*(m[4] for m in mutants))
        code, outcomes, log = run_tests(UNIT_SUITES)
    ran = dict(outcomes)
    control_ok = code == 0 and bool(ran) and set(ran.values()) == {"ok"} and expected <= set(ran)
    report["control"] = {"exit": code, "tests": len(ran), "missing": sorted(expected - set(ran))}
    if not control_ok:
        print(log[-6000:])
        print(json.dumps(report, indent=1))
        print("CONTROL NOT GREEN (or a named test is missing or skipped): refusing to run mutants")
        return 1
    passed = True
    originals = {}
    for mid, target, pairs, guard, unit, live_expected in mutants:
        original = originals.setdefault(target, target.read_bytes())
        before = hashlib.sha256(original).hexdigest()
        text = original.decode("utf-8")
        if any(text.count(a) != 1 for a, _ in pairs):
            report["mutants"].append({"id": mid, "error": "anchor not found exactly once"})
            passed = False
            continue
        for a, b in pairs:
            text = text.replace(a, b)
        names = sorted(live_expected if live else unit)
        try:
            target.write_bytes(text.encode("utf-8"))
            compiled = subprocess.run([sys.executable, "-c", "import ast,sys; ast.parse(open(sys.argv[1]).read())",
                                       str(target)], capture_output=True)
            code, outcomes, log = run_tests(names, timeout=3600 if live else 900)
        finally:
            target.write_bytes(original)
        restored = hashlib.sha256(target.read_bytes()).hexdigest() == before
        missing = sorted(t for t in names if outcomes.get(t) not in ("FAIL", "ERROR"))
        ok = compiled.returncode == 0 and code != 0 and not missing and restored
        passed &= ok
        report["mutants"].append({"id": mid, "file": str(target.relative_to(ROOT)), "guard": guard,
                                  "compiles": compiled.returncode == 0, "red": len(names) - len(missing),
                                  "named": len(names), "expected_red_missing": missing,
                                  "restored_sha256": before[:12] if restored else "MISMATCH",
                                  "verdict": "red" if ok else "NOT RED"})
    print(json.dumps(report, indent=1))
    red = sum(1 for m in report["mutants"] if m.get("verdict") == "red")
    print("MUTANTS %d, RED %d" % (len(mutants), red))
    print("MUTATION PROOF " + ("PASSED" if passed else "FAILED"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
