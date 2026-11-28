#!/usr/bin/env python3
"""Mutation proof for slice D1-b (D1 §3.6): the entrypoint wrapper, readiness with reason codes, the lifecycle
singleton's connection exit and the reboot drill's evaluation.

    python scripts/container_mutation_proof.py [--live] [MUTANT_ID ...]

The control runs the unit suites unmutated (tests/test_container_entrypoint.py, tests/test_readiness_reasons.py,
tests/test_lifecycle_connection_exit.py, tests/test_reboot_drill.py, tests/test_postgres_readiness.py,
tests/test_pg_lifecycle_singleton.py, tests/test_pg_service.py); every test must pass. Each mutant then removes ONE
guard, the same suites run once, every expected test must be FAIL or ERROR, the `alone` test must also be red when
ONLY it runs, and the file is restored byte for byte (sha256 checked, in a finally block) before the next mutant.
With --live the control and the mutants also run the live suites named for them: tests/test_container_images_live.py
(needs RB_TEST_CONTAINER_API_IMAGE and RB_TEST_CONTAINER_LIFECYCLE_IMAGE: images built from the MUTATED tree are not
rebuilt, so a live expectation applies only to a mutant of a file the live test runs from the mounted tree or from
the host; those are marked) and tests/test_readiness_reasons_live.py (needs RB_TEST_PG_DSN). Exit 0 only when the
control is green, every mutant is red on its expected tests (and alone where named) and every file is back to its
original bytes.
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
WRAPPER = SRC / "container.py"
READINESS = SRC / "foundation" / "postgres" / "readiness.py"
RUNTIME = SRC / "runtime_pg.py"
SERVICE = SRC / "runtime_pg_service.py"
LIFECYCLE = SRC / "runtime_pg_lifecycle.py"
DRILL = ROOT / "scripts" / "reboot_drill.py"
UNIT = ("test_container_entrypoint.py", "test_readiness_reasons.py", "test_lifecycle_connection_exit.py",
        "test_reboot_drill.py", "test_postgres_readiness.py", "test_pg_lifecycle_singleton.py", "test_pg_service.py",
        "test_a2_boot_checkpoint.py")
LIVE = ("test_readiness_reasons_live.py", "test_a2_boot_live.py")
C = "test_container_entrypoint."
R = "test_readiness_reasons."
L = "test_lifecycle_connection_exit."
D = "test_reboot_drill."
RL = "test_readiness_reasons_live.ReadinessReasonsLive."
A = "test_a2_boot_checkpoint."
AL = "test_a2_boot_live.A2BootLive."

# (id, file, ((exact old text (must occur once), new text), ...), guard removed, tests that must go red, test that
#  must go red when it runs alone or None, live tests that must go red with --live)
MUTANTS = (
    ("W1", WRAPPER, (("    if code == EXIT_REFUSED:\n        return (\"park\", None)\n", ""),),
     "exit 3 is not parked: the container exits and on-failure restarts it",
     {C + "Decide.test_exit_codes_without_a_stop", C + "Running.test_exit_3_parks_livez_needs_operator_and_a_stop_ends_it"},
     C + "Running.test_exit_3_parks_livez_needs_operator_and_a_stop_ends_it", set()),
    ("W2", WRAPPER, (("        return (\"exit\", code if code != 0 else 128 + stop_signal)\n",
                      "        return (\"exit\", code)\n"),),
     "a stop that the program answers with 0 exits 0 (on-failure would not restart it after a host restart)",
     {C + "Decide.test_a_stop_is_never_parked_and_never_exits_0",
      C + "Running.test_a_stop_is_forwarded_and_a_clean_exit_after_it_is_not_0"},
     C + "Running.test_a_stop_is_forwarded_and_a_clean_exit_after_it_is_not_0", set()),
    ("W3", WRAPPER, (("    if stop_signal is not None:\n        return (\"exit\", code if code != 0 else 128 + stop_signal)\n", ""),),
     "a stop is parked when the program exits 3 after it, and exits 0 when the program does",
     {C + "Decide.test_a_stop_is_never_parked_and_never_exits_0"}, C + "Decide.test_a_stop_is_never_parked_and_never_exits_0",
     set()),
    ("W4", WRAPPER, (("                    os.kill(self.child, signo)\n", "                    pass\n"),),
     "signals are not forwarded to the program",
     {C + "Running.test_a_stop_is_forwarded_and_a_clean_exit_after_it_is_not_0",
      C + "Running.test_a_non_stop_signal_is_forwarded_and_the_program_keeps_its_exit"},
     C + "Running.test_a_non_stop_signal_is_forwarded_and_the_program_keeps_its_exit", set()),
    ("W5", WRAPPER, (("                pid, status = os.waitpid(-1, os.WNOHANG)\n",
                      "                pid, status = os.waitpid(self.child or -1, os.WNOHANG)\n"),),
     "only the program is reaped, not its orphans",
     {C + "Running.test_orphans_of_the_program_are_reaped"}, C + "Running.test_orphans_of_the_program_are_reaped", set()),
    ("W6", WRAPPER, (("        if os.getpid() != 1:\n            subreaper()\n", ""),),
     "the wrapper does not make itself the subreaper when it is not PID 1",
     {C + "Running.test_orphans_of_the_program_are_reaped"}, C + "Running.test_orphans_of_the_program_are_reaped", set()),
    ("W7", WRAPPER, (('LIVEZ_HOST = "127.0.0.1"', 'LIVEZ_HOST = "0.0.0.0"'),),
     "/livez listens on every address",
     {C + "Livez.test_the_listener_is_loopback_only_and_answers_livez_only",
      C + "Livez.test_the_bind_address_is_not_configurable"},
     C + "Livez.test_the_listener_is_loopback_only_and_answers_livez_only", set()),
    ("W8", WRAPPER, (('            return 503, b\'{"live":false,"state":"needs-operator"}\'',
                      '            return 200, b\'{"live":false,"state":"needs-operator"}\''),),
     "a parked container answers /livez 200 (the healthcheck stays healthy)",
     {C + "Livez.test_answers_by_state_and_heartbeat", C + "Running.test_exit_3_parks_livez_needs_operator_and_a_stop_ends_it"},
     C + "Livez.test_answers_by_state_and_heartbeat", set()),
    ("W9", WRAPPER, (("        if age > LOOP_STALL or state not in STATES_LIVE:", "        if state not in STATES_LIVE:"),),
     "a loop that stopped beating still answers live",
     {C + "Livez.test_answers_by_state_and_heartbeat"}, C + "Livez.test_answers_by_state_and_heartbeat", set()),
    ("W10", WRAPPER, (('            if self.path != "/livez":\n', "            if False:\n"),),
     "every path answers the liveness body",
     {C + "Livez.test_the_listener_is_loopback_only_and_answers_livez_only"},
     C + "Livez.test_the_listener_is_loopback_only_and_answers_livez_only", set()),
    ("W11", WRAPPER, (("setsigmask=(), setsigdef=tuple(DEFAULTED))", "setsigdef=tuple(DEFAULTED))"),),
     "the program inherits the wrapper's blocked signals",
     {C + "Running.test_the_program_starts_with_an_empty_mask_and_default_dispositions"},
     C + "Running.test_the_program_starts_with_an_empty_mask_and_default_dispositions", set()),
    ("W12", WRAPPER, (("            if self.boot_wait is not None:\n                signo = self._wait_for_clock()",
                       "            if False:\n                signo = self._wait_for_clock()"),),
     "no boot wait: the program starts before clockd answers synchronized",
     {C + "BootWaitLoop.test_run_starts_the_program_only_after_the_boot_wait"},
     C + "BootWaitLoop.test_run_starts_the_program_only_after_the_boot_wait", set()),
    ("W13", WRAPPER, (('        return "synchronized" if host.synchronized is True else "not_synchronized"',
                       '        return "synchronized"'),),
     "an unsynchronized host observation passes the boot wait",
     {C + "ClockdAnswer.test_not_synchronized_without_a_consistent_previous_sample"},
     C + "ClockdAnswer.test_not_synchronized_without_a_consistent_previous_sample", set()),
    ("W14", WRAPPER, (('        if begin["boot_id"] != boot or begin["domain"] != "host" or begin["peer_domain"] != "host":',
                       '        if False:'),),
     "an answer from another boot or clock domain passes the boot wait",
     {C + "ClockdAnswer.test_another_boot_or_domain_is_not_yet"}, C + "ClockdAnswer.test_another_boot_or_domain_is_not_yet",
     set()),
    ("W15", WRAPPER, (('            if answer == "synchronized":\n', "            if answer:\n"),),
     "any boot-wait answer ends the wait",
     {C + "BootWaitLoop.test_waits_until_synchronized"}, C + "BootWaitLoop.test_waits_until_synchronized", set()),
    ("W16", WRAPPER, (("                if signo in STOPPING:\n                    return signo\n", ""),),
     "a stop during the boot wait is ignored",
     {C + "BootWaitLoop.test_a_stop_during_the_wait_ends_it_with_the_signal"},
     C + "BootWaitLoop.test_a_stop_during_the_wait_ends_it_with_the_signal", set()),
    ("W17", WRAPPER, (('VERDICTS = frozenset(("identity", "configuration", "own_domain"))', "VERDICTS = frozenset()"),),
     "a verdict keeps the boot wait waiting for ever",
     {C + "BootWaitLoop.test_a_verdict_ends_the_wait_and_the_program_decides"},
     C + "BootWaitLoop.test_a_verdict_ends_the_wait_and_the_program_decides", set()),
    ("W18", WRAPPER, (('DEFAULTED = frozenset(signal.valid_signals()) - {signal.SIGKILL, signal.SIGSTOP}',
                       'DEFAULTED = frozenset(FORWARDED + (signal.SIGCHLD, signal.SIGPIPE, signal.SIGXFSZ))'),),
     "only the handled signals are reset at spawn: an inherited SIG_IGN on any other signal reaches the program",
     {C + "Running.test_signals_ignored_by_the_wrapper_s_launcher_reach_the_program_at_default"},
     C + "Running.test_signals_ignored_by_the_wrapper_s_launcher_reach_the_program_at_default", set()),
    ("W19", WRAPPER, (('                    self.log("stopped by signal %d during the boot wait" % signo)\n'
                       '                    return 128 + signo\n',
                       '                    self.log("stopped by signal %d during the boot wait" % signo)\n'
                       '                    return 0\n'),),
     "a stop during the boot wait exits 0 (on-failure would not restart it after a host restart)",
     {C + "BootWaitLoop.test_a_stop_during_the_boot_wait_ends_run_with_128_plus_the_signal"},
     C + "BootWaitLoop.test_a_stop_during_the_boot_wait_ends_run_with_128_plus_the_signal", set()),
    # D1 amendment A2 (E611): the start-up wait for a checkpoint issued after the start
    ("A1", READINESS, (('            if self.mark is None:self.mark=(row["checked_at"],row["authority_generation"])\n'
                        '            return "awaiting-checkpoint"\n', '            return "expired"\n'),),
     "an expired checkpoint at start is a verdict again (the pre-A2 park after every reboot)",
     {A + "A2Startup.test_a_a_fresh_checkpoint_issued_after_the_start_is_served_at_once"},
     A + "A2Startup.test_a_a_fresh_checkpoint_issued_after_the_start_is_served_at_once",
     {AL + "test_g_a_start_on_an_expired_checkpoint_waits_and_serves_a_fresh_one"}),
    ("A2", READINESS, (('        if row["authority_generation"]>generation and row["authority_expires_at"]-CHECKPOINT_LIFETIME>since:return None\n'
                        '        return "awaiting-checkpoint"  # unexpired, but not provably issued after the start: stale or pre-start\n',
                        '        return None\n'),),
     "any unexpired checkpoint ends the wait (a stale or pre-start one is served)",
     {A + "A2Startup.test_b_a_pre_start_checkpoint_is_never_served_and_parks_at_the_end_of_the_window",
      A + "A2Startup.test_b_an_unexpired_checkpoint_of_the_same_generation_is_never_served"},
     A + "A2Startup.test_b_a_pre_start_checkpoint_is_never_served_and_parks_at_the_end_of_the_window",
     {AL + "test_i_a_pre_start_checkpoint_is_not_served_and_a_later_one_is"}),
    ("A3", READINESS, ((' and row["authority_expires_at"]-CHECKPOINT_LIFETIME>since:return None', ':return None'),),
     "a newer generation ends the wait even when it was issued before the start",
     {A + "A2Startup.test_b_a_pre_start_checkpoint_is_never_served_and_parks_at_the_end_of_the_window",
      A + "ReadinessUnit.test_start_up_mode_marks_the_first_expired_observation"},
     A + "A2Startup.test_b_a_pre_start_checkpoint_is_never_served_and_parks_at_the_end_of_the_window",
     {AL + "test_i_a_pre_start_checkpoint_is_not_served_and_a_later_one_is"}),
    ("A4", READINESS, (('        if row["authority_generation"]>generation and row', '        if row'),),
     "an unexpired checkpoint of the same generation ends the wait",
     {A + "A2Startup.test_b_an_unexpired_checkpoint_of_the_same_generation_is_never_served"},
     A + "A2Startup.test_b_an_unexpired_checkpoint_of_the_same_generation_is_never_served", set()),
    ("A5", SERVICE, (("                if now-awaiting>=self.checkpoint_window:self._park_expired()\n", "                pass\n"),
                     ("                if time.monotonic()-awaiting>=self.checkpoint_window:self._park_expired()\n",
                      "                pass\n")),
     "no start-up window: a start with no fresh checkpoint waits for ever and never parks",
     {A + "A2Startup.test_c_no_checkpoint_in_the_window_parks_with_exit_3"},
     A + "A2Startup.test_c_no_checkpoint_in_the_window_parks_with_exit_3",
     {AL + "test_h_with_no_fresh_checkpoint_the_start_parks_with_exit_3_after_the_window"}),
    ("A6", SERVICE, (('        raise StartupRefused("lifecycle/readiness prerequisite (expired)")',
                      '        raise StartupNotReady("lifecycle/readiness prerequisite (expired)")'),),
     "the end of the window exits 5 (restarted for ever) instead of parking with exit 3",
     {A + "A2Startup.test_c_no_checkpoint_in_the_window_parks_with_exit_3"},
     A + "A2Startup.test_c_no_checkpoint_in_the_window_parks_with_exit_3",
     {AL + "test_h_with_no_fresh_checkpoint_the_start_parks_with_exit_3_after_the_window"}),
    ("A13", SERVICE, (("            if awaiting is not None:\n                # A2: once the start is awaiting",
                       "            if False:\n                # A2: once the start is awaiting"),),
     "a transient while awaiting gets ready_wait again: a flapping transient turns the park into an exit-5 loop",
     {A + "A2Startup.test_c_a_flapping_transient_neither_resets_the_window_nor_turns_the_park_into_exit_5",
      A + "A2Startup.test_c_a_transient_that_outlasts_ready_wait_while_awaiting_still_parks_at_window_end"},
     A + "A2Startup.test_c_a_flapping_transient_neither_resets_the_window_nor_turns_the_park_into_exit_5", set()),
    ("A14", SERVICE, (("                if awaiting is None:\n                    awaiting=now\n",
                       "                if True:\n                    awaiting=now\n"),),
     "the window restarts at every awaiting-checkpoint answer (counted from the last, not the first)",
     {A + "A2Startup.test_c_a_flapping_transient_neither_resets_the_window_nor_turns_the_park_into_exit_5",
      A + "A2Startup.test_c_no_checkpoint_in_the_window_parks_with_exit_3"},
     A + "A2Startup.test_c_a_flapping_transient_neither_resets_the_window_nor_turns_the_park_into_exit_5", set()),
    ("A15", SERVICE, (("AWAITING_RECHECK_PAUSE=1.0\n", "AWAITING_RECHECK_PAUSE=READY_RECHECK_PAUSE\n"),),
     "no back-off while awaiting: about 3,600 readiness transactions in the 180 s window",
     {A + "A2Startup.test_the_awaiting_re_check_backs_off_to_about_a_second"},
     A + "A2Startup.test_the_awaiting_re_check_backs_off_to_about_a_second", set()),
    ("A16", SERVICE, (('        raise StartupRefused("lifecycle/readiness prerequisite (expired)")',
                       '        raise StartupRefused("lifecycle/readiness prerequisite (expired: no checkpoint in the window)")'),),
     "the refusal no longer ends in (expired): the prod readback and the N3 docs miss it",
     {A + "A2Startup.test_c_no_checkpoint_in_the_window_parks_with_exit_3"},
     A + "A2Startup.test_c_no_checkpoint_in_the_window_parks_with_exit_3",
     {AL + "test_h_with_no_fresh_checkpoint_the_start_parks_with_exit_3_after_the_window"}),
    ("D13", DRILL, (('    if runner(["ip", "-br", "link", "show", BRIDGE]).returncode == 0:\n', "    if False:\n"),),
     "the drill's existing bridge is not refused", {D + "RootfulGuards.test_arm_refuses_a_shared_namespace_in_use"},
     D + "RootfulGuards.test_arm_refuses_a_shared_namespace_in_use", set()),
    ("A7", SERVICE, (("                if end is not None:end()\n", ""),),
     "start-up mode survives serving: a later expiry answers awaiting-checkpoint, not N3's expired",
     {A + "A2Startup.test_d_once_served_an_expiry_answers_expired_as_n3_says"},
     A + "A2Startup.test_d_once_served_an_expiry_answers_expired_as_n3_says",
     {AL + "test_g_a_start_on_an_expired_checkpoint_waits_and_serves_a_fresh_one"}),
    ("A8", SERVICE, (("        if begin is not None:begin()\n", ""),),
     "start-up mode is never turned on",
     {A + "A2Startup.test_a_a_fresh_checkpoint_issued_after_the_start_is_served_at_once"},
     A + "A2Startup.test_a_a_fresh_checkpoint_issued_after_the_start_is_served_at_once", set()),
    ("A9", SERVICE, (("    return min(STARTUP_WINDOW_MAX,max(STARTUP_WINDOW_MIN,STARTUP_WINDOW_FACTOR*float(lifetime_seconds)))",
                      "    return min(STARTUP_WINDOW_MAX,STARTUP_WINDOW_FACTOR*float(lifetime_seconds))"),),
     "no 60 s floor", {A + "Window.test_three_times_the_lifetime_clamped_to_one_and_five_minutes"},
     A + "Window.test_three_times_the_lifetime_clamped_to_one_and_five_minutes", set()),
    ("A10", SERVICE, (("    return min(STARTUP_WINDOW_MAX,max(STARTUP_WINDOW_MIN,STARTUP_WINDOW_FACTOR*float(lifetime_seconds)))",
                       "    return max(STARTUP_WINDOW_MIN,STARTUP_WINDOW_FACTOR*float(lifetime_seconds))"),),
     "no 5 min ceiling", {A + "Window.test_three_times_the_lifetime_clamped_to_one_and_five_minutes"},
     A + "Window.test_three_times_the_lifetime_clamped_to_one_and_five_minutes", set()),
    ("A11", SERVICE, (("STARTUP_WINDOW_FACTOR=3\n", "STARTUP_WINDOW_FACTOR=2\n"),),
     "2 x the lifetime instead of the ruled 3 x",
     {A + "Window.test_three_times_the_lifetime_clamped_to_one_and_five_minutes",
      A + "Window.test_the_service_window_comes_from_the_contract_lifetime"},
     A + "Window.test_three_times_the_lifetime_clamped_to_one_and_five_minutes", set()),
    ("A12", READINESS, (("CHECKPOINT_LIFETIME=datetime.timedelta(seconds=60)", "CHECKPOINT_LIFETIME=datetime.timedelta(seconds=30)"),),
     "the lifetime is not the verifier's bound (a pre-start checkpoint of up to 30 s passes)",
     {A + "Window.test_the_lifetime_is_the_verifier_s_bound", A + "Window.test_the_service_window_comes_from_the_contract_lifetime"},
     A + "Window.test_the_lifetime_is_the_verifier_s_bound", set()),
    # the drill's guards before a root act
    ("D7", DRILL, (("    if not os.path.isabs(args.work):\n", "    if False:\n"),),
     "a relative --work is accepted", {D + "RootfulGuards.test_work_must_be_absolute_and_is_resolved"},
     D + "RootfulGuards.test_work_must_be_absolute_and_is_resolved", set()),
    ("D8", DRILL, (("    args.work = str(Path(args.work).resolve())\n", ""),),
     "--work is not resolved", {D + "RootfulGuards.test_work_must_be_absolute_and_is_resolved"},
     D + "RootfulGuards.test_work_must_be_absolute_and_is_resolved", set()),
    ("D9", DRILL, (('    if runner(["systemctl", "cat", UNIT]).returncode == 0:\n', "    if False:\n"),),
     "a clockd unit systemd knows outside /etc is not refused",
     {D + "RootfulGuards.test_arm_refuses_a_clockd_unit_systemd_knows_anywhere"},
     D + "RootfulGuards.test_arm_refuses_a_clockd_unit_systemd_knows_anywhere", set()),
    ("D10", DRILL, (('    if runner(["ip", "-br", "link", "show", "docker0"]).returncode == 0:\n', "    if False:\n"),),
     "an existing docker0 is not refused", {D + "RootfulGuards.test_arm_refuses_a_shared_namespace_in_use"},
     D + "RootfulGuards.test_arm_refuses_a_shared_namespace_in_use", set()),
    ("D11", DRILL, (('    if any(prefix in line.split(None, 2)[-1] for line in addresses.stdout.splitlines() if line.strip()):\n',
                     "    if False:\n"),),
     "the drill's subnet in use is not refused", {D + "RootfulGuards.test_arm_refuses_a_shared_namespace_in_use"},
     D + "RootfulGuards.test_arm_refuses_a_shared_namespace_in_use", set()),
    ("D12", DRILL, (("        refuse_any_clockd_unit()\n        refuse_shared_namespace()\n", "        refuse_any_clockd_unit()\n"),),
     "arm does not check the shared namespace", {D + "RootfulGuards.test_arm_runs_the_refusals_before_it_writes_anything"},
     D + "RootfulGuards.test_arm_runs_the_refusals_before_it_writes_anything", set()),
    ("R1", READINESS, (('            if self.cas is not None and not cas_usable(self.cas):return Verdict(False,"cas")\n', ""),),
     "the CAS directory is not checked",
     {R + "Reasons.test_cas"}, R + "Reasons.test_cas", {RL + "test_e_a_cas_directory_that_is_gone_is_cas"}),
    ("R2", READINESS, (('        if session!=self.login or current!=self.login:return "role"\n', ""),),
     "the store's login is not compared with the configured one",
     {R + "Reasons.test_roles"}, R + "Reasons.test_roles", {RL + "test_b_another_configured_login_is_role"}),
    ("R3", READINESS, (('        if session!=self.login or current!=self.login:return "role"\n',
                        '        if session!=self.login:return "role"\n'),),
     "current_user is not compared (a SET ROLE passes)",
     {R + "Reasons.test_roles"}, R + "Reasons.test_roles", set()),
    ("R4", READINESS, (('        if version is None or version<VECTOR_MINIMUM:return "vector_extension"\n', ""),),
     "pgvector's version is not checked",
     {R + "Reasons.test_vector_extension"}, R + "Reasons.test_vector_extension", set()),
    ("R5", READINESS, (('    if state in SCHEMA_STATES:return "schema"     # a registered object readiness reads is missing\n', ""),),
     "a missing registered object is the verdict `error`, not `schema`",
     {R + "Reasons.test_schema_and_grant_states"}, R + "Reasons.test_schema_and_grant_states",
     {RL + "test_d_a_database_without_the_registered_schemas_is_schema"}),
    ("R6", READINESS, (('    if state in ROLE_STATES:return "role"         # the login lacks a grant readiness needs\n', ""),),
     "a missing grant is the verdict `error`, not `role`",
     {R + "Reasons.test_schema_and_grant_states"}, R + "Reasons.test_schema_and_grant_states",
     {RL + "test_c_a_missing_grant_is_role"}),
    ("R7", READINESS, (("                if self.login is not None:\n                    cursor.execute(STORE_SQL);store=cursor.fetchone()\n", ""),),
     "the roles and pgvector statement is never read",
     {R + "Reasons.test_ready_reads_the_store_part_in_the_readiness_transaction", R + "Reasons.test_roles"},
     R + "Reasons.test_ready_reads_the_store_part_in_the_readiness_transaction", {RL + "test_a_ready_as_the_configured_login"}),
    ("R8", RUNTIME, (("Readiness(pools,repository,monitor,login=login,cas=cas)", "Readiness(pools,repository,monitor)"),),
     "the packaged builder does not pass the login and the CAS directory",
     {R + "Builder.test_the_packaged_api_passes_its_login_and_cas"}, R + "Builder.test_the_packaged_api_passes_its_login_and_cas",
     set()),
    ("R9", SERVICE, (("monitor=self.monitor,capability_mode=True,login=c.native_user,\n",
                      "monitor=self.monitor,capability_mode=True,\n"),),
     "the API entrypoint does not pass its configured login",
     {R + "Builder.test_the_service_passes_the_configured_native_login"},
     R + "Builder.test_the_service_passes_the_configured_native_login", set()),
    ("L1", LIFECYCLE, (('        if reason_of(error)=="connection":return True\n', ""),),
     "no stop is ever a lost connection (exit 3, parked, as before D1-b)",
     {L + "Classification.test_connection_failures_anywhere_in_the_chain",
      L + "Run.test_a_refused_connection_at_start_is_marked_lost"},
     L + "Run.test_a_refused_connection_at_start_is_marked_lost",
     {RL + "test_f_a_refused_connection_stops_the_singleton_as_connection_lost",
      RL + "test_g_a_session_ended_by_the_server_stops_the_singleton_as_connection_lost"}),
    ("L2", LIFECYCLE, (("        error=error.__cause__ if error.__cause__ is not None else error.__context__;seen+=1\n",
                        "        error=None;seen+=1\n"),),
     "only the outermost error is classified (a wrapped connection loss stays exit 3)",
     {L + "Classification.test_connection_failures_anywhere_in_the_chain",
      L + "Run.test_a_session_ended_by_the_server_is_marked_lost"},
     L + "Run.test_a_session_ended_by_the_server_is_marked_lost",
     {RL + "test_g_a_session_ended_by_the_server_stops_the_singleton_as_connection_lost"}),
    ("L3", LIFECYCLE, (("CAUSE_DEPTH=8 ", "CAUSE_DEPTH=99"),),
     "the cause chain is followed without the bound",
     {L + "Classification.test_the_chain_is_followed_a_bounded_depth"},
     L + "Classification.test_the_chain_is_followed_a_bounded_depth", set()),
    ("L4", LIFECYCLE, (("        if error.connection_lost:\n", "        if False:\n"),),
     "a lost connection still exits 3",
     {L + "Main.test_exit_4_for_a_lost_connection_and_3_otherwise"},
     L + "Main.test_exit_4_for_a_lost_connection_and_3_otherwise", set()),
    ("L5", LIFECYCLE, (("        error=error.__cause__ if error.__cause__ is not None else error.__context__;seen+=1\n    return False\n",
                        "        error=error.__cause__ if error.__cause__ is not None else error.__context__;seen+=1\n    return True\n"),),
     "every stop is taken as a lost connection (a refused lease restarts for ever)",
     {L + "Classification.test_everything_else_stays_a_verdict", L + "Run.test_a_refused_lease_is_not"},
     L + "Run.test_a_refused_lease_is_not",
     {RL + "test_h_a_second_consumer_refused_by_the_lease_is_not_connection_lost"}),
    ("D1", DRILL, (('and b["started_at"] > a["started_at"])', ")"),),
     "the drill counts a container that kept running as restarted",
     {D + "Evaluate.test_each_property_fails_on_its_own"}, D + "Evaluate.test_each_property_fails_on_its_own", set()),
    ("D2", DRILL, (('passed and _ts(passed[-1]) <= api_starts[-1]["realtime_ns"] + 10**6)', "passed)"),),
     "the drill does not check that the boot wait passed before the program started",
     {D + "Evaluate.test_each_property_fails_on_its_own"}, D + "Evaluate.test_each_property_fails_on_its_own", set()),
    ("D4", DRILL, (("    if (work / STATE).is_file():\n        return\n    compose_file", "    return\n    compose_file"),),
     "clean removes any directory it is given",
     {D + "Guards.test_clean_refuses_a_directory_that_is_not_this_drill_s"},
     D + "Guards.test_clean_refuses_a_directory_that_is_not_this_drill_s", set()),
    ("D5", DRILL, (("    if Path(unit_path).exists() or Path(unit_path).is_symlink():\n", "    if False:\n"),),
     "arm replaces an existing clockd unit",
     {D + "Guards.test_arm_refuses_an_existing_clockd_unit"}, D + "Guards.test_arm_refuses_an_existing_clockd_unit", set()),
    ("D6", DRILL, (("def install_clockd(work, uid, gid, helper):\n    refuse_existing_unit()\n",
                    "def install_clockd(work, uid, gid, helper):\n"),),
     "install_clockd does not call the refusal",
     {D + "Guards.test_arm_refuses_an_existing_clockd_unit"}, D + "Guards.test_arm_refuses_an_existing_clockd_unit", set()),
    ("D3", DRILL, (('        result["canary_rule"] = canary.get("running") is False and canary.get("exit_code") == 0\n',
                    '        result["canary_rule"] = True\n'),),
     "the drill does not check the exit-0 canary",
     {D + "Evaluate.test_each_property_fails_on_its_own"}, D + "Evaluate.test_each_property_fails_on_its_own", set()),
)

RESULT_LINE = re.compile(r"^(test_\w+) \(([\w.]+)\)\S* \.\.\. (ok|FAIL|ERROR|skipped.*)$", re.M)
SUMMARY_LINE = re.compile(r"^(FAIL|ERROR): (test_\w+) \(([\w.]+)\)", re.M)


def environment():
    env = dict(os.environ)
    # The checkout's src/ first: the mutants edit it. (CI runs the suite from the installed wheel; this proof runs
    # from the tree it mutates.)
    env["PYTHONPATH"] = str(ROOT / "src")
    # A mutant of the same size written in the same second would otherwise run from a stale cached bytecode file.
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def parse(stderr, outcomes):
    for name, where, status in RESULT_LINE.findall(stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status.split()[0]
    for status, name, where in SUMMARY_LINE.findall(stderr):
        key = where if where.split(".")[-1] == name else f"{where}.{name}"
        outcomes[key] = status


def run_tests(names, timeout=900):
    outcomes = {}
    done = subprocess.run([sys.executable, "-m", "unittest", "-v", *names], cwd=ROOT / "tests", env=environment(),
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    parse(done.stderr, outcomes)
    return outcomes, done.returncode, done.stderr[-3000:]


def modules(live):
    return [m[:-3] for m in UNIT + (LIVE if live else ())]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv):
    live = "--live" in argv
    only = {a for a in argv if not a.startswith("--")}
    unknown = only - {m[0] for m in MUTANTS}
    if unknown:
        print("unknown mutant id(s): %s" % ", ".join(sorted(unknown)))
        return 2
    import shutil  # noqa: PLC0415
    for cache in (ROOT / "src").rglob("__pycache__"):
        shutil.rmtree(cache, ignore_errors=True)
    report = {"control": None, "mutants": [], "restored": True}
    outcomes, code, tail = run_tests(modules(live))
    bad = sorted(k for k, v in outcomes.items() if v not in ("ok", "skipped"))
    skipped = sorted(k for k, v in outcomes.items() if v == "skipped")
    report["control"] = {"tests": len(outcomes), "red": bad, "skipped": len(skipped), "exit": code}
    if bad or code != 0 or not outcomes:
        report["control"]["tail"] = tail
        print(json.dumps(report, indent=1))
        return 1
    if live and any(k.startswith(RL) or k.startswith(AL) for k in skipped):
        report["control"]["error"] = "--live but the live readiness suite skipped (RB_TEST_PG_DSN)"
        print(json.dumps(report, indent=1))
        return 1
    failed = False
    for ident, path, edits, guard, expected, alone, live_expected in MUTANTS:
        if only and ident not in only:
            continue
        original = path.read_bytes()
        digest = hashlib.sha256(original).hexdigest()
        entry = {"id": ident, "file": str(path.relative_to(ROOT)), "guard": guard}
        try:
            text = original.decode("utf-8")
            for old, new in edits:
                if text.count(old) != 1:
                    raise RuntimeError("anchor occurs %d times: %r" % (text.count(old), old[:60]))
                text = text.replace(old, new)
            path.write_bytes(text.encode("utf-8"))
            wanted = set(expected) | (set(live_expected) if live else set())
            outcomes, _, tail = run_tests(sorted({name.split(".")[0] for name in wanted}))
            missing = sorted(t for t in wanted if outcomes.get(t) not in ("FAIL", "ERROR"))
            entry["red"] = sorted(t for t in wanted if t not in missing)
            entry["not_red"] = missing
            if alone is not None:
                alone_outcomes, _, _ = run_tests([alone])
                entry["alone_red"] = alone_outcomes.get(alone) in ("FAIL", "ERROR")
            else:
                entry["alone_red"] = None
            entry["ok"] = not missing and entry["alone_red"] is not False
        except Exception as error:
            entry["ok"] = False
            entry["anchor_error"] = str(error)
        finally:
            path.write_bytes(original)
            if sha(path) != digest:
                report["restored"] = False
        failed = failed or not entry["ok"]
        report["mutants"].append(entry)
    report["summary"] = {"mutants": len(report["mutants"]), "red": sum(1 for m in report["mutants"] if m["ok"]),
                         "live": live, "restored": report["restored"], "subset": sorted(only) if only else None}
    print(json.dumps(report, indent=1))
    return 0 if not failed and report["restored"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
