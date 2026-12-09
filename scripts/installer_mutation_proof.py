#!/usr/bin/env python3
"""Mutation proof for `relaybrain install` (default store N6; the E787 re-review's blockers B1-B10).

    python scripts/installer_mutation_proof.py [--live] [--only NAME-PREFIX[,NAME-PREFIX...]]

The control runs tests/test_installer.py unmutated: every test must pass. Each mutant then removes or weakens ONE
guard in src/relaybrain/installer.py, the suite runs once, every expected test must be FAIL or ERROR, the `alone` test
must also be red when ONLY it runs, and the file is restored byte for byte (sha256 checked, in a finally block)
before the next mutant. With --live (RB_TEST_PG_DSN set: a disposable server), the live control and every mutant
with live expectations also run tests/test_installer_live.py; live-only mutants are skipped (and listed) without it.
Exit 0 only when the control is green, every mutant is red where it must be, and every file is back.
--only runs the control and only the mutants whose name starts with one of the given prefixes (e.g. `--only S1-` for
the stand-alone design's slice S1, `embedder --adopt`).
"""
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "src" / "relaybrain" / "installer.py"
HARNESS = ROOT / "src" / "relaybrain" / "timing_harness.py"
CI = next(p for p in (ROOT / ".github" / "workflows" / "ci.yml", ROOT / ".gitea" / "workflows" / "ci.yml") if p.is_file())
PG_HBA = ROOT / "deployment" / "dev-pg" / "pg_hba.dev-pg.conf"
GOVERNOR = ROOT / "src" / "relaybrain" / "governor.py"
T = "test_installer."
A = "test_installer_adopt."
G = "test_dd2_governor_documents."
# A replacement is (old, new) in the installer, or (file, old, new) in another file; every touched file is restored.

MUTANTS = (
    ("B1-attr", "the daemon probe calls a collector function that does not exist",
     (("return cc.active_daemon(cc.daemon_blocks(raw))", "return cc.active_daemon(cc._systemctl_show(raw))"),),
     {T + "AttributeCensus.test_every_module_attribute_the_installer_calls_exists"}),
    ("B1-account", "the account probe calls a clockd function that does not exist",
     (("return clockd.account_refusal(uid, os.getpid(), container_project)",
       "return clockd.check_passwd_not_login(uid)"),),
     {T + "AttributeCensus.test_every_module_attribute_the_installer_calls_exists"}),
    ("B2-probe", "a missing timedatectl answer counts as synchronized",
     (("        except cc.ClockUnavailable:\n            return False\n        return raw.strip() == b\"yes\"",
       "        except cc.ClockUnavailable:\n            return True\n        return raw.strip() == b\"yes\""),),
     {T + "ClockCheckNeverDefaultsToPassing.test_only_yes_is_synchronized"}),
    ("B2-check", "the host check does not require a synchronized clock",
     (('    _require(probes.synchronized() is True, "the kernel clock is not synchronized (D1 §4 step 1)")\n', ""),),
     {T + "ClockCheckNeverDefaultsToPassing.test_an_unsynchronized_host_is_refused"}),
    ("B2-truthy", "any truthy answer counts as synchronized",
     (("_require(probes.synchronized() is True,", "_require(bool(probes.synchronized()),"),),
     {T + "ClockCheckNeverDefaultsToPassing.test_an_unsynchronized_host_is_refused"}),
    ("B2-chrony", "chrony counts without rtcsync",
     (('        _require(probes.chrony_rtcsync() is True, "chrony is active without rtcsync (D1 §3.2)")\n',
       "        pass\n"),),
     {T + "ClockCheckNeverDefaultsToPassing.test_chrony_counts_only_with_rtcsync"}),
    ("B2-rootless", "rootless Docker is admitted",
     (('    _require(not any(option.startswith("name=rootless") for option in options),', "    _require(True,"),),
     {T + "HostCheck.test_each_named_refusal"}),
    ("B3-provision", "init does not provision the roles or run the migrations",
     (("    verified = ops.provision()\n", "    verified = {}\n"),),
     {T + "InitIssuesTheOperationalSteps.test_solo_compose_init_runs_every_step_in_order",
      T + "InitIssuesTheOperationalSteps.test_the_provisioning_sql_is_the_operator_build_of_the_live_suites"}),
    ("B3-pg", "init does not start PostgreSQL",
     (("    ops.start_pg()\n", ""),),
     {T + "InitIssuesTheOperationalSteps.test_solo_compose_init_runs_every_step_in_order"}),
    ("B3-clockd", "init writes the clockd unit but does not start it",
     (('            "RELAYBRAIN_CLOCKD_CONFIG": str(estate.root / "clockd" / "clockd.json")}))',
       '            "RELAYBRAIN_CLOCKD_CONFIG": str(estate.root / "clockd" / "clockd.json")}), start=False)'),),
     {T + "InitIssuesTheOperationalSteps.test_solo_compose_init_runs_every_step_in_order"}),
    ("B3-unit-active", "a unit that did not stay active is accepted",
     (('            if state != "active":\n', '            if False:\n'),),
     {T + "InitIssuesTheOperationalSteps.test_a_clockd_unit_that_does_not_stay_active_stops_init_with_its_log"}),
    ("B3-account", "clockd is started for a uid the host cannot resolve",
     (('        state["service_account_created"] = ensure_service_account(probes, runner, owner)\n',
       '        state["service_account_created"] = {"group": False, "user": False}\n'),),
     {T + "InitIssuesTheOperationalSteps.test_an_unresolvable_puid_gets_a_nologin_system_account_before_clockd_starts"}),
    ("B8-image-content", "a loaded image that is not the pinned content is accepted",
     (('            _require(ids[key] == digest, "the loaded %s image is not the pinned content %s" % (key, digest))\n', ""),),
     {T + "InitIssuesTheOperationalSteps.test_air_gapped_refuses_a_loaded_image_that_is_not_the_pinned_content"}),
    ("B3-images", "init does not build the RelayBrain images",
     (('            ops.build_images(state["source_dir"])\n', ""),),
     {T + "InitIssuesTheOperationalSteps.test_solo_compose_init_runs_every_step_in_order"}),
    ("B3-order", "two store provisioning files run in the wrong order",
     (('STORE_PROVISIONING = ("provision-store.sql", "provision-erasure.sql",',
       'STORE_PROVISIONING = ("provision-erasure.sql", "provision-store.sql",'),),
     {T + "InitIssuesTheOperationalSteps.test_the_provisioning_sql_is_the_operator_build_of_the_live_suites"}),
    ("B3-wait", "the checkpoint wait ends on an initialized checkpoint even when denied or expired",
     (("            if self.checkpoint_state(deployment_id) == (True, False, True):",
       "            if self.checkpoint_state(deployment_id)[0]:"),),
     {T + "WaitForTheCheckpoint.test_only_an_initialized_undenied_unexpired_checkpoint_ends_the_wait"}),
    ("B3-api-early", "soak-lifecycle starts the API without waiting for the checkpoint",
     (("        ops.wait_checkpoint(state[\"deployment_id\"], sleep=sleep)\n        ops.compose(\"up\", \"--detach\", "
       "\"--no-deps\", API_SERVICE, timeout=600)",
       "        ops.compose(\"up\", \"--detach\", \"--no-deps\", API_SERVICE, timeout=600)"),),
     {T + "LaterSteps.test_soak_lifecycle_starts_lifecycle_waits_then_starts_the_api"}),
    ("B3-lifetime", "soak-lifecycle accepts a minimum lifetime the login is not bound to",
     (("    _require(accepted == state[\"bound_minimum_lifetime\"],", "    _require(True,"),),
     {T + "LaterSteps.test_soak_lifecycle_refuses_a_minimum_lifetime_the_login_is_not_bound_to"}),
    ("B3-secret-stderr", "a password-bearing psql call lets stderr into the refusal",
     (("input_bytes=sql, secret=True, timeout=600)", "input_bytes=sql, timeout=600)"),),
     {T + "InitIssuesTheOperationalSteps.test_no_password_reaches_an_argument_and_password_input_hides_stderr"}),
    ("B4", "verify prints a smoke search result it never obtained",
     (('    output.write(SMOKE_NOT_RUN + "\\n")', '    output.write("Smoke search: 200 OK {}\\n")'),),
     {T + "LaterSteps.test_verify_reports_the_smoke_search_as_not_run"}),
    ("B5-key", "the PostgreSQL server key is not given to the PUID",
     (('    estate.write("postgres/tls/server-key.pem", tls["server_key"], 0o600, owner)',
       '    estate.write("postgres/tls/server-key.pem", tls["server_key"], 0o600)'),),
     {T + "FilesBelongToThePuid.test_every_mounted_or_configured_file_is_given_to_the_puid"}),
    ("B5-config", "the API configuration is not given to the PUID",
     (('"snapshot_file": state["snapshot_file"]}\n    estate.write_json("config/api.json", api, 0o600, owner)',
       '"snapshot_file": state["snapshot_file"]}\n    estate.write_json("config/api.json", api, 0o600)'),),
     {T + "FilesBelongToThePuid.test_every_mounted_or_configured_file_is_given_to_the_puid"}),
    ("B6-zero", "an all-zero container id is accepted as the primary identity",
     (('HEX64.fullmatch(value) and value != "0" * 64, "primary %s" % key)', 'HEX64.fullmatch(value), "primary %s" % key)'),),
     {T + "HostUnitsPrimaryIdentity.test_an_all_zero_or_unspecified_identity_is_refused"}),
    ("B6-cli", "a --primary-* value that differs from the running container is accepted",
     (('            _require(value == observed[key], "--primary-%s does not match the running container"',
       '            _require(True, "--primary-%s does not match the running container"'),),
     {T + "HostUnitsPrimaryIdentity.test_cli_values_must_match_the_running_container"}),
    ("B7", "a documented flag no longer exists in the parser",
     (('    p.add_argument("--clock-probe-sha256", default=None,', '    p.add_argument("--clock-probe-digest", default=None,'),),
     {T + "DocumentedCommandsParse.test_every_documented_command_parses_with_the_real_parser"}),
    ("B8-mandatory", "the helper is accepted without an out-of-band digest",
     (('        _require(type(helper_sha256) is str and HEX64.fullmatch(helper_sha256) is not None,',
       '        _require(True,'),),
     {T + "HelperPinIsOutOfBand.test_the_digest_is_mandatory_even_with_a_bundle_manifest"}),
    ("B8-circular", "the air-gapped manifest's digest is taken as the helper pin",
     (('    profile=args.profile, runner=runner, source=state["source_dir"], files=files)',
       '    profile=args.profile, runner=runner, source=state["source_dir"], files=files) if args.clock_probe_sha256 '
       'or not files else install_helper(estate, helper=None, helper_sha256=hashlib.sha256(read_regular('
       'files["bin/clock_probe"], 4 << 20)).hexdigest(), profile=args.profile, runner=runner, '
       'source=state["source_dir"], files=files)'),),
     {T + "HelperPinIsOutOfBand.test_the_digest_is_mandatory_even_with_a_bundle_manifest"}),
    ("B10-dotdot", "'..' is admitted in a relative path",
     (('    _require(all(part not in ("", ".", "..") for part in parts),', '    _require(all(part not in ("", ".") for part in parts),'),),
     {T + "TraversalAndLinks.test_the_manifest_refuses_traversal_absolute_and_odd_paths",
      T + "TraversalAndLinks.test_writes_never_follow_a_link_or_leave_the_estate"}),
    ("B10-walk-link", "a symbolic link inside a root is followed",
     (('            _require(not stat.S_ISLNK(info.st_mode), "refused symbolic link at " + str(current))\n', ""),),
     {T + "TraversalAndLinks.test_the_manifest_refuses_symbolic_links",
      T + "TraversalAndLinks.test_writes_never_follow_a_link_or_leave_the_estate"}),
    ("B10-read-link", "a read follows a symbolic link on the way",
     (('    _require(os.path.realpath(norm) == norm, "refused symbolic link on the way to " + path)\n', ""),),
     {T + "TraversalAndLinks.test_reads_refuse_a_link_and_a_path_through_a_link"}),
    ("B10-root-link", "a root reached through a symbolic link is admitted",
     (('    _require(os.path.realpath(norm) == norm, what + " must not pass through a symbolic link: " + path)\n', ""),),
     {T + "TraversalAndLinks.test_an_estate_through_a_link_is_refused"}),
    ("B10-digest", "a manifest digest mismatch is admitted",
     (('        _require(sha256_file(str(target), 8 << 30) == digest, "sha256 mismatch: " + rel)\n', ""),),
     {T + "TraversalAndLinks.test_the_manifest_refuses_a_wrong_digest_and_missing_images"}),
    ("return-cert", "a return bundle naming another certificate is accepted",
     (('    _require(bundle["certificateSha256"] == expected_certificate_sha256,', "    _require(True,"),),
     {T + "Bundles.test_the_return_bundle_rules"}),
    ("return-lifecycle", "a return bundle without the lifecycle key is accepted",
     (('    _require(type(lifecycle) is dict and set(lifecycle) == {"kid", "jwk"},',
       '    lifecycle = lifecycle or {"kid": "l1", "jwk": keys["keys"][0]}\n    _require(True,'),),
     {T + "Bundles.test_the_return_bundle_rules"}),
    ("gateway-paths", "the gateway serves a fourth path",
     (('            + location("/healthz", "GET", "3s")', '            + location("/healthz", "GET", "3s") + location("/mcp", "POST", "9s")'),),
     {T + "Rendering.test_the_gateway_serves_exactly_the_three_paths"}),
    ("source-tree", "a source tree missing a provisioning file is accepted",
     (('        _require(os.path.isfile(root / rel) and not os.path.islink(root / rel),', '        _require(True,'),),
     {T + "Rendering.test_the_source_tree_must_hold_every_deployment_file"}),
    ("purge","purge deletes without the confirmation word",
     (('        _require(type(answer) is str and answer.strip() == "purge", "not confirmed: nothing was deleted")\n', ""),),
     {T + "EmbedderAndUninstall.test_purge_needs_the_confirmation_word"}),
    # ---- round 2 (E814 R1 review blockers N1-N5 and the security fixes)
    ("N1-host-harness", "the Solo-Compose clock soak runs on the host, where clockd refuses it",
     (('    if state["profile"] == "solo-compose":\n        ops = Operations(estate, state, runner)\n',
       '    if state["profile"] == "solo-compose" and service != API_SERVICE:\n        ops = Operations(estate, state, runner)\n'),),
     {T + "LaterSteps.test_soak_clock_runs_in_a_one_off_api_container_with_the_host_daemon_facts"}),
    ("N1-facts-dropped", "the host's daemon facts are not passed to the container harness",
     (('        argv += ["--daemon-unit", unit, "--daemon-max-poll-seconds", str(max_poll)]\n        output.write(',
       '        output.write('),),
     {T + "LaterSteps.test_soak_clock_runs_in_a_one_off_api_container_with_the_host_daemon_facts"}),
    ("N1-daemon-changed", "a discipline daemon other than the one init checked is accepted",
     (('    _require(unit == state["daemon"], "the active discipline daemon', '    _require(True, "the active discipline daemon'),),
     {T + "LaterSteps.test_soak_clock_refuses_a_daemon_other_than_the_one_init_checked"}),
    ("N1-not-accepted", "the step advances although no bounds were accepted",
     (('    _require(type(accepted) is dict and accepted, "the clock bounds were not accepted;',
       '    _require(True, "the clock bounds were not accepted;'),),
     {T + "LaterSteps.test_soak_clock_refuses_when_the_operator_did_not_accept"}),
    ("N1-harness-ignores-facts", "the container harness ignores the facts and reads systemctl it does not have",
     ((HARNESS, "    return given_daemon_detector(args.daemon_unit, args.daemon_max_poll_seconds) if given[0] else None",
       "    return None"),),
     {T + "HarnessClockdPath.test_the_container_harness_takes_the_daemon_facts_from_the_installer_and_never_reads_systemctl"}),
    ("N1-harness-pair", "half of the daemon facts is accepted",
     ((HARNESS, '    _require(given in ((False, False), (True, True)), "--daemon-unit', '    _require(True, "--daemon-unit'),),
     {T + "HarnessClockdPath.test_the_container_harness_takes_the_daemon_facts_from_the_installer_and_never_reads_systemctl"}),
    ("N1-harness-unit", "an unknown discipline daemon is accepted from the installer",
     ((HARNESS, '    _require(unit in cc.DAEMONS, "unsupported discipline daemon: " + str(unit))\n    _require(_is_int(max_poll_seconds)',
       '    _require(_is_int(max_poll_seconds)'),),
     {T + "HarnessClockdPath.test_the_container_harness_takes_the_daemon_facts_from_the_installer_and_never_reads_systemctl"}),
    ("N1-harness-poll", "a non-positive maximum poll interval is accepted from the installer",
     ((HARNESS, '    _require(_is_int(max_poll_seconds) and max_poll_seconds > 0, "max poll interval must be',
       '    _require(_is_int(max_poll_seconds), "max poll interval must be'),),
     {T + "HarnessClockdPath.test_the_container_harness_takes_the_daemon_facts_from_the_installer_and_never_reads_systemctl"}),
    ("N2-answer", "any answer at the docker group prompt counts as acceptance",
     (('    _require(type(answer) is str and answer.strip().lower() in ("y", "yes"),\n             "the operator did not accept the docker group',
       '    _require(True,\n             "the operator did not accept the docker group'),),
     {T + "DockerGroupConsent.test_init_refuses_without_acceptance_and_changes_nothing"}),
    ("N2-no-terminal", "without the flag and without a terminal the grant is assumed",
     (('    _require(input_fn is not None, "the docker group grant needs', '    if input_fn is None:\n        return True\n    _require(True, "the docker group grant needs'),),
     {T + "DockerGroupConsent.test_init_refuses_without_acceptance_and_changes_nothing"}),
    ("N2-unit-guard", "a docker group unit is installed without the recorded acceptance",
     (('        _require(not grants_docker_group(text) or self.state.get("docker_group_accepted") is True,',
       '        _require(True,'),),
     {T + "DockerGroupConsent.test_no_docker_group_unit_is_installed_without_the_recorded_acceptance"}),
    ("N2-units-derived", "no unit is recognised as joining the docker group, so nothing is shown or asked",
     (('    return [name for name in names if grants_docker_group(asset_bytes(source, name))]', '    return []'),),
     {T + "DockerGroupConsent.test_the_units_shown_are_the_templates_that_join_the_docker_group"}),
    ("N2-account-disclosure", "the system account the installer creates is not disclosed",
     (('    if account["user"] or account["group"]:\n        made', '    if False:\n        made'),),
     {T + "DockerGroupConsent.test_the_disclosure_names_the_unit_the_uid_and_the_account_to_be_created"}),
    ("N2-purge-account", "purge leaves the system account the installer created",
     (('        if "user" in accounts:\n', '        if False:\n'),),
     {T + "EmbedderAndUninstall.test_purge_removes_exactly_the_account_init_created"}),
    ("N4-not-printed", "register does not read or print the core network subnet",
     (('    allowed = network_subnets(runner, state["core_network"]) if state["profile"] == "solo-compose" else None',
       '    allowed = None'),),
     {T + "AllowedNetworks.test_register_prints_the_core_network_subnet"}),
    ("N4-public", "a subnet the core can never allow is printed as allowedNetworks",
     (('        _require(parsed.is_private and not (parsed.is_loopback or parsed.is_link_local or parsed.is_unspecified),',
       '        _require(True,'),),
     {T + "AllowedNetworks.test_a_subnet_the_core_could_never_allow_refuses"}),
    ("N5-RV1", "the pinned dial trusts any certificate (the R1 reviewer's own mutant RV1)",
     (("    context.load_verify_locations(cadata=certificate_pem)\n",
       "    context.check_hostname = False\n    context.verify_mode = ssl.CERT_NONE\n"),),
     {T + "PinnedDialRefusesAnotherCertificate.test_another_certificate_with_the_same_name_is_refused_and_gets_no_bearer"}),
    ("N5-hostname", "the pinned dial does not verify the host name",
     (("    context.load_verify_locations(cadata=certificate_pem)\n",
       "    context.load_verify_locations(cadata=certificate_pem)\n    context.check_hostname = False\n"),),
     {T + "PinnedDialRefusesAnotherCertificate.test_the_registered_certificate_under_another_name_is_refused"}),
    ("S-secrets-dir", "the API container mounts the whole secrets directory",
     (('                        *secret_files(API_SECRET_FILES), data_vol, digest_sock_vol,',
       '                        bind(est + "/secrets", est + "/secrets"), data_vol, digest_sock_vol,'),),
     {T + "SecretFilesPerService.test_each_service_mounts_exactly_the_secrets_its_configuration_names"}),
    ("S-migration-run", "the migration run does not get the migration owner's password file",
     (('            out = self.compose("run", "--rm", "--no-deps", *self.secret_volume("migration.pw"), "--entrypoint",',
       '            out = self.compose("run", "--rm", "--no-deps", "--entrypoint",'),),
     {T + "SecretFilesPerService.test_the_migration_password_is_mounted_only_into_its_own_runs"}),
    ("S-nofollow", "mode and owner are set through a descriptor that follows a link",
     (('        return os.open(str(path), flags | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), mode)',
       '        return os.open(str(path), flags | getattr(os, "O_CLOEXEC", 0), mode)'),),
     {T + "OwnershipThroughDescriptors.test_ensure_dir_and_own_refuse_a_link_and_leave_its_target_alone"}),
    ("S-rerun-owner", "a re-run of init leaves an existing secret's owner unset",
     (('            estate.own(rel, 0o600, owner)\n', '            os.chmod(estate.path(rel), 0o600)\n'),),
     {T + "OwnershipThroughDescriptors.test_the_init_re_run_path_owns_existing_secrets_through_a_descriptor"}),
    ("S-weights-excl", "the weights copy writes through an entry that is already there",
     (('            dst = open_nofollow(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)',
       '            dst = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)'),),
     {T + "EmbedderAndUninstall.test_the_weights_copy_never_follows_a_planted_link"}),
    ("N3-static", "CI builds the clock helper without -static",
     ((CI, "-static -o clock-probe/clock_probe-linux-amd64", "-o clock-probe/clock_probe-linux-amd64"),),
     {T + "ClockProbeBuiltInCi.test_ci_builds_the_static_helper_and_publishes_its_digest"}),
    # ---- round 3 (round-2 review blockers X1, X2 under owner ruling E823 Q6 d; the reviewer's uncaught mutants)
    ("X1-init-state", "init runs again over an estate that holds an install state",
     (('    _require(not os.path.lexists(state), "an install already exists here', '    _require(True, "an install already exists here'),),
     {T + "InitRefusesAnExistingInstall.test_a_second_init_over_an_install_is_refused_and_changes_nothing"}),
    ("X1-init-pgdata", "init runs over a data directory that holds a cluster",
     (('        _require(os.path.isdir(pgdata) and not os.listdir(pgdata),', '        _require(True,'),),
     {T + "InitRefusesAnExistingInstall.test_a_data_directory_that_holds_anything_is_refused_before_any_change"}),
    ("X1-init-store", "init provisions a store that already holds RelayBrain schemas",
     (('    ops.require_fresh_store()  # E823', '    pass  # E823'),),
     {T + "InitRefusesAnExistingInstall.test_a_store_that_already_holds_relaybrain_schemas_is_never_provisioned"}),
    ("X1-store-check", "apply-return writes the genesis without the read-only store check",
     (('    ops.require_store_admits(state["deployment_id"], state["chain_id"], manifest_sha256, observed["config_version"],\n'
       '                             observed["lifetime"])\n', ''),),
     {T + "ApplyReturnSavesNothingBeforeEveryCheck.test_a_refusal_at_any_check_saves_nothing",
      T + "ApplyReturnSavesNothingBeforeEveryCheck.test_the_order_is_check_genesis_bind_then_files"},
     {"test_installer_live.StoreRefusesASecondGenesisLive.test_apply_return_of_a_reinit_with_fresh_ids_writes_nothing"}),
    ("X1-check-foreign", "the store check admits another deployment",
     (("        query = (b\"SELECT (SELECT count(*) FROM rb_authority.deployments WHERE id <> :'deployment_id'::uuid)\"",
       "        query = (b\"SELECT (SELECT count(*) FROM rb_authority.deployments WHERE false)\""),
      ("b\" || '|' || (SELECT count(*) FROM rb_access.chain_heads WHERE NOT (deployment_id = \"",
       "b\" || '|' || (SELECT count(*) FROM rb_access.chain_heads WHERE false AND NOT (deployment_id = \""),),
     # The apply-return test stays green under this mutant: the login bindings of the first install still refuse.
     set(), {"test_installer_live.StoreRefusesASecondGenesisLive.test_a_reinit_or_a_changed_genesis_is_refused_and_the_store_is_unchanged"}),
    ("X1-files-first", "apply-return saves the genesis manifest before the checks",
     (("    manifest_sha256 = hashlib.sha256(manifest).hexdigest()\n",
       "    manifest_sha256 = hashlib.sha256(manifest).hexdigest()\n    estate.write(\"genesis-manifest.json\", manifest, 0o644)\n"),),
     {T + "ApplyReturnSavesNothingBeforeEveryCheck.test_a_refusal_at_any_check_saves_nothing"}),
    ("X1-files-before-bind", "apply-return writes the keys, configurations and manifest before bind-logins.sql succeeded",
     (("    ops.bind_logins(state[\"deployment_id\"], state[\"chain_id\"], observed[\"config_version\"], observed[\"lifetime\"])\n    assertion_files = {}\n",
       "    assertion_files = {}\n"),
      ("    estate.write(\"genesis-manifest.json\", manifest, 0o644)\n    state.update(",
       "    estate.write(\"genesis-manifest.json\", manifest, 0o644)\n    ops.bind_logins(state[\"deployment_id\"], state[\"chain_id\"], observed[\"config_version\"], observed[\"lifetime\"])\n    state.update("),),
     {T + "ApplyReturnSavesNothingBeforeEveryCheck.test_a_refusal_at_any_check_saves_nothing"}),
    ("X1-bootstrap-own-ids", "the owner bootstrap looks only at its own ids and skips (the round-2 behaviour)",
     (("            _require(all(tuple(row) == ours for row in deployments),",
       "            deployments = [r for r in deployments if r[0] == args.deployment]\n            _require(True,"),
      ("            _require(all(tuple(row) == (args.deployment, args.chain, args.manifest_sha256) for row in heads),",
       "            heads = [r for r in heads if r[:2] == (args.deployment, args.chain)]\n            _require(True,"),),
     set(), {"test_installer_live.StoreRefusesASecondGenesisLive.test_a_reinit_or_a_changed_genesis_is_refused_and_the_store_is_unchanged"}),
    ("X1-bootstrap-manifest", "the owner bootstrap skips a same-id re-run with another genesis manifest",
     (("for row in heads),\n", "for row in [tuple(r)[:2] + (args.manifest_sha256,) for r in heads]),\n"),),
     set(), {"test_installer_live.StoreRefusesASecondGenesisLive.test_a_reinit_or_a_changed_genesis_is_refused_and_the_store_is_unchanged"}),
    ("X2-load-lifecycle", "the lifecycle soak's load opens sessions as the one-connection lifecycle login (round 2)",
     ((HARNESS, "                load_connect=lambda: psycopg.connect(load_dsn),", "                load_connect=lambda: psycopg.connect(dsn),"),),
     {T + "LifecycleSoakFitsTheLoginsConnectionLimit.test_the_load_connects_as_the_native_login_and_only_the_consumer_as_the_lifecycle_login"},
     {"test_installer_live.LifecycleSoakOneSessionLive.test_the_lifecycle_soak_completes_on_the_one_connection_login"}),
    ("X2-second-session", "the lifecycle soak opens a second session as the lifecycle login",
     ((HARNESS, "    conn = psycopg.connect(dsn)\n    try:\n        with CapabilityLifecycleConsumer(",
       "    conn = psycopg.connect(dsn)\n    extra = psycopg.connect(dsn)\n    try:\n        with CapabilityLifecycleConsumer("),),
     {T + "LifecycleSoakFitsTheLoginsConnectionLimit.test_the_load_connects_as_the_native_login_and_only_the_consumer_as_the_lifecycle_login"},
     {"test_installer_live.LifecycleSoakOneSessionLive.test_the_lifecycle_soak_completes_on_the_one_connection_login"}),
    ("X2-apply-api", "the lifecycle soak calls the consumer's intake by a name it does not have (round 2)",
     ((HARNESS, "                result = consumer.receive(raw)\n", "                result = consumer.deliver(raw)\n"),),
     set(), {"test_installer_live.LifecycleSoakOneSessionLive.test_the_lifecycle_soak_completes_on_the_one_connection_login"}),
    ("X2-no-native-mount", "the lifecycle-image soak run does not get the native password file",
     (('    harness(estate, state, runner, LIFECYCLE_SERVICE, argv, secrets=("native.pw",))',
       '    harness(estate, state, runner, LIFECYCLE_SERVICE, argv)'),),
     {T + "LifecycleSoakFitsTheLoginsConnectionLimit.test_the_soak_run_mounts_the_native_password_file_for_the_load"}),
    ("RV-N1b", "the container harness has no writable configuration mount (accept cannot write api.json)",
     (('"--volume", config_dir + ":" + config_dir, *ops.secret_volume(*secrets)', '*ops.secret_volume(*secrets)'),),
     {T + "ReviewerRoundTwoMutants.test_the_container_harness_mounts_the_configuration_directory_writable"}),
    ("RV-N2a", "the account is disclosed only when both user and group are created",
     (('    if account["user"] or account["group"]:', '    if account["user"] and account["group"]:'),),
     {T + "ReviewerRoundTwoMutants.test_the_account_is_disclosed_when_only_the_user_or_only_the_group_is_created"}),
    ("RV-N5", "the pinned dial also trusts the system CA store",
     (("    context.load_verify_locations(cadata=certificate_pem)\n",
       "    context.load_default_certs()\n    context.load_verify_locations(cadata=certificate_pem)\n"),),
     {T + "ReviewerRoundTwoMutants.test_the_pinned_dial_never_loads_the_system_trust_store"}),
    ("dd8-digest-data", "digester mounts relaybrain-data",
     (('    digest_vols = [digest_sock_vol]', '    digest_vols = [digest_sock_vol, data_vol]'),),
     {T + "DD8SoloComposeDocuments.test_solo_compose_overlay_mounts_relaybrain_data_only_on_api_and_ingest_and_isolates_digester"}),
    ("dd8-digest-uid", "digester runs as the core PUID:PGID instead of its own uid",
     (('            "user": DIGEST_USER, "read_only": True,', '            "user": user, "read_only": True,'),),
     {T + "DD8SoloComposeDocuments.test_solo_compose_overlay_mounts_relaybrain_data_only_on_api_and_ingest_and_isolates_digester"}),
    ("dd8-digest-net", "digester joins the internal network instead of network_mode none",
     (('            "security_opt": ["no-new-privileges:true"], "network_mode": "none",',
       '            "security_opt": ["no-new-privileges:true"], "networks": [INTERNAL_NETWORK],'),),
     {T + "DD8SoloComposeDocuments.test_solo_compose_overlay_mounts_relaybrain_data_only_on_api_and_ingest_and_isolates_digester"}),
    ("dd8-ingest-data", "ingest omits the relaybrain-data volume",
     (('            "volumes": [bind(est + "/config/ingest.json", "/run/relaybrain/config.json"), *shared,\n                        *secret_files(INGEST_SECRET_FILES), data_vol, digest_sock_vol],',
       '            "volumes": [bind(est + "/config/ingest.json", "/run/relaybrain/config.json"), *shared,\n                        *secret_files(INGEST_SECRET_FILES), digest_sock_vol],'),),
     {T + "DD8SoloComposeDocuments.test_solo_compose_overlay_mounts_relaybrain_data_only_on_api_and_ingest_and_isolates_digester"}),
    ("dd8-digester-yes", "digester downloads weights without operator yes confirmation",
     (('        answer = input_fn("Accept these terms and download? Type \'yes\': ")\n        _require(type(answer) is str and answer.strip().lower() == "yes", "the operator did not accept the terms")\n        (fetch or _download)(pin["source"], str(part), pin["size_bytes"])',
       '        (fetch or _download)(pin["source"], str(part), pin["size_bytes"])'),),
     {T + "DD8SoloComposeDocuments.test_digester_weight_free_and_pinned_download_requires_operator_yes_and_verifies_sha256"}),
    ("dd8r-digest-stage", "init builds the digest image as a stage the Solo-Compose Dockerfile lacks (B-DD8-1)",
     (('(DIGEST_SERVICE, "Dockerfile.digest", None))', '(DIGEST_SERVICE, SOLO_DOCKERFILE, DIGEST_SERVICE))'),),
     {T + "DD8ImagesVolumesAndDigesterUid.test_every_image_init_builds_is_a_stage_its_dockerfile_defines"}),
    ("dd8r-ingest-uid", "the ingest worker expects a peer uid other than the digest container's user (B-DD8-3)",
     (('"digester": {"socket": DIGEST_SOCKET_DIR + "/digest.sock", "uid": DIGEST_UID},',
       '"digester": {"socket": DIGEST_SOCKET_DIR + "/digest.sock", "uid": 10040},'),),
     {T + "DD8ImagesVolumesAndDigesterUid.test_the_ingest_worker_expects_the_uid_the_digest_container_runs_as"}),
    ("dd8r-caps-widened", "the digest container gets a capability beyond SETUID and SETGID",
     (('"cap_drop": ["ALL"], "cap_add": ["SETUID", "SETGID"],', '"cap_drop": ["ALL"], "cap_add": ["SETUID", "SETGID", "SYS_ADMIN"],'),),
     {T + "DD8ImagesVolumesAndDigesterUid.test_the_solo_compose_digest_service_is_the_dd3_overlay_service",
      T + "DD8SoloComposeDocuments.test_solo_compose_overlay_mounts_relaybrain_data_only_on_api_and_ingest_and_isolates_digester"}),
    ("dd8r-user-changed", "the digest container user (and with it the expected peer uid) leaves the DD-3 shape",
     (("DIGEST_UID = DIGEST_GID = 0" + chr(10), "DIGEST_UID = DIGEST_GID = 10040" + chr(10)),),
     {T + "DD8ImagesVolumesAndDigesterUid.test_the_solo_compose_digest_service_is_the_dd3_overlay_service"}),
    ("dd8r-no-slot-tmpfs", "the digest service has no per-slot tmpfs (the supervisor cannot start)",
     (("% (slot, DIGEST_UID_BASE + slot, DIGEST_UID_BASE + slot) for slot in range(DIGEST_SLOTS)],",
       "% (slot, DIGEST_UID_BASE + slot, DIGEST_UID_BASE + slot) for slot in range(0)],"),),
     {T + "DD8ImagesVolumesAndDigesterUid.test_the_digest_service_has_its_slot_tmpfs_and_refuses_the_puid_as_a_slot"}),
    ("dd8r-copy-up", "the socket volume takes the digest image's root-owned directory at mount (B-DD8-3)",
     (('    digest_sock_vol = {"type": "volume", "source": DIGEST_SOCK_VOLUME, "target": DIGEST_SOCKET_DIR, "read_only": False,\n                       "volume": {"nocopy": True}}',
       '    digest_sock_vol = {"type": "volume", "source": DIGEST_SOCK_VOLUME, "target": DIGEST_SOCKET_DIR, "read_only": False}'),),
     {T + "DD8ImagesVolumesAndDigesterUid.test_no_image_content_is_copied_into_the_named_volumes"}),
    ("dd8r-no-prepare", "init never prepares the named volumes (B-DD8-2)",
     (("    if args.profile == \"solo-compose\":\n        ops.prepare_volumes()\n", ""),),
     {T + "DD8ImagesVolumesAndDigesterUid.test_init_prepares_both_volumes_as_root_with_chown_only_before_postgresql_starts"}),
    ("dd8r-root-unowned", "prepare-volumes leaves the volume roots root-owned (B-DD8-2)",
     (("            os.fchmod(fd, mode)\n            chown(fd, *who)\n", "            os.fchmod(fd, mode)\n"),),
     {T + "DD8ImagesVolumesAndDigesterUid.test_prepare_volumes_gives_cas_staging_and_root_to_the_puid_and_the_socket_dir_to_the_supervisor"}),
    ("dd8r-digester-nofollow", "run_digester sets mode and owner through a descriptor that follows a link",
     (("    fd = open_nofollow(part, os.O_RDONLY | os.O_NONBLOCK)\n    try:\n        _require(stat.S_ISREG(os.fstat(fd).st_mode), \"not a regular file: \" + str(part))\n        os.fchmod(fd, 0o640)\n        estate.chown(fd, *owner)\n    finally:\n        os.close(fd)\n    os.replace(part, target)\n    estate.write(\"digester-models/pin.json\"",
       "    fd = os.open(str(part), os.O_RDONLY | os.O_NONBLOCK)\n    try:\n        _require(stat.S_ISREG(os.fstat(fd).st_mode), \"not a regular file: \" + str(part))\n        os.fchmod(fd, 0o640)\n        estate.chown(fd, *owner)\n    finally:\n        os.close(fd)\n    os.replace(part, target)\n    estate.write(\"digester-models/pin.json\""),),
     {T + "DD8SoloComposeDocuments.test_digester_weights_get_their_owner_through_a_descriptor_that_never_follows_a_link"}),
    ("dd8r-digester-owner", "run_digester never gives the weights their owner",
     (("        os.fchmod(fd, 0o640)\n        estate.chown(fd, *owner)\n    finally:\n        os.close(fd)\n    os.replace(part, target)\n    estate.write(\"digester-models/pin.json\"",
       "        os.fchmod(fd, 0o640)\n    finally:\n        os.close(fd)\n    os.replace(part, target)\n    estate.write(\"digester-models/pin.json\""),),
     {T + "DD8SoloComposeDocuments.test_digester_weights_get_their_owner_through_a_descriptor_that_never_follows_a_link"}),
    ("n9-staging-excluded", "backup marks staging_included True instead of False",
     [('        "staging_included": False,', '        "staging_included": True,')],
     {"test_installer.N9BackupAndRestore.test_backup_writes_matched_manifest_wal_lsn_and_sharded_cas_excluding_staging"}),
    ("n9-preflight-verify", "restore skips CAS digest verification before stopping services",
     [('        if len(raw) != blen or hashlib.sha256(raw).hexdigest() != digest:', '        if False:')],
     {"test_installer.N9BackupAndRestore.test_mismatched_backup_set_is_refused_before_touching_live_estate"}),
    ("n9-restore-deny-lock", "restore omits restore-deny.lock fencing",
     [('    estate.write_json(RESTORE_DENY_LOCK, deny_doc, 0o600, owner)', '    pass')],
     {"test_installer.N9BackupAndRestore.test_restore_starts_denied_stops_services_reconciles_cas_and_clears_staging"}),
    ("n9-restore-db-denied", "restore omits setting rb_authority.deployments denied = true",
     [('    deny_sql = "UPDATE rb_authority.deployments SET denied = true, acl_epoch = acl_epoch + CASE WHEN denied THEN 0 ELSE 1 END;\\n"', '    deny_sql = "SELECT 1;\\n"')],
     {"test_installer.N9BackupAndRestore.test_restore_starts_denied_stops_services_reconciles_cas_and_clears_staging"}),
    ("n9d-restore-acl-epoch", "restore sets denied = true without bumping acl_epoch",
     (("acl_epoch = acl_epoch + CASE WHEN denied THEN 0 ELSE 1 END", "acl_epoch = acl_epoch"),),
     {T + "N9BackupAndRestore.test_restore_starts_denied_stops_services_reconciles_cas_and_clears_staging"}),
    ("n9r-estate-cas", "backup and restore use <estate>/cas on solo-compose too (B-N9-1)",
     (('        mount = runner(["docker", "volume", "inspect", "--format", "{{.Mountpoint}}", data_volume_name(state)],',
       '        return estate.root / "cas"' + chr(10) + '        mount = runner(["docker", "volume", "inspect", "--format", "{{.Mountpoint}}", data_volume_name(state)],'),),
     {T + "N9BackupAndRestore.test_solo_compose_backup_and_restore_act_on_the_cas_the_api_reads_inside_the_data_volume"}),
    ("n9r-dir-owner", "restore makes the CAS directories without their owner (B-N9-2)",
     (('    return Estate(str(live_cas.parent), chown=chown).ensure_dir("/".join((live_cas.name,) + tuple(rel)), 0o700, owner)',
       '    return Estate(str(live_cas.parent), chown=chown).ensure_dir("/".join((live_cas.name,) + tuple(rel)), 0o700)'),),
     {T + "N9BackupAndRestore.test_a_full_loss_restore_gives_every_cas_directory_and_file_the_service_owner"}),
    ("n9r-file-owner", "restore never gives a restored CAS file its owner (the reviewer's M4)",
     (("            estate.chown(out_f.fileno(), *owner)\n", ""),),
     {T + "N9BackupAndRestore.test_a_full_loss_restore_gives_every_cas_directory_and_file_the_service_owner"}),
    ("n9r-staging-owner", "restore leaves staging/ missing after a full loss",
     (('    Estate(str(live_cas.parent), chown=estate.chown).ensure_dir("staging", 0o700, owner)\n', ""),),
     {T + "N9BackupAndRestore.test_a_full_loss_restore_gives_every_cas_directory_and_file_the_service_owner"}),
    ("dd8-purge-volumes", "uninstall --purge leaves relaybrain-data volume behind",
     (('        for vol in vol_names:\n            runner(["docker", "volume", "rm", "--force", vol], timeout=120)\n            deleted.append("volume:" + vol)\n', ''),),
     {T + "DD8SoloComposeDocuments.test_uninstall_purge_states_and_deletes_relaybrain_data_volume_and_readme_states_backup_rule"}),
    ("n9-dump-pgpassword", "superuser_dump omits PGPASSWORD from mounted secret inside container shell",
     (('script = (\'PGPASSWORD="$(cat /run/secrets/pg_superuser_password)" exec pg_dump --no-password \'',
       'script = (\'exec pg_dump --no-password \''),),
     {T + "N9BackupAndRestore.test_backup_and_restore_read_pgpassword_inside_container_hide_stderr_and_preserve_owners_and_grants"}),
    ("n9-restore-pgpassword", "superuser_restore omits PGPASSWORD or strips privileges with --no-privileges",
     (('script = (\'PGPASSWORD="$(cat /run/secrets/pg_superuser_password)" exec pg_restore --no-password \'',
       'script = (\'exec pg_restore --no-owner --no-privileges \''),),
     {T + "N9BackupAndRestore.test_backup_and_restore_read_pgpassword_inside_container_hide_stderr_and_preserve_owners_and_grants"}),
    ("n9-restore-provisioning", "run_restore skips re-applying STORE_PROVISIONING grants and passwords on wiped pgdata",
     (('        ops.reapply_store_provisioning(apply_sql=ops.superuser_sql, sync_passwords=True)\n', ''),),
     {T + "N9BackupAndRestore.test_backup_and_restore_read_pgpassword_inside_container_hide_stderr_and_preserve_owners_and_grants"}),
    ("n9-restore-reconcile", "run_restore hardcodes reconcile_clean=True instead of reporting reconcile_cas anomalies",
     (('        "reconcile_clean": reconcile_clean,\n', '        "reconcile_clean": True,\n'),),
     {T + "N9BackupAndRestore.test_restore_without_pg_conninfo_runs_reconcile_cas_reports_orphans_and_refuses_missing_objects"}),
    ("dd8-hba-ingest", "pg_hba.dev-pg.conf omits relaybrain_ingest before reject",
     ((PG_HBA, "hostssl relaybrain  relaybrain_ingest             samenet        scram-sha-256\n", ""),),
     {T + "DD8SoloComposeDocuments.test_pg_hba_admits_ingest_governor_erasure_and_store_reader_over_hostssl_scram_before_reject"}),
    ("dd8-soak-doc-services", "run_soak_lifecycle leaves Solo-Compose digest and ingest services unstarted",
     (('        ops.compose("up", "--detach", "--no-deps", *solo_document_services(state), LIFECYCLE_SERVICE, timeout=600)\n',
       '        ops.compose("up", "--detach", "--no-deps", LIFECYCLE_SERVICE, timeout=600)\n'),),
     {T + "DD8SoloComposeDocuments.test_soak_lifecycle_starts_digest_and_ingest_and_verify_requires_document_service_health"}),
    ("dd8-verify-doc-services", "run_verify reports ready=True even when Solo-Compose document services are down or unhealthy",
     (('    ready = gateway_ready and docs_ok\n', '    ready = gateway_ready\n'),),
     {T + "DD8SoloComposeDocuments.test_soak_lifecycle_starts_digest_and_ingest_and_verify_requires_document_service_health"}),
    ("dd8-governor-digester", "Governor leaves self.digester unwired when digester_socket is configured",
     ((GOVERNOR,
       "        if digester_socket is not None:\n            self.digester = make_digester_probe(digester_socket, expected_supervisor_uid=digester_uid)",
       "        if False and digester_socket is not None:\n            self.digester = make_digester_probe(digester_socket, expected_supervisor_uid=digester_uid)"),),
     {G + "GovernorRealDigesterWiringTests.test_governor_auto_wires_digester_client_from_config_and_scans_via_real_digester_supervisor"}),
    ("n9r-lifecycle-apply-owner", "reapply_store_provisioning escalates rb_authority.lifecycle_apply owner to relaybrain_migration_owner",
     (('        apply_sql(self.asset("target-roles/provision.sql"))\n        for name in STORE_PROVISIONING:\n',
       '        apply_sql(self.asset("target-roles/provision.sql"))\n        apply_sql(b"ALTER FUNCTION rb_authority.lifecycle_apply(jsonb,text,text,integer) OWNER TO relaybrain_migration_owner;\\n")\n        for name in STORE_PROVISIONING:\n'),),
     {T + "N9BackupAndRestore.test_backup_and_restore_read_pgpassword_inside_container_hide_stderr_and_preserve_owners_and_grants"}),
    ("n9r-clear-stale-receipt", "run_restore leaves prior restore-receipt.json on disk when a subsequent restore fails",
     (('    clear_entry(estate.entry("restore-receipt.json"))\n', ''),),
     {T + "N9BackupAndRestore.test_failed_subsequent_restore_invalidates_prior_receipt_and_blocks_resume_even_with_stale_receipt"}),
    ("n9r-bind-receipt-lock", "run_resume skips verifying restore-receipt.json restore_id against restore-deny.lock",
     (('        and receipt.get("restore_id") == deny_doc["restore_id"]\n', ''),),
     {T + "N9BackupAndRestore.test_failed_subsequent_restore_invalidates_prior_receipt_and_blocks_resume_even_with_stale_receipt"}),
    ("dd8-verify-doc-starting", "verify_document_services treats a container stuck in starting health as ok=True",
     (('        ok = bool(running and (health is None or health == "healthy"))\n',
       '        ok = bool(running and health != "unhealthy")\n'),),
     {T + "DD8SoloComposeDocuments.test_soak_lifecycle_starts_digest_and_ingest_and_verify_requires_document_service_health"}),
    ("dd8-bundle-categories", "build_registration_bundle omits declared native note-type and document categories",
     (('            "compartments": [], "categories": list(declared_categories(["relaybrain:note"]))}},\n',
       '            "compartments": [], "categories": ["relaybrain:note"]}},\n'),),
     {T + "Bundles.test_the_registration_bundle_is_format_2_and_names_the_endpoint"}),
    ("n6-soak-clock-transient-retry", "live_clock_soak aborts on a single transient clockd ClockUnavailable tick",
     ((HARNESS, "            max_consecutive = 100\n", "            max_consecutive = 0\n"),),
     {T + "HarnessClockdPath.test_live_clock_soak_retries_bounded_transient_clockd_unavailable_and_fails_closed"}),
    ("n6-soak-clock-post-reset-warmup", "live_clock_soak aborts on clockd 1-tick post-reset previous=None warm-up sample",
     ((HARNESS, "                    if (saw_unavailable or ever_synchronized) and not synced:\n",
       "                    if False:\n"),),
     {T + "HarnessClockdPath.test_live_clock_soak_retries_bounded_transient_clockd_unavailable_and_fails_closed"}),
    # Stand-alone design v0.2 G4, slice S1: `embedder --adopt` on a hand-built host-units estate.
    ("S1-state-file", "--adopt runs on an estate that has install-state.json",
     (('    _require(not os.path.lexists(estate.entry(STATE_FILE)),\n             "--adopt is for a hand-built estate;',
       '    _require(True,\n             "--adopt is for a hand-built estate;'),),
     {A + "AdoptRefusesWhatItCannotVerify.test_an_installer_built_estate_is_refused"}),
    ("S1-writable", "--adopt reads a group- or other-writable configuration",
     (('    _require(not info.st_mode & 0o022, "--adopt: %s is group- or other-writable" % rel)\n', ""),),
     {A + "AdoptRefusesWhatItCannotVerify.test_a_missing_or_linked_or_writable_configuration_is_refused"}),
    ("S1-owner", "--adopt takes the PUID from a root-owned configuration",
     (('    _require(owner[0] != 0, "--adopt: config/api.json belongs to root', '    _require(True, "--adopt: config/api.json belongs to root'),),
     {A + "AdoptRefusesWhatItCannotVerify.test_a_root_owned_or_split_ownership_configuration_is_refused"}),
    ("S1-deployment", "--adopt accepts an ingest configuration of another deployment",
     (('    _require(type(ingest_dep) is dict and ingest_dep.get("id") == deployment,', '    _require(type(ingest_dep) is dict,'),),
     {A + "AdoptRefusesWhatItCannotVerify.test_each_inconsistent_configuration_is_refused_by_name"}),
    ("S1-cas", "--adopt accepts two content stores",
     (('    _require(type(cas) is str and cas.startswith("/") and ingest.get("cas") == cas,',
       '    _require(type(cas) is str and cas.startswith("/"),'),),
     {A + "AdoptRefusesWhatItCannotVerify.test_each_inconsistent_configuration_is_refused_by_name"}),
    ("S1-drivers", "--adopt carries a test-fixture driver into the configuration",
     (('ADOPT_DRIVER_TYPES = ("lexical", "vector", "keyword-only", "kf")', 'ADOPT_DRIVER_TYPES = ("lexical", "vector", "keyword-only", "kf", "qdrant-fixture")'),),
     {A + "AdoptRefusesWhatItCannotVerify.test_each_inconsistent_configuration_is_refused_by_name"}),
    ("S1-other-embedder", "--adopt replaces an embedder already configured elsewhere",
     (('    _require(existing is None or (type(existing) is dict and existing.get("endpoint") == endpoint),',
       '    _require(True,'),),
     {A + "AdoptRefusesWhatItCannotVerify.test_each_inconsistent_configuration_is_refused_by_name"}),
    ("S1-beside-kf", "the vector driver replaces the drivers instead of going in beside kf",
     (('    if type(drivers) is not list or not drivers:\n        return [{"type": "lexical"}, vector]\n',
       '    if True:\n        return [{"type": "lexical"}, vector]\n'),),
     {A + "AdoptTurnsTheEmbedderOnBesideTheFabric.test_the_vector_driver_goes_in_beside_kf_and_nothing_else_in_the_configuration_changes",
      A + "DriverMerge.test_table"}),
    ("S1-backup", "the configuration as it was is not kept beside it",
     (('            _adopt_backup(estate, "config/api.json", owner)\n', ""),),
     {A + "AdoptTurnsTheEmbedderOnBesideTheFabric.test_the_configuration_as_it_was_is_kept_beside_it"}),
    ("S1-api-unit", "an adopted estate restarts the installer's unit name instead of its own API unit",
     (('        runner(["systemctl", "try-restart", state.get("api_unit") or HOST_UNITS[0]], timeout=120)',
       '        runner(["systemctl", "try-restart", HOST_UNITS[0]], timeout=120)'),),
     {A + "AdoptTurnsTheEmbedderOnBesideTheFabric.test_the_steps_run_in_order_with_the_estates_own_units_venv_owner_and_ingest_configuration"}),
    ("S1-ingest-unit", "an adopted estate never restarts its ingest unit",
     (('        runner(["systemctl", "try-restart", state["ingest_unit"]], timeout=120)\n', ""),),
     {A + "AdoptTurnsTheEmbedderOnBesideTheFabric.test_the_steps_run_in_order_with_the_estates_own_units_venv_owner_and_ingest_configuration"}),
    ("S1-embedder-unit", "the embedder unit is not restarted on the new TLS files before activation",
     (('                runner(["systemctl", "restart", state["embedder_unit"]], timeout=120)\n', "                pass\n"),),
     {A + "AdoptTurnsTheEmbedderOnBesideTheFabric.test_the_steps_run_in_order_with_the_estates_own_units_venv_owner_and_ingest_configuration"}),
    ("S1-ingest-path", "activation reads config/ingest.json instead of the adopted ingest configuration",
     (('else str(estate.path(_ingest_rel(state))),', 'else str(estate.root / "config" / "ingest.json"),'),),
     {A + "AdoptTurnsTheEmbedderOnBesideTheFabric.test_a_named_ingest_configuration_is_the_one_read_and_written"}),
    ("S1-parity", "an adoption proceeds without a passing parity check",
     (('    _require(not adopted or (parity_status == "passed" and runner is not None),', '    _require(True,'),),
     {A + "AdoptRefusesWhatItCannotVerify.test_a_pin_without_a_passing_parity_check_changes_no_configuration"}),
    ("S1-no-state", "an adoption writes install-state.json",
     (('        def persist(st):\n            estate.write_json(ADOPTION_FILE, st, 0o600)\n',
       '        def persist(st):\n            estate.write_json(STATE_FILE, st, 0o600)\n'),),
     {A + "AdoptTurnsTheEmbedderOnBesideTheFabric.test_no_install_state_is_written_and_the_adoption_is_recorded"}),
    ("S1-unit-value", "the unit renders a value that breaks its command line",
     (('        _require(type(value) is str and _UNIT_VALUE.fullmatch(value) is not None,', '        _require(type(value) is str,'),),
     {A + "EmbedderUnitTemplate.test_values_that_could_break_the_command_line_are_refused"}),
    ("S1-flags", "adopt-only flags are accepted on an installer-built estate",
     (('            _require(getattr(args, flag, None) is None, "--%s is used only with --adopt"', '            _require(True, "--%s is used only with --adopt"'),),
     {A + "AdoptRefusesWhatItCannotVerify.test_adopt_flags_without_adopt_are_refused"}),
)


def run(tests, env=None):
    argv = [sys.executable, "-m", "unittest", "-v", *tests]
    done = subprocess.run(argv, cwd=ROOT / "tests", capture_output=True, text=True, timeout=600, stdin=subprocess.DEVNULL,
                          env=dict(os.environ, PYTHONPATH=str(ROOT / "src"), **(env or {})))
    red = set()
    for line in done.stderr.splitlines():
        match = re.match(r"^(FAIL|ERROR): (\S+) \(([\w.]+)\)", line)
        if match:
            red.add(match.group(3) if match.group(3).endswith(match.group(2)) else match.group(3) + "." + match.group(2))
    ran = re.search(r"^Ran (\d+) test", done.stderr, re.M)
    return {"exit": done.returncode, "red": sorted(red), "ran": int(ran.group(1)) if ran else 0,
            "skipped": len(re.findall(r"\.\.\. skipped", done.stderr))}


def main():
    live = "--live" in sys.argv[1:]
    only = None
    if "--only" in sys.argv[1:]:
        only = tuple(p for p in sys.argv[sys.argv.index("--only") + 1].split(",") if p)
    if live and not os.environ.get("RB_TEST_PG_DSN"):
        raise SystemExit("--live needs RB_TEST_PG_DSN (a disposable PostgreSQL 16 + pgvector)")
    files = (SOURCE, HARNESS, CI, PG_HBA, GOVERNOR)
    originals = {path: path.read_bytes() for path in files}
    digests = {path: hashlib.sha256(data).hexdigest() for path, data in originals.items()}
    control = run(["test_installer", "test_installer_adopt", "test_dd2_governor_documents"])
    print("control", json.dumps(control))
    ok = control["exit"] == 0 and not control["red"] and control["skipped"] == 0
    if live:
        live_control = run(["test_installer_live"])
        print("live control", json.dumps(live_control))
        ok = ok and live_control["exit"] == 0 and not live_control["red"] and live_control["skipped"] == 0
    results = []
    for entry in MUTANTS:
        name, what, replacements, expected = entry[:4]
        live_expected = entry[4] if len(entry) > 4 else set()
        if only is not None and not name.startswith(only):
            continue
        if not expected and not live:
            print(json.dumps({"mutant": name, "skipped": "live-only mutant; run with --live"}))
            continue
        texts = {path: data.decode("utf-8") for path, data in originals.items()}
        try:
            for replacement in replacements:
                path, old, new = replacement if len(replacement) == 3 else (SOURCE,) + tuple(replacement)
                if texts[path].count(old) != 1:
                    raise SystemExit("mutant %s: anchor found %d times in %s: %r"
                                     % (name, texts[path].count(old), path.name, old[:80]))
                texts[path] = texts[path].replace(old, new)
            for path, text in texts.items():
                if path.suffix == ".py":
                    compile(text, str(path), "exec")  # an uncompilable mutant would be red everywhere, proving nothing
                if text.encode("utf-8") != originals[path]:
                    path.write_bytes(text.encode("utf-8"))
            red = set()
            alone_red = True
            alone_tests = []
            if expected:
                suites = sorted({e.split(".", 1)[0] for e in expected})
                whole = run(suites)
                red |= set(whole["red"])
                alone_tests.append(sorted(expected)[0])
            if live and live_expected:
                whole_live = run(["test_installer_live"])
                red |= set(whole_live["red"])
                alone_tests.append(sorted(live_expected)[0])
            for test in alone_tests:
                alone_red = alone_red and test in run([test])["red"]
        finally:
            for path, data in originals.items():
                path.write_bytes(data)
        wanted = set(expected) | (set(live_expected) if live else set())
        missing = sorted(wanted - red)
        good = not missing and alone_red
        ok = ok and good
        results.append({"mutant": name, "guard": what, "red": sorted(red), "missing": missing, "alone": alone_tests,
                        "alone_red": alone_red, "ok": good})
        print(json.dumps(results[-1]))
    restored = all(hashlib.sha256(path.read_bytes()).hexdigest() == digests[path] for path in files)
    print(json.dumps({"mutants": len(results), "red": sum(r["ok"] for r in results), "restored": restored,
                      "live": live}))
    return 0 if ok and restored else 1


if __name__ == "__main__":
    raise SystemExit(main())
