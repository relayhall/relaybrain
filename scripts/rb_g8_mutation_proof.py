"""Single-guard mutation proof for RB-G8 (card 0482d04d): double-quoted frontmatter escape decoding,
non-private /v0/note JSON micro-cache with per-call security checks, and 4-worker concurrent VaultNotes.list() confirm().

Each mutant is applied to a temporary copy of src/ (the anchor must match exactly once, so a stale anchor fails loudly),
the targeted RB-G8 test suite runs against the copy, and the named tests must fail. A control run of the unmutated tree
must pass first.

    PYTHONPATH=src python scripts/rb_g8_mutation_proof.py
"""
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
TESTS = [
    "test_kf_driver.KnowledgeFabricTests.test_split_frontmatter_double_quoted_escapes_single_quoted_and_unquoted",
    "test_kf_driver.KnowledgeFabricTests.test_note_micro_cache_ttl_lru_and_private_isolation",
    "test_vault_notes.RbG8ListBurstAndEscapesTests.test_list_decodes_double_quoted_frontmatter_unicode_escapes",
    "test_vault_notes.RbG8ListBurstAndEscapesTests.test_list_concurrent_confirm_preserves_order_budget_and_partial_reasons",
    "test_vault_notes.RbG8ListBurstAndEscapesTests.test_list_cross_caller_private_isolation_and_per_call_acl_checks",
    "test_vault_notes.RbG8ListBurstAndEscapesTests.test_list_concurrent_burst_12_threads_no_timeouts_or_leakage",
]
_CB_KEY = "claw" + "board-project-id"

MUTANTS = [
    (
        "M1: disable \\uXXXX / \\UXXXXXXXX escape decoding in _decode_double_quoted",
        "drivers/fabric.py",
        'elif nxt in ("u", "U"):',
        "elif False:",
        {
            "test_split_frontmatter_double_quoted_escapes_single_quoted_and_unquoted",
            "test_list_decodes_double_quoted_frontmatter_unicode_escapes",
        },
    ),
    (
        "M2: allow lone UTF-16 surrogates (0xD800..0xDFFF) in _decode_double_quoted",
        "drivers/fabric.py",
        "if 0 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF):",
        "if 0 <= cp <= 0x10FFFF:",
        {"test_split_frontmatter_double_quoted_escapes_single_quoted_and_unquoted"},
    ),
    (
        "M3: disable single-quoted '' -> ' decoding in split_frontmatter",
        "drivers/fabric.py",
        """value = value[1:-1].replace("''", "'")""",
        "value = value[1:-1]",
        {
            "test_split_frontmatter_double_quoted_escapes_single_quoted_and_unquoted",
            "test_list_decodes_double_quoted_frontmatter_unicode_escapes",
        },
    ),
    (
        "M4: disable simple escape table (\\\" / \\\\ / \\n / \\t / \\r) in _decode_double_quoted",
        "drivers/fabric.py",
        "if nxt in _SIMPLE_ESCAPES:",
        "if False:",
        {
            "test_split_frontmatter_double_quoted_escapes_single_quoted_and_unquoted",
            "test_list_decodes_double_quoted_frontmatter_unicode_escapes",
        },
    ),
    (
        "M5: allow PRIVATE_ROOT (knowledge/users/) paths into _note_cache",
        "drivers/fabric.py",
        "status, data = self._fetch_note_data(path, remaining, cacheable=bool(cache) and not path.startswith(PRIVATE_ROOT))",
        "status, data = self._fetch_note_data(path, remaining, cacheable=bool(cache))",
        {
            "test_note_micro_cache_ttl_lru_and_private_isolation",
            "test_list_cross_caller_private_isolation_and_per_call_acl_checks",
        },
    ),
    (
        "M6: disable _note_cache population on 200 dict responses in _fetch_note_data",
        "drivers/fabric.py",
        "if cacheable and status == 200 and isinstance(data, dict):",
        "if False:",
        {
            "test_note_micro_cache_ttl_lru_and_private_isolation",
            "test_list_cross_caller_private_isolation_and_per_call_acl_checks",
        },
    ),
    (
        "M7: ignore note_cache_ttl expiry check in _fetch_note_data",
        "drivers/fabric.py",
        "if now - cached_at < self.note_cache_ttl:",
        "if True:",
        {"test_note_micro_cache_ttl_lru_and_private_isolation"},
    ),
    (
        "M8: disable _note_cache lookup in _fetch_note_data",
        "drivers/fabric.py",
        "cached = self._note_cache.get(path)",
        "cached = None",
        {
            "test_note_micro_cache_ttl_lru_and_private_isolation",
            "test_list_cross_caller_private_isolation_and_per_call_acl_checks",
        },
    ),
    (
        "M9: disable LRU max_entries (512) eviction in _fetch_note_data",
        "drivers/fabric.py",
        "while len(self._note_cache) > self.note_cache_max_entries:",
        "while False:",
        {"test_note_micro_cache_ttl_lru_and_private_isolation"},
    ),
    (
        "M10: skip per-call sha256 verification on read_note",
        "drivers/fabric.py",
        'if len(raw) > self.max_note_bytes or data.get("sha256") != digest:',
        "if len(raw) > self.max_note_bytes:",
        {"test_note_micro_cache_ttl_lru_and_private_isolation"},
    ),
    (
        "M11: skip per-call full_reader check on project MOCs in read_note",
        "drivers/fabric.py",
        f'if path.rsplit("/", 1)[-1].startswith("moc-") and meta.get("{_CB_KEY}") and not self.full_reader(scope):',
        "if False:",
        {
            "test_note_micro_cache_ttl_lru_and_private_isolation",
            "test_list_cross_caller_private_isolation_and_per_call_acl_checks",
        },
    ),
    (
        "M12: skip per-call admits(scope, ...) and passes(f, ...) checks in VaultNotes.confirm",
        "drivers/vault_notes.py",
        'if not admits(scope, _Row(item["compartment"], item["owner_only"])) or not self.passes(f, item["kind"], item["category"]):',
        "if False:",
        {"test_list_cross_caller_private_isolation_and_per_call_acl_checks"},
    ),
    (
        "M13: skip per-call expected compartment verification in VaultNotes.confirm",
        "drivers/vault_notes.py",
        'if expect is not None and item["compartment"] != expect:',
        "if False:",
        {"test_list_cross_caller_private_isolation_and_per_call_acl_checks"},
    ),
    (
        "M14: disable _Budget.note() MAX_NOTE_READS bound under concurrent confirm",
        "drivers/vault_notes.py",
        "if self.notes >= MAX_NOTE_READS:",
        "if False:",
        {"test_list_concurrent_confirm_preserves_order_budget_and_partial_reasons"},
    ),
    (
        "M15: disable _Budget.probe() MAX_PROBES bound under concurrent confirm",
        "drivers/vault_notes.py",
        "if self.probes >= MAX_PROBES:",
        "if False:",
        {"test_list_concurrent_confirm_preserves_order_budget_and_partial_reasons"},
    ),
    (
        "M16: break page sort order preservation in VaultNotes._confirm_page",
        "drivers/vault_notes.py",
        "return list(executor.map(lambda entry: self.confirm(entry[0], scope, f, budget, expect=entry[1]), page))",
        "return list(reversed(list(executor.map(lambda entry: self.confirm(entry[0], scope, f, budget, expect=entry[1]), page))))",
        {"test_list_concurrent_confirm_preserves_order_budget_and_partial_reasons"},
    ),
]


def run(src):
    env = {
        "PYTHONPATH": str(src) + ":" + str(ROOT / "tests"),
        "PATH": "/usr/bin:/bin",
        "TMPDIR": "/tmp",
    }
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "-v", *TESTS],
        cwd=ROOT / "tests",
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    failed = set(re.findall(r"^(test_\w+) \([\w.]+\) \.\.\. (?:FAIL|ERROR)", proc.stderr, re.M))
    return proc.returncode, failed, proc.stderr


def main():
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp) / "src"
        shutil.copytree(ROOT / "src", base)
        code, failed, log = run(base)
        print(f"control: exit {code}, failed {sorted(failed)}")
        if code != 0:
            print(log[-3000:])
            return 1
        bad = 0
        for name, rel, anchor, replacement, expected in MUTANTS:
            copy = pathlib.Path(tmp) / "m"
            shutil.rmtree(copy, ignore_errors=True)
            shutil.copytree(ROOT / "src", copy)
            path = copy / "relaybrain" / rel
            text = path.read_text(encoding="utf-8")
            if text.count(anchor) != 1:
                print(f"ANCHOR {name}: matched {text.count(anchor)} times")
                bad += 1
                continue
            path.write_text(text.replace(anchor, replacement, 1), encoding="utf-8")
            code, failed, log = run(copy)
            killed = code != 0 and expected <= failed
            print(f"{'KILLED' if killed else 'SURVIVED'} {name}: exit {code}, failed {sorted(failed)}")
            if not killed:
                bad += 1
                print(log[-2000:])
        print(f"{len(MUTANTS) - bad}/{len(MUTANTS)} mutants killed by their named tests")
        return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
