#!/usr/bin/env python3
"""ATT-B6 targeted mutation proof: verifies audio/video magic checks, odd PCM wire guard,
transcription enabled/provider gate, per-file/per-day caps, transcript secret scan,
and ffmpeg separate-process SBOM exception guard each kill their dedicated mutant."""
from __future__ import annotations

import os
import py_compile
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PARSERS = "src/relaybrain/parsers.py"
DIGESTER = "src/relaybrain/digester.py"
INGEST = "src/relaybrain/ingest.py"
VERIFIER = "scripts/verify_n8_publication_pack.py"
TEST = "tests.test_att_b6_transcription"
N8_TEST = "tests.test_n8_publication_pack"

MUTANTS = [
    (
        "B6-M1_wav_magic_check_bypassed",
        PARSERS,
        '    if mt in ("audio/wav", "audio/x-wav", "audio/wave"):\n        return (True, None) if (len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WAVE") else (False, "media_mismatch")\n',
        '    if mt in ("audio/wav", "audio/x-wav", "audio/wave"):\n        return (True, None)\n',
        f"{TEST}.AudioVideoMagicAndProbeTests.test_audio_video_classes_in_allowed_media_types_and_magic_checks",
    ),
    (
        "B6-M2_odd_pcm_wire_guard_dropped",
        DIGESTER,
        '        if len(pcm) > parsers.AUDIO_SEGMENT_MAX_PCM_BYTES or len(pcm) % parsers.AUDIO_SAMPLE_WIDTH_BYTES != 0:\n            raise DigesterProtocolError("extract_audio PCM length violates bounds or even-sample rule")\n',
        '        if len(pcm) > parsers.AUDIO_SEGMENT_MAX_PCM_BYTES:\n            raise DigesterProtocolError("extract_audio PCM length violates bounds or even-sample rule")\n',
        f"{TEST}.SandboxedExtractAudioTests.test_digester_client_validates_pcm_bounds_and_odd_length",
    ),
    (
        "B6-M3_transcription_off_gate_dropped",
        INGEST,
        "        if not isinstance(tx_cfg, dict) or not tx_cfg.get('enabled') or tx_cfg.get('provider') == 'off':\n            self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:stored-only-transcription-off')\n            return 'stored-only:transcription-off'\n",
        "        if False:\n            self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:stored-only-transcription-off')\n            return 'stored-only:transcription-off'\n",
        f"{TEST}.IngestEndToEndTranscriptionTests.test_transcription_off_stores_without_calling_asr_or_creating_vectors",
    ),
    (
        "B6-M4_per_file_minute_cap_dropped",
        INGEST,
        "            if probe.duration_seconds is not None and probe.duration_seconds > max_file_sec:\n                self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:structure-limit')\n                return 'absent:structure-limit'\n",
        "            if False and probe.duration_seconds is not None and probe.duration_seconds > max_file_sec:\n                self._record_outcome_and_finish(fence, ref=doc_ref, digestion_state='absent:structure-limit')\n                return 'absent:structure-limit'\n",
        f"{TEST}.IngestEndToEndTranscriptionTests.test_per_file_and_daily_minute_caps_enforce_hard_stop",
    ),
    (
        "B6-M5_daily_minute_cap_dropped",
        INGEST,
        "            if remaining_day_sec <= 0.0 or (\n                probe.duration_seconds is not None and probe.duration_seconds > remaining_day_sec\n            ):\n",
        "            if False:\n",
        f"{TEST}.IngestEndToEndTranscriptionTests.test_per_file_and_daily_minute_caps_enforce_hard_stop",
    ),
    (
        "B6-M6_transcript_secret_prescan_skipped",
        INGEST,
        "        return self._publish_derived_text(\n            fence,\n            candidate,\n            raw_text=raw_text,\n            enriched_base=f'ffmpeg+asr:{provider_label}@1',\n            truncated_flag=False,\n            page_count=None,\n            skip_prescan=False,\n        )\n",
        "        return self._publish_derived_text(\n            fence,\n            candidate,\n            raw_text=raw_text,\n            enriched_base=f'ffmpeg+asr:{provider_label}@1',\n            truncated_flag=False,\n            page_count=None,\n            skip_prescan=True,\n        )\n",
        f"{TEST}.IngestEndToEndTranscriptionTests.test_transcript_with_secret_quarantines_without_text_head_or_vectors",
    ),
    (
        "B6-M7_ffmpeg_copyleft_exception_requires_property",
        VERIFIER,
        '    return (\n        props.get("relaybrain:dependency-purpose") == "os-runtime-subprocess"\n        and props.get("relaybrain:copyleft-exception") == expected_basis\n    )\n',
        '    return expected_basis is not None\n',
        f"{N8_TEST}.TestGplAgplSsplRefusal.test_any_gpl_agpl_or_sspl_component_in_any_sbom_is_refused",
    ),
]


def _run_test(tree: Path, test_id: str) -> bool:
    env = {
        **os.environ,
        "PYTHONPATH": f"{tree / 'src'}{os.pathsep}{ROOT / 'tests'}",
    }
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", test_id],
        cwd=tree if test_id.startswith(N8_TEST) else ROOT,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return proc.returncode == 0


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="rb-b6-mut-") as td:
        tree = Path(td) / "repo"
        shutil.copytree(ROOT / "src", tree / "src")
        shutil.copytree(ROOT / "scripts", tree / "scripts")
        shutil.copytree(ROOT / "deployment", tree / "deployment")
        shutil.copytree(ROOT / "docs", tree / "docs")
        shutil.copytree(ROOT / "tests", tree / "tests")
        for fn in ("dependency-policy.json", "dependency-policy.digest.json", "NOTICE", "README.md", "Dockerfile", "Dockerfile.digest"):
            if (ROOT / fn).is_file():
                shutil.copy2(ROOT / fn, tree / fn)

        for name, rel, target, replacement, test_id in MUTANTS:
            path = tree / rel
            orig = path.read_text(encoding="utf-8")
            assert target in orig, f"Anchor missing for {name} in {rel}"
            assert _run_test(tree, test_id), f"Control failed before {name}"
            mutated = orig.replace(target, replacement, 1)
            path.write_text(mutated, encoding="utf-8")
            try:
                py_compile.compile(str(path), doraise=True)
                killed = not _run_test(tree, test_id)
                print(f"{name}: {'KILLED' if killed else 'SURVIVED'}")
                if not killed:
                    return 1
            finally:
                path.write_text(orig, encoding="utf-8")
    print(f"ALL {len(MUTANTS)} ATT-B6 MUTANTS KILLED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
