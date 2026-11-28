"""The Governor accepts only the signed S1 values in broker-rendered frontmatter."""
from types import SimpleNamespace

from relaybrain.governor import Governor
from support.governor_fixture import A, B, P, Q, relay_render


def _check(kind, account, project=None):
    target = (SimpleNamespace(kind="personal", stable_id=account, prefix="knowledge/users/alpha-1/")
              if kind == "personal" else SimpleNamespace(kind="project", stable_id=project))
    path = ("knowledge/users/alpha-1/note.md" if kind == "personal"
            else "knowledge/projects/proj-p/note.md")
    text = relay_render(title="Synthetic", date="2026-10-13T00:00:00Z",
                        updated="2026-10-13T00:00:00Z", note_type="note", tags=[],
                        visibility="private" if kind == "personal" else "project",
                        account=account, project=project, task=None, body="Body")
    return target, path, text


def test_owner_must_match_captured_by_for_personal_preview():
    target, path, text = _check("personal", A)
    check = Governor.__new__(Governor)._check_render
    assert check(text, path, target, A, None)
    assert not check(text.replace(f"owner: {A}", f"owner: {B}"), path, target, A, None)
    assert not check(text.replace(f"owner: {A}\n", ""), path, target, A, None)


def test_project_group_must_match_project_stamp():
    target, path, text = _check("project", A, P)
    check = Governor.__new__(Governor)._check_render
    assert check(text, path, target, A, None)
    assert not check(text.replace(f"group: {P}", f"group: {Q}"), path, target, A, None)
    assert not check(text.replace(f"group: {P}\n", ""), path, target, A, None)
