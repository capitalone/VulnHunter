"""Regression test for scripts/clone_repo.sh's fork-privacy guarantee.

Exercises the real script as a subprocess (mocked gh/git on PATH), same
approach as test_detect_mode_sh.py, so we test the canonical bash
implementation rather than a Python re-derivation of it.

Covers two bugs:
- #45: a rejected `gh repo edit --visibility private` must abort the
  helper, not fall through to cloning and reporting false private-fork
  success.
- #65: forking a PUBLIC upstream must be rejected before `gh repo fork`
  is ever called (GitHub can't make such a fork private, so attempting
  it always fails downstream anyway, leaving an orphaned public fork).
"""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "clone_repo.sh"

GH_MOCK = """#!/bin/bash
case "$*" in
  'repo view '*)
    echo "$MOCK_UPSTREAM_VISIBILITY";;
  'repo fork '*)
    touch "$MOCK_FORK_CALLED_MARKER"
    exit 0;;
  'repo edit '*--visibility*)
    if [ "$MOCK_VISIBILITY_EXIT" = "0" ]; then exit 0; fi
    echo 'mock: visibility edit rejected' >&2
    exit 1;;
  'repo edit '*--enable-issues) exit 0;;
  *) echo "unexpected gh operation: $*" >&2; exit 99;;
esac
"""

GIT_MOCK = """#!/bin/bash
case "$*" in
  '-c init.templateDir= clone --template= --depth 1 '*)
    for last; do :; done
    mkdir -p "$last";;
  *) echo "unexpected git operation: $*" >&2; exit 99;;
esac
"""


def _mock_bin_dir(tmp_path: Path) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, content in (("gh", GH_MOCK), ("git", GIT_MOCK)):
        path = bin_dir / name
        path.write_text(content)
        path.chmod(path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    return bin_dir


def _run(
    tmp_path: Path,
    visibility_edit_exit: int = 0,
    upstream_visibility: str = "PRIVATE",
    fork_org: str | None = "example-fork-org",
) -> subprocess.CompletedProcess[str]:
    bin_dir = _mock_bin_dir(tmp_path)
    target_dir = tmp_path / f"clone-{visibility_edit_exit}-{upstream_visibility}-{fork_org}"
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:/usr/bin:/bin"
    env["VULNFIX_SKILL_DIR"] = str(tmp_path / "empty-skill")
    (tmp_path / "empty-skill").mkdir(exist_ok=True)
    env["MOCK_VISIBILITY_EXIT"] = str(visibility_edit_exit)
    env["MOCK_UPSTREAM_VISIBILITY"] = upstream_visibility
    env["MOCK_FORK_CALLED_MARKER"] = str(tmp_path / "fork_called")
    args = [
        "bash",
        str(SCRIPT),
        "https://github.com/example-org/example-repo",
        str(target_dir),
        "--fork",
    ]
    if fork_org is not None:
        args += ["--fork-org", fork_org]
    return subprocess.run(args, capture_output=True, text=True, env=env)


def test_rejected_visibility_edit_does_not_report_private_success(tmp_path):
    result = _run(tmp_path, visibility_edit_exit=1)

    assert result.returncode != 0, (
        "a rejected visibility edit must abort the helper, not exit 0: "
        f"stdout={result.stdout!r} stderr={result.stderr!r}"
    )
    assert '"status": "ok"' not in result.stdout
    assert '"visibility": "private"' not in result.stdout


def test_accepted_visibility_edit_still_reports_private_success(tmp_path):
    result = _run(tmp_path, visibility_edit_exit=0)

    assert result.returncode == 0, result.stderr
    assert '"status": "ok"' in result.stdout
    assert '"visibility": "private"' in result.stdout


def test_public_upstream_rejected_before_forking(tmp_path):
    result = _run(tmp_path, upstream_visibility="PUBLIC", fork_org=None)

    _assert_public_upstream_rejected_with_in_place_guidance(result, tmp_path)


def test_public_upstream_with_explicit_fork_org_still_rejected_without_suggesting_it(
    tmp_path,
):
    # A fork of a public repo stays public no matter which org it's forked into --
    # https://docs.github.com/en/pull-requests/reference/forks#visibility-of-forks --
    # so --fork-org must not change this outcome, and the error must not suggest
    # --fork-org as a workaround (it isn't one).
    result = _run(tmp_path, upstream_visibility="PUBLIC", fork_org="example-fork-org")

    _assert_public_upstream_rejected_with_in_place_guidance(result, tmp_path)


def _assert_public_upstream_rejected_with_in_place_guidance(result, tmp_path):
    assert result.returncode != 0, (
        "forking a public upstream must be rejected, not attempted: "
        f"stdout={result.stdout!r} stderr={result.stderr!r}"
    )
    assert '"status": "error"' in result.stdout
    assert "public" in result.stdout.lower()
    assert "in-place mode" in result.stdout.lower()
    assert "--fork-org" not in result.stdout, (
        "the error must not suggest --fork-org: it doesn't help here, since a fork's "
        "visibility is inherited from the upstream and can't be changed by destination org"
    )
    assert not (tmp_path / "fork_called").exists(), (
        "gh repo fork must never be called once the upstream is known to be public"
    )


def test_private_upstream_still_proceeds_to_fork(tmp_path):
    result = _run(tmp_path, visibility_edit_exit=0, upstream_visibility="PRIVATE")

    assert result.returncode == 0, result.stderr
    assert (tmp_path / "fork_called").exists(), (
        "gh repo fork should still run normally for a private upstream"
    )
