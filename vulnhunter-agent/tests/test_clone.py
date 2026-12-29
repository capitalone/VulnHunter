"""Tests for agent.clone: shallow_clone + repo-name derivation."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from agent import clone as clone_mod
from agent.clone import _derive_repo_name, shallow_clone


# ---------------------------------------------------------------------------
# _derive_repo_name
# ---------------------------------------------------------------------------


class TestDeriveRepoName:
    @pytest.mark.parametrize(
        "url,expected",
        [
            ("https://github.com/org/repo", "repo"),
            ("https://github.com/org/repo.git", "repo"),
            ("git@github.com:org/repo", "repo"),
            ("git@github.com:org/repo.git", "repo"),
            ("https://github.com/org/repo/", "repo"),
            # urlparse treats "#" as a fragment delimiter, so this URL's
            # path is "/org/repo!@" — only two special chars get
            # sanitized, not four.
            ("https://github.com/org/repo!@#$.git", "repo__"),
            ("", "repo"),
            ("https://github.com/", "repo"),
        ],
    )
    def test_derive(self, url: str, expected: str) -> None:
        assert _derive_repo_name(url) == expected


# ---------------------------------------------------------------------------
# shallow_clone
# ---------------------------------------------------------------------------


class _FakeCompleted:
    def __init__(self, returncode: int = 0) -> None:
        self.returncode = returncode
        self.stdout = ""
        self.stderr = ""


@pytest.fixture
def captured_runs(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Patch subprocess.run inside agent.clone and capture every call.

    Pins ``_GIT_EXECUTABLE = "git"`` so the legacy cmd-shape assertions
    keep passing — the Bandit-B607 hardening swaps cmd[0] from "git"
    to the absolute path resolved by shutil.which at module load.
    """
    calls: list[dict[str, Any]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> _FakeCompleted:
        calls.append({"cmd": cmd, "kwargs": kwargs})
        # Create the target directory so the clone is treated as success.
        target = Path(cmd[-1])
        target.mkdir(parents=True, exist_ok=True)
        return _FakeCompleted(returncode=0)

    monkeypatch.setattr(clone_mod, "_GIT_EXECUTABLE", "git")
    monkeypatch.setattr(clone_mod.subprocess, "run", fake_run)
    return calls


class TestShallowClone:
    def test_existing_dir_no_reclone_skips_subprocess(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        target = tmp_path / "myrepo"
        target.mkdir()
        called: list[Any] = []
        monkeypatch.setattr(
            clone_mod.subprocess, "run", lambda *a, **k: called.append(a) or _FakeCompleted(0)
        )
        out = shallow_clone(
            "https://github.com/org/myrepo", tmp_path, re_clone=False
        )
        assert out == target
        assert called == []

    def test_existing_dir_with_reclone_removes_and_runs(
        self,
        tmp_path: Path,
        captured_runs: list[dict[str, Any]],
    ) -> None:
        target = tmp_path / "myrepo"
        target.mkdir()
        (target / "marker.txt").write_text("old content")
        out = shallow_clone(
            "https://github.com/org/myrepo", tmp_path, re_clone=True
        )
        assert out == target
        assert len(captured_runs) == 1
        # The marker file from the previous "clone" must be gone.
        assert not (target / "marker.txt").exists()

    def test_subprocess_returns_zero_returns_path(
        self, tmp_path: Path, captured_runs: list[dict[str, Any]]
    ) -> None:
        out = shallow_clone(
            "https://github.com/org/myrepo", tmp_path
        )
        assert out == tmp_path / "myrepo"
        assert len(captured_runs) == 1

    def test_timeout_expired_cleanup_and_runtime_error(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def fake_run(cmd: list[str], **kwargs: Any) -> _FakeCompleted:
            target = Path(cmd[-1])
            target.mkdir(parents=True, exist_ok=True)
            raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 1))

        monkeypatch.setattr(clone_mod.subprocess, "run", fake_run)
        with pytest.raises(RuntimeError, match="timed out"):
            shallow_clone(
                "https://github.com/org/myrepo",
                tmp_path,
                timeout_seconds=1,
            )
        assert not (tmp_path / "myrepo").exists()

    def test_subprocess_nonzero_cleanup_and_runtime_error(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def fake_run(cmd: list[str], **kwargs: Any) -> _FakeCompleted:
            target = Path(cmd[-1])
            target.mkdir(parents=True, exist_ok=True)
            return _FakeCompleted(returncode=128)

        monkeypatch.setattr(clone_mod.subprocess, "run", fake_run)
        with pytest.raises(RuntimeError, match="git clone failed"):
            shallow_clone("https://github.com/org/myrepo", tmp_path)
        assert not (tmp_path / "myrepo").exists()

    def test_git_terminal_prompt_env_set(
        self, tmp_path: Path, captured_runs: list[dict[str, Any]]
    ) -> None:
        shallow_clone("https://github.com/org/myrepo", tmp_path)
        env = captured_runs[0]["kwargs"]["env"]
        assert env["GIT_TERMINAL_PROMPT"] == "0"

    def test_token_injected_when_host_matches(
        self, tmp_path: Path, captured_runs: list[dict[str, Any]]
    ) -> None:
        shallow_clone(
            "https://github.com/org/myrepo",
            tmp_path,
            github_token="ghp_secret",
            github_host="github.com",
        )
        cmd = captured_runs[0]["cmd"]
        # The injected URL is the second-to-last argument (target is last).
        injected_url = cmd[-2]
        assert "x-access-token:ghp_secret@github.com" in injected_url

    def test_token_scrubbed_from_origin_after_clone(
        self, tmp_path: Path, captured_runs: list[dict[str, Any]]
    ) -> None:
        """After a token-bearing clone, .git/config must not retain the token.

        We achieve this by running `git remote set-url origin <plain>`
        immediately after the clone succeeds, before the orchestrator
        ever sees the working tree. Verifies the second subprocess call
        is the scrub.
        """
        shallow_clone(
            "https://github.com/org/myrepo",
            tmp_path,
            github_token="ghp_secret",
            github_host="github.com",
        )
        # First call is the clone; second call must be the scrub.
        assert len(captured_runs) >= 2
        scrub_cmd = captured_runs[1]["cmd"]
        assert scrub_cmd[:3] == ["git", "remote", "set-url"]
        assert scrub_cmd[3] == "origin"
        # The URL we set is the *plain* one — no token, no x-access-token.
        assert scrub_cmd[4] == "https://github.com/org/myrepo"
        assert "ghp_secret" not in scrub_cmd[4]
        assert "x-access-token" not in scrub_cmd[4]

    def test_no_scrub_when_no_token_injected(
        self, tmp_path: Path, captured_runs: list[dict[str, Any]]
    ) -> None:
        """If we didn't inject a token, there's nothing to scrub."""
        shallow_clone(
            "https://github.com/org/myrepo",
            tmp_path,
            github_token="",  # no token
            github_host="github.com",
        )
        # Only the clone runs — no scrub.
        assert len(captured_runs) == 1
        assert captured_runs[0]["cmd"][:2] == ["git", "clone"]

    def test_token_not_injected_when_host_differs(
        self, tmp_path: Path, captured_runs: list[dict[str, Any]]
    ) -> None:
        shallow_clone(
            "https://gitlab.example.com/org/myrepo",
            tmp_path,
            github_token="ghp_secret",
            github_host="github.com",
        )
        cmd = captured_runs[0]["cmd"]
        injected_url = cmd[-2]
        assert "x-access-token" not in injected_url
        assert "ghp_secret" not in injected_url

    def test_url_redacted_in_error_message(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def fake_run(cmd: list[str], **kwargs: Any) -> _FakeCompleted:
            target = Path(cmd[-1])
            target.mkdir(parents=True, exist_ok=True)
            return _FakeCompleted(returncode=1)

        monkeypatch.setattr(clone_mod.subprocess, "run", fake_run)
        with pytest.raises(RuntimeError) as exc:
            shallow_clone(
                "https://user:secret@github.com/org/repo",
                tmp_path,
            )
        msg = str(exc.value)
        assert "secret" not in msg
        assert "***@github.com" in msg

    def test_url_redacted_in_timeout_error_message(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def fake_run(cmd: list[str], **kwargs: Any) -> _FakeCompleted:
            raise subprocess.TimeoutExpired(cmd, 1)

        monkeypatch.setattr(clone_mod.subprocess, "run", fake_run)
        with pytest.raises(RuntimeError) as exc:
            shallow_clone(
                "https://user:secret@github.com/org/repo",
                tmp_path,
                timeout_seconds=1,
            )
        assert "secret" not in str(exc.value)

    def test_git_not_on_path_raises_runtime_error(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """When ``_GIT_EXECUTABLE`` is None (git missing from PATH at
        module load), ``shallow_clone`` must raise a clear RuntimeError
        rather than letting an OSError surface from subprocess. Lock-
        down for the Bandit B607 hardening."""
        called: list[Any] = []

        def fake_run(*a: Any, **k: Any) -> Any:
            called.append(a)
            raise AssertionError("subprocess.run must not be called")

        monkeypatch.setattr(clone_mod, "_GIT_EXECUTABLE", None)
        monkeypatch.setattr(clone_mod.subprocess, "run", fake_run)
        with pytest.raises(RuntimeError, match="git not on PATH"):
            shallow_clone(
                "https://github.com/org/myrepo",
                tmp_path,
            )
        assert called == []

    def test_subprocess_receives_absolute_git_path(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The argv list passed to subprocess.run must start with the
        absolute path resolved at module load, not the bare 'git'
        string. Lock-down for Bandit B607."""
        captured: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs: Any) -> _FakeCompleted:
            captured.append(cmd)
            Path(cmd[-1]).mkdir(parents=True, exist_ok=True)
            return _FakeCompleted(returncode=0)

        monkeypatch.setattr(clone_mod, "_GIT_EXECUTABLE", "/usr/bin/git")
        monkeypatch.setattr(clone_mod.subprocess, "run", fake_run)
        shallow_clone(
            "https://github.com/org/myrepo",
            tmp_path,
        )
        assert captured[0][0] == "/usr/bin/git"
        assert captured[0][1] == "clone"


# ---------------------------------------------------------------------------
# Deadline and token scrub, against real git
# ---------------------------------------------------------------------------


_TOKEN = "ghp_secret"
_URL = "https://github.com/org/myrepo"


@pytest.fixture
def local_github(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Serve ``_URL``, with the token in it, from a local repository via git's
    ``url.<base>.insteadOf``, so real clone and scrub commands run offline."""
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    origin = tmp_path / "origin"
    subprocess.run(["git", "init", "-q", str(origin)], check=True)
    subprocess.run(
        ["git", "-C", str(origin), "-c", "user.name=t", "-c",
         "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "c"],
        check=True,
    )
    monkeypatch.setenv("GIT_CONFIG_COUNT", "2")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", f"url.{origin.as_uri()}.insteadOf")
    monkeypatch.setenv(
        "GIT_CONFIG_VALUE_0",
        f"https://x-access-token:{_TOKEN}@github.com/org/myrepo",
    )
    # The same repository without a token.
    monkeypatch.setenv("GIT_CONFIG_KEY_1", f"url.{origin.as_uri()}.insteadOf")
    monkeypatch.setenv("GIT_CONFIG_VALUE_1", _URL)


def _git_that(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, on_remote: str) -> None:
    """Swap in a git whose ``remote`` subcommand runs ``on_remote`` instead."""
    wrapper = tmp_path / "git-wrapper"
    wrapper.write_text(
        "#!/bin/sh\n"
        f'[ "$1" = remote ] && {on_remote}\n'
        f'exec {shlex.quote(shutil.which("git"))} "$@"\n'
    )
    wrapper.chmod(0o755)
    monkeypatch.setattr(clone_mod, "_GIT_EXECUTABLE", str(wrapper))


def _clone_with_token(tmp_path: Path, **kwargs: Any) -> Path:
    return shallow_clone(
        _URL, tmp_path / "clones", github_token=_TOKEN,
        github_host="github.com", **kwargs,
    )


@pytest.mark.usefixtures("local_github")
class TestPostCloneScrub:
    def test_token_is_gone_from_the_clone(self, tmp_path: Path) -> None:
        target = _clone_with_token(tmp_path, deadline=time.monotonic() + 60)

        config = (target / ".git" / "config").read_text()
        assert f"url = {_URL}\n" in config
        for path in (target / ".git").rglob("*"):
            if path.is_file():
                assert _TOKEN.encode() not in path.read_bytes(), path

    def test_clone_and_scrub_timeouts_fit_the_deadline(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        now = [1000.0]
        monkeypatch.setattr(clone_mod.time, "monotonic", lambda: now[0])
        real_run = subprocess.run
        timeouts: list[float] = []

        def timed_run(cmd: list[str], **kwargs: Any) -> Any:
            timeouts.append(kwargs.pop("timeout"))
            result = real_run(cmd, **kwargs)
            now[0] += 14.0  # the clone uses nearly all of its 15s
            return result

        monkeypatch.setattr(clone_mod.subprocess, "run", timed_run)
        _clone_with_token(tmp_path, deadline=1020.0)

        # clone: 20s left minus the 5s reserve; scrub: the 6s still left.
        assert timeouts == [15.0, 6.0]

    def test_hung_scrub_stops_at_the_deadline_and_deletes_the_clone(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _git_that(tmp_path, monkeypatch, "exec sleep 30")
        monkeypatch.setattr(clone_mod, "_SCRUB_RESERVE_SECONDS", 2)

        started = time.monotonic()
        with pytest.raises(RuntimeError, match="could not remove the token"):
            _clone_with_token(tmp_path, deadline=started + 4)

        # Without the deadline the scrub alone would be allowed 10s.
        assert time.monotonic() - started < 8
        assert not (tmp_path / "clones" / "myrepo").exists()

    def test_failed_scrub_deletes_the_clone(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _git_that(tmp_path, monkeypatch, "exit 1")

        with pytest.raises(RuntimeError, match="could not remove the token") as exc:
            _clone_with_token(tmp_path)

        assert _TOKEN not in str(exc.value)
        assert not (tmp_path / "clones" / "myrepo").exists()

    def test_checkout_that_cannot_be_deleted_is_never_reused(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        target = tmp_path / "clones" / "myrepo"
        with monkeypatch.context() as broken:
            _git_that(tmp_path, broken, "exit 1")
            broken.setattr(clone_mod.shutil, "rmtree", lambda *a, **k: None)
            with pytest.raises(RuntimeError, match="could not delete") as exc:
                _clone_with_token(tmp_path)

        assert "deleted the clone" not in str(exc.value)
        assert "Could not delete" in caplog.text
        assert _TOKEN in (target / ".git" / "config").read_text()
        # Later attempts, with or without a token, do not hand it out.
        with pytest.raises(RuntimeError, match="refusing to reuse"):
            _clone_with_token(tmp_path)
        with pytest.raises(RuntimeError, match="refusing to reuse"):
            shallow_clone(_URL, tmp_path / "clones")

        shutil.rmtree(target)  # by hand, as the error asks
        assert _clone_with_token(tmp_path) == target
        assert _TOKEN not in (target / ".git" / "config").read_text()
        assert _clone_with_token(tmp_path) == target  # reusable again

    def test_re_clone_replaces_an_unscrubbed_checkout(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        with monkeypatch.context() as broken:
            _git_that(tmp_path, broken, "exit 1")
            broken.setattr(clone_mod.shutil, "rmtree", lambda *a, **k: None)
            with pytest.raises(RuntimeError):
                _clone_with_token(tmp_path)

        target = _clone_with_token(tmp_path, re_clone=True)

        assert _TOKEN not in (target / ".git" / "config").read_text()
        assert _clone_with_token(tmp_path) == target

    def test_interrupted_clone_is_not_reused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The process stops between ``git clone`` and the scrub."""

        def killed(*args: Any, **kwargs: Any) -> None:
            raise KeyboardInterrupt

        with monkeypatch.context() as broken:
            broken.setattr(clone_mod, "_scrub_origin_url", killed)
            with pytest.raises(KeyboardInterrupt):
                _clone_with_token(tmp_path)

        with pytest.raises(RuntimeError, match="refusing to reuse"):
            _clone_with_token(tmp_path)

    def test_old_marker_does_not_block_a_later_tokenless_clone(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        with monkeypatch.context() as broken:
            _git_that(tmp_path, broken, "exit 1")
            broken.setattr(clone_mod.shutil, "rmtree", lambda *a, **k: None)
            with pytest.raises(RuntimeError):
                _clone_with_token(tmp_path)
        shutil.rmtree(tmp_path / "clones" / "myrepo")

        target = shallow_clone(_URL, tmp_path / "clones")

        assert shallow_clone(_URL, tmp_path / "clones") == target


class _Caller(threading.Thread):
    """Run one clone call in a background thread and record its outcome."""

    def __init__(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
        super().__init__(daemon=True)
        self._fn = fn
        self._args = args
        self._kwargs = kwargs
        self.finished = threading.Event()
        self.result: Path | None = None
        self.error: BaseException | None = None

    def run(self) -> None:
        try:
            self.result = self._fn(*self._args, **self._kwargs)
        except BaseException as exc:  # surfaced in the test thread by assertions
            self.error = exc
        finally:
            self.finished.set()


@pytest.mark.usefixtures("local_github")
class TestConcurrentCallers:
    """Two callers sharing one destination must not observe a half-made clone."""

    def test_in_progress_checkout_blocks_second_caller_until_scrubbed(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        target = tmp_path / "clones" / "myrepo"
        scrub_started = threading.Event()
        release_scrub = threading.Event()
        real_scrub = clone_mod._scrub_origin_url

        def blocked_scrub(*args: Any, **kwargs: Any) -> None:
            scrub_started.set()
            assert release_scrub.wait(5), "test timed out before releasing the scrub"
            real_scrub(*args, **kwargs)

        monkeypatch.setattr(clone_mod, "_scrub_origin_url", blocked_scrub)
        first = _Caller(_clone_with_token, tmp_path)
        first.start()
        second: _Caller | None = None
        try:
            assert scrub_started.wait(5), "first caller never reached the scrub"
            # The first checkout exists and still carries the token on disk.
            assert _TOKEN in (target / ".git" / "config").read_text()

            second = _Caller(shallow_clone, _URL, tmp_path / "clones")
            second.start()
            assert not second.finished.wait(0.3), (
                "second caller returned a checkout while the first caller was "
                "still scrubbing its token"
            )
            assert _TOKEN in (target / ".git" / "config").read_text()
        finally:
            release_scrub.set()
            first.join(5)
            if second is not None:
                second.join(5)

        assert first.error is None
        assert second is not None and second.error is None
        assert first.result == target
        assert second.result == target
        assert _TOKEN not in (target / ".git" / "config").read_text()

    def test_in_progress_marker_is_not_removed_as_stale(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Before the checkout directory exists, its marker is still live."""
        target = tmp_path / "clones" / "myrepo"
        marker = clone_mod._unscrubbed_marker(target)
        clone_started = threading.Event()
        release_clone = threading.Event()
        real_run = subprocess.run

        def blocking_clone(cmd: list[str], **kwargs: Any) -> Any:
            if cmd[1] == "clone" and not clone_started.is_set():
                clone_started.set()
                assert release_clone.wait(5), "test timed out before releasing the clone"
            return real_run(cmd, **kwargs)

        monkeypatch.setattr(clone_mod.subprocess, "run", blocking_clone)
        first = _Caller(_clone_with_token, tmp_path)
        first.start()
        second: _Caller | None = None
        try:
            assert clone_started.wait(5), "first caller never started git clone"
            assert marker.exists()
            assert not target.exists()

            second = _Caller(shallow_clone, _URL, tmp_path / "clones")
            second.start()
            assert not second.finished.wait(0.3), (
                "second caller ran while the first caller still owned the "
                "in-progress checkout marker"
            )
            assert marker.exists(), "second caller deleted the in-progress marker"
        finally:
            release_clone.set()
            first.join(5)
            if second is not None:
                second.join(5)

        assert first.error is None
        assert second is not None and second.error is None
        assert first.result == target
        assert second.result == target
        assert not marker.exists()
        assert _TOKEN not in (target / ".git" / "config").read_text()

    def test_failed_cleanup_blocks_concurrent_caller_and_is_not_reused(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        target = tmp_path / "clones" / "myrepo"
        _git_that(tmp_path, monkeypatch, "exit 1")
        monkeypatch.setattr(clone_mod.shutil, "rmtree", lambda *a, **k: None)
        cleanup_started = threading.Event()
        release_cleanup = threading.Event()
        real_discard = clone_mod._discard_clone

        def blocked_discard(path: Path) -> bool:
            cleanup_started.set()
            assert release_cleanup.wait(5), "test timed out before releasing cleanup"
            return real_discard(path)

        monkeypatch.setattr(clone_mod, "_discard_clone", blocked_discard)
        first = _Caller(_clone_with_token, tmp_path)
        first.start()
        second: _Caller | None = None
        try:
            assert cleanup_started.wait(5), "first caller never entered cleanup"
            assert _TOKEN in (target / ".git" / "config").read_text()

            second = _Caller(shallow_clone, _URL, tmp_path / "clones")
            second.start()
            assert not second.finished.wait(0.3), (
                "second caller acted while the first caller's failed cleanup "
                "was still in progress"
            )
        finally:
            release_cleanup.set()
            first.join(5)
            if second is not None:
                second.join(5)

        assert isinstance(first.error, RuntimeError)
        assert "could not remove the token" in str(first.error)
        assert isinstance(second.error, RuntimeError)
        assert "refusing to reuse" in str(second.error)
        # The unscrubbed checkout is still on disk with its marker intact.
        assert _TOKEN in (target / ".git" / "config").read_text()
        assert clone_mod._unscrubbed_marker(target).exists()
