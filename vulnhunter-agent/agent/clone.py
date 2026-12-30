"""Shallow-clone an arbitrary git URL into the configured clone base dir."""

from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import time
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlparse

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]
    import msvcrt
else:
    msvcrt = None  # type: ignore[assignment]

from ._url import inject_token, redact

logger = logging.getLogger(__name__)


# Resolve git's absolute path once at module load — kills Bandit B607
# at the subprocess call sites below. ``None`` when git is not on PATH;
# ``shallow_clone`` then raises a clear error rather than letting an
# OSError surface mid-operation.
_GIT_EXECUTABLE: str | None = shutil.which("git")

# A commit must be a hex SHA (7-40 chars). Anything else — including a
# leading-dash option payload — is refused before it reaches a git argv
# (CWE-88 argv option injection, CQ-1).
_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")

# Time limit for removing the token from a fresh clone's origin URL, and the
# part of a caller's deadline held back from ``git clone`` so that the removal
# still has time to run.
_SCRUB_TIMEOUT_SECONDS = 10
_SCRUB_RESERVE_SECONDS = 5


class CloneDeadlineError(RuntimeError):
    """Too little time was left before the deadline to start a clone."""


def _reject_option_like(value: str, what: str) -> None:
    """Refuse a value that git would parse as an option (leading '-').

    Guards against CWE-88 argv option injection: a URL or ref beginning
    with '-' (e.g. ``--upload-pack=<cmd>``) would be interpreted by git
    as an option rather than a positional argument.
    """
    if value.startswith("-"):
        raise RuntimeError(
            f"refusing {what} that looks like a git option: {value!r}"
        )


def _derive_repo_name(repo_url: str) -> str:
    """Extract a filesystem-safe repo name from a git URL."""
    parsed = urlparse(repo_url)
    # Handle both "https://host/org/repo(.git)" and "git@host:org/repo(.git)".
    path = parsed.path or repo_url
    last = path.rstrip("/").split("/")[-1]
    if last.endswith(".git"):
        last = last[:-4]
    last = re.sub(r"[^A-Za-z0-9._-]", "_", last)
    return last or "repo"


def _unscrubbed_marker(target: Path) -> Path:
    """Path of the file that says ``target``'s .git/config may hold a token.

    It is written before a token-bearing clone and removed once the token is
    scrubbed or the checkout is gone, so it also survives a killed process.
    """
    return target.with_name(f".{target.name}.token-not-scrubbed")


@contextmanager
def _destination_lock(target: Path) -> Iterator[None]:
    """Hold an exclusive lock for operations on one checkout destination.

    Reuse checks, checkout creation, token scrubbing and cleanup for the same
    destination are serialized across processes (and threads) so nobody can
    observe or unlink another caller's in-progress marker. The kernel releases
    the lock if the holder dies, so a crashed clone cannot wedge later scans;
    the lock file itself is left in place because unlinking it would let two
    callers lock different inodes for the same destination.
    """
    lock_path = target.with_name(f".{target.name}.clone-lock")
    with open(lock_path, "a+b") as handle:
        if fcntl is not None:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        else:  # pragma: no cover - Windows
            handle.seek(0)
            if not handle.read(1):
                handle.write(b"\0")
                handle.flush()
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        try:
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            else:  # pragma: no cover - Windows
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)


def _discard_clone(target: Path) -> bool:
    """Delete a clone that must not be used. Returns False, and logs, if the
    directory is still there; its marker is then kept to block reuse."""
    shutil.rmtree(target, ignore_errors=True)
    if target.exists():
        logger.error(
            "Could not delete %s. Its .git/config may contain credentials; "
            "delete it by hand.",
            target,
        )
        return False
    _unscrubbed_marker(target).unlink(missing_ok=True)
    return True


def shallow_clone(
    repo_url: str,
    clone_base_dir: str | os.PathLike[str],
    *,
    timeout_seconds: int = 300,
    re_clone: bool = False,
    github_token: str = "",
    github_host: str = "github.com",
    allowed_token_path_prefixes: Iterable[str] | None = None,
    deadline: float | None = None,
) -> Path:
    """Shallow-clone repo_url into <clone_base_dir>/<repo_name>.

    Returns the absolute path to the clone. If a clone already exists at the
    target path it is reused unless re_clone=True. Pass github_token to
    authenticate against a private GitHub repo whose host matches
    github_host; non-matching URLs are not rewritten.

    ``allowed_token_path_prefixes`` is forwarded to ``inject_token`` to scope
    token attachment by repo path (confused-deputy guard, CWE-441). ``None``
    (default) applies no path restriction — appropriate for the operator-
    supplied target repo; an iterable restricts token attachment to those
    authorized owner / owner-repo paths.

    ``deadline`` is a ``time.monotonic()`` value that bounds the git
    subprocesses run here, on top of ``timeout_seconds``. When a token is
    injected, ``_SCRUB_RESERVE_SECONDS`` of it are kept back from the clone
    for the scrub that follows. Raises ``CloneDeadlineError``, without
    starting git, if no time is left for the clone.

    A checkout whose token could not be scrubbed, and could not be deleted
    either, is never reused: ``RuntimeError`` is raised until it is deleted by
    hand (or ``re_clone=True`` removes it).

    Callers sharing a destination are serialized by ``_destination_lock`` for
    the whole operation, so an in-progress checkout is never handed out or
    mistaken for a reusable one.
    """
    base = Path(clone_base_dir).expanduser().resolve()
    base.mkdir(parents=True, exist_ok=True)
    target = base / _derive_repo_name(repo_url)
    with _destination_lock(target):
        return _shallow_clone_locked(
            repo_url,
            target,
            timeout_seconds=timeout_seconds,
            re_clone=re_clone,
            github_token=github_token,
            github_host=github_host,
            allowed_token_path_prefixes=allowed_token_path_prefixes,
            deadline=deadline,
        )


def _shallow_clone_locked(
    repo_url: str,
    target: Path,
    *,
    timeout_seconds: int,
    re_clone: bool,
    github_token: str,
    github_host: str,
    allowed_token_path_prefixes: Iterable[str] | None,
    deadline: float | None,
) -> Path:
    """Body of ``shallow_clone``; the caller must hold ``target``'s lock."""
    marker = _unscrubbed_marker(target)

    if target.exists():
        if not re_clone:
            if marker.exists():
                raise RuntimeError(
                    f"refusing to reuse {target}: its .git/config may contain "
                    "a token that was never removed. Delete the directory, "
                    "then retry."
                )
            logger.info("Reusing existing clone: %s", target)
            return target
        logger.info("Removing existing clone (re-clone requested): %s", target)
        shutil.rmtree(target)

    # We hold the destination lock and no checkout exists here, so any marker
    # left from an earlier checkout is stale.
    marker.unlink(missing_ok=True)

    logger.info("Cloning %s -> %s", redact(repo_url), target)
    # GIT_TERMINAL_PROMPT=0 makes git fail instead of hanging on a tty
    # credential prompt that would otherwise be hidden. We deliberately
    # leave GIT_ASKPASS and the user's credential.helper alone so the
    # macOS keychain / gh helper can still authenticate non-interactively.
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"

    effective_url = inject_token(
        repo_url,
        github_token,
        github_host,
        allowed_path_prefixes=allowed_token_path_prefixes,
    )
    if effective_url != repo_url:
        logger.info("  using configured GitHub token for %s", github_host)

    # CWE-88 guard: refuse a URL git would treat as an option, and pass a
    # '--' end-of-options separator so the URL is always a positional.
    _reject_option_like(effective_url, "clone URL")

    if _GIT_EXECUTABLE is None:
        raise RuntimeError("git not on PATH; cannot clone")

    clone_timeout: float = timeout_seconds
    if deadline is not None:
        time_left = deadline - time.monotonic()
        if effective_url != repo_url:
            time_left -= _SCRUB_RESERVE_SECONDS
        if time_left <= 0:
            raise CloneDeadlineError(
                f"not enough time left to clone: {redact(repo_url)}"
            )
        clone_timeout = min(clone_timeout, time_left)

    if effective_url != repo_url:
        try:
            marker.touch()
        except OSError as exc:
            raise RuntimeError(f"cannot write {marker}: {exc}") from exc

    try:
        # nosec B603 — argv is statically constructed ("clone --progress
        # --depth 1 --"); effective_url comes from the agent's own URL
        # validation + token injection; target is a Path the agent
        # owns. Absolute git path resolved at module load (kills B607).
        result = subprocess.run(  # nosec B603
            [_GIT_EXECUTABLE, "clone", "--progress", "--depth", "1", "--", effective_url, str(target)],
            text=True,
            timeout=clone_timeout,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        _discard_clone(target)
        raise RuntimeError(
            f"git clone timed out after {clone_timeout:g}s: {redact(repo_url)}"
        ) from exc

    if result.returncode != 0:
        _discard_clone(target)
        raise RuntimeError(
            f"git clone failed (exit {result.returncode}) for {redact(repo_url)}; "
            "see git output above"
        )

    if effective_url != repo_url:
        _scrub_origin_url(target, repo_url, env=env, deadline=deadline)
        marker.unlink(missing_ok=True)

    logger.info("Clone complete: %s", target)
    return target


def _scrub_origin_url(
    target: Path,
    repo_url: str,
    *,
    env: dict[str, str],
    deadline: float | None,
) -> None:
    """Strip the token from the remote URL stored in ``target``'s .git/config.

    Without this, any subsequent ``git remote get-url``, ``git config -l``, or
    ``cat .git/config`` inside the clone leaks the token into command output,
    which the orchestrator may dutifully read and log. We don't need the
    credential anymore: the depth=1 clone is the only network operation we'll
    ever do against this repo.

    If the URL can't be rewritten (git fails or times out), the clone is
    deleted and ``RuntimeError`` raised. The error says so if the deletion
    failed too.
    """
    timeout: float = _SCRUB_TIMEOUT_SECONDS
    if deadline is not None:
        # The clone left _SCRUB_RESERVE_SECONDS for this. The 1s floor only
        # matters if that was already used up (e.g. the host was suspended):
        # the scrub still gets to run.
        timeout = max(1.0, min(timeout, deadline - time.monotonic()))
    try:
        # nosec B603 — argv is static ("remote set-url origin"); repo_url
        # already passed the agent's URL validation upstream.
        scrub = subprocess.run(  # nosec B603
            [_GIT_EXECUTABLE, "remote", "set-url", "origin", repo_url],
            cwd=str(target),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        failure = type(exc).__name__
    else:
        if scrub.returncode == 0:
            return
        failure = f"exit {scrub.returncode}: {redact(scrub.stderr.strip())}"

    if _discard_clone(target):
        outcome = f"deleted the clone of {redact(repo_url)}"
    else:
        outcome = (
            f"could not delete {target}, which may still contain the token; "
            "delete it by hand"
        )
    raise RuntimeError(
        f"could not remove the token from the origin remote ({failure}); "
        f"{outcome}"
    )


def clone_at_commit(
    repo_url: str,
    clone_base_dir: str | os.PathLike[str],
    commit: str,
    *,
    timeout_seconds: int = 300,
    re_clone: bool = False,
    github_token: str = "",
    github_host: str = "github.com",
    allowed_token_path_prefixes: Iterable[str] | None = None,
) -> Path:
    """Shallow-clone repo_url and check out a specific commit SHA.

    Used by the verify-mode agent when ``--commit <sha>`` is supplied on
    the CLI. The fetch is depth-1 against the specific commit, so the
    working tree ends up containing exactly that commit's snapshot
    without pulling the full history.

    The current scanner always clones the default-branch HEAD via
    ``shallow_clone`` and never pins to a SHA — that's why this is a
    separate entry point rather than a parameter on the existing
    function.

    Raises ``RuntimeError`` if the fetch or checkout fails. Per design
    §8.1, we do **not** silently fall back to HEAD when the SHA is
    unreachable — the caller asked for a specific commit and a
    different one is the wrong answer.
    """
    if _GIT_EXECUTABLE is None:
        raise RuntimeError("git not on PATH; cannot clone")
    if not commit:
        raise ValueError("commit must be a non-empty SHA")
    # CQ-1 / CWE-88: a commit must be a hex SHA. This refuses a dash-leading
    # or metacharacter-bearing value before it reaches the fetch / checkout
    # argv.
    if not _COMMIT_SHA_RE.match(commit):
        raise ValueError(
            f"commit must be a 7-40 char hex SHA, got {commit!r}"
        )

    base = Path(clone_base_dir).expanduser().resolve()
    base.mkdir(parents=True, exist_ok=True)
    target = base / _derive_repo_name(repo_url)

    # Hold the destination lock across the clone, fetch and checkout so a
    # concurrent caller cannot reuse or remove the checkout mid-pin.
    with _destination_lock(target):
        # Step 1: ordinary shallow clone of the default branch.
        target = _shallow_clone_locked(
            repo_url,
            target,
            timeout_seconds=timeout_seconds,
            re_clone=re_clone,
            github_token=github_token,
            github_host=github_host,
            allowed_token_path_prefixes=allowed_token_path_prefixes,
            deadline=None,
        )

        # If the default-branch HEAD already happens to be the requested
        # commit, skip the extra fetch — common case when the issue closed
        # very recently and the fix is already on main.
        head_check = subprocess.run(  # nosec B603 — static argv, target is agent-owned Path
            [_GIT_EXECUTABLE, "rev-parse", "HEAD"],
            cwd=str(target),
            capture_output=True,
            text=True,
            timeout=10,
        )
        if head_check.returncode == 0 and head_check.stdout.strip() == commit:
            logger.info("Default HEAD already matches commit %s", commit[:12])
            return target

        # Step 2: fetch the specific commit shallowly. We need an
        # auth-bearing URL for the fetch in case the repo is private.
        env = os.environ.copy()
        env["GIT_TERMINAL_PROMPT"] = "0"
        effective_url = inject_token(
            repo_url,
            github_token,
            github_host,
            allowed_path_prefixes=allowed_token_path_prefixes,
        )

        logger.info("Fetching commit %s from %s", commit[:12], redact(repo_url))
        # CWE-88 guard: '--' end-of-options separator before the URL; commit is
        # already validated as a hex SHA above so it cannot be option-like.
        _reject_option_like(effective_url, "fetch URL")
        fetch = subprocess.run(  # nosec B603 — static argv, target is agent-owned Path
            [
                _GIT_EXECUTABLE,
                "fetch",
                "--depth",
                "1",
                "--",
                effective_url,
                commit,
            ],
            cwd=str(target),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
        if fetch.returncode != 0:
            raise RuntimeError(
                f"git fetch for commit {commit} failed (exit {fetch.returncode}) "
                f"on {redact(repo_url)}: {redact(fetch.stderr.strip())}"
            )

        # Step 3: check out FETCH_HEAD (which now points at the requested
        # commit) into the working tree. We deliberately don't move a
        # branch ref — detached HEAD is fine for verify reads.
        checkout = subprocess.run(  # nosec B603 — static argv, target is agent-owned Path
            [_GIT_EXECUTABLE, "checkout", "--detach", commit],
            cwd=str(target),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        if checkout.returncode != 0:
            raise RuntimeError(
                f"git checkout {commit} failed (exit {checkout.returncode}) "
                f"on {redact(repo_url)}: {redact(checkout.stderr.strip())}"
            )

        logger.info("Checked out commit %s in %s", commit[:12], target)
        return target
