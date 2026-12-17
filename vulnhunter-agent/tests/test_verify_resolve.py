"""Unit tests for ``agent/verify_resolve.py`` — the pure-function pieces.

The git-touching pieces (``clone_target_repo``, ``clone_additional_repo``,
``stage_report``) are integration-level and need network access; we
cover their parameter wiring via a thin set of monkeypatched tests
rather than the real ``shallow_clone`` / ``download_named_report``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agent import verify_resolve
from agent.verify_resolve import (
    ResolveError,
    clone_additional_repo,
    clone_target_repo,
    repo_identity,
    resolve_repo_hint,
)


# ---------- repo_identity ---------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/org/repo",
        "https://github.com/org/repo.git",
        "https://github.com/Org/Repo/",
        "https://user@github.com:443/org/repo.git",
        "ssh://git@github.com/org/repo",
        "git@github.com:org/repo.git",
    ],
)
def test_repo_identity_collapses_spellings_of_one_repo(url: str) -> None:
    assert repo_identity(url) == "github.com/org/repo"


def test_repo_identity_keeps_a_non_default_port() -> None:
    # Two repos served on different ports of one host are different repos.
    assert repo_identity("https://git.example.com:8443/org/repo") != repo_identity(
        "https://git.example.com/org/repo"
    )
    assert repo_identity("https://git.example.com:8443/org/repo") == (
        "git.example.com:8443/org/repo"
    )


@pytest.mark.parametrize(
    "url",
    [
        "https://git.example.com:443/org/repo",
        "http://git.example.com:80/org/repo",
        "ssh://git@git.example.com:22/org/repo",
    ],
)
def test_repo_identity_drops_the_default_port_for_the_scheme(url: str) -> None:
    assert repo_identity(url) == "git.example.com/org/repo"


def test_repo_identity_keeps_path_case_on_hosts_not_known_case_insensitive() -> None:
    # A self-hosted forge may treat Org/Repo and org/repo as two repositories.
    assert repo_identity("https://git.example.com/Org/Repo") != repo_identity(
        "https://git.example.com/org/repo"
    )


def test_repo_identity_lowercases_path_on_the_configured_github_host() -> None:
    assert repo_identity(
        "https://ghe.example.com/Org/Repo", case_insensitive_hosts=("GHE.example.com",)
    ) == "ghe.example.com/org/repo"


@pytest.mark.parametrize(
    ("url", "hosts"),
    [
        ("https://github.com:9999/acme/shared-lib", ()),
        ("https://ghe.example.com:8443/acme/shared-lib", ("ghe.example.com",)),
    ],
)
def test_repo_identity_ignores_the_port_on_github_hosts(url: str, hosts: tuple[str, ...]) -> None:
    # A GitHub instance has one namespace; an odd-port spelling is the same
    # repo (it just fails to clone), so the #7 withdrawal of failed spellings
    # from ignored_hints keeps working.
    host = url.split("/")[2].split(":")[0]
    assert repo_identity(url, case_insensitive_hosts=hosts) == f"{host}/acme/shared-lib"


def test_repo_identity_keeps_ipv6_brackets_so_host_and_port_stay_apart() -> None:
    # urlparse drops the brackets, so without them "[2001:db8::1]:8443" (port
    # 8443) and "[2001:db8::1:8443]" (no port) would format to the same key.
    with_port = repo_identity("https://[2001:db8::1]:8443/org/repo")
    longer_host = repo_identity("https://[2001:db8::1:8443]/org/repo")
    assert with_port == "[2001:db8::1]:8443/org/repo"
    assert longer_host == "[2001:db8::1:8443]/org/repo"
    assert with_port != longer_host
    assert repo_identity("https://[2001:DB8::1]:443/org/repo") == "[2001:db8::1]/org/repo"


def test_repo_identity_distinguishes_repos_and_hosts() -> None:
    assert repo_identity("https://github.com/org/a") != repo_identity(
        "https://github.com/org/b"
    )
    assert repo_identity("https://github.com/org/a") != repo_identity(
        "https://ghe.example.com/org/a"
    )


# ---------- resolve_repo_hint -----------------------------------------------


# Updated for VULN-001: URL-shaped hints now pass through only when their
# host is in allowed_hosts (CWE-918 SSRF guard). A URL on a non-allow-listed
# host resolves to None instead of passing through unchanged.
@pytest.mark.parametrize(
    "hint",
    [
        "https://github.com/foo/bar",
        "https://github.com/foo/bar.git",
        "git@github.com:foo/bar.git",
        "ssh://git@github.com/foo/bar.git",
    ],
)
def test_resolve_repo_hint_passes_through_allowed_host_urls(hint: str) -> None:
    assert resolve_repo_hint(hint, aliases={}, allowed_hosts=("github.com",)) == hint


# Updated for VULN-001: a URL on a host outside the allow-list must not resolve.
def test_resolve_repo_hint_rejects_non_allowlisted_host_url() -> None:
    assert (
        resolve_repo_hint(
            "http://example.com/foo/bar.git", aliases={}, allowed_hosts=("github.com",)
        )
        is None
    )


def test_resolve_repo_hint_resolves_via_alias() -> None:
    aliases = {
        "platform-validators": "https://github.com/org/platform-validators.git",
        "shared-libs": "https://github.com/org/shared-libs.git",
    }
    assert (
        resolve_repo_hint("platform-validators", aliases)
        == "https://github.com/org/platform-validators.git"
    )


@pytest.mark.parametrize(
    "hint",
    [
        "platform-validators",         # alias not in dict → None
        "../sibling-repo",              # path-like, not an alias
        "github.com/org/repo",          # missing scheme → not a URL match
        "some-bare-name",               # no scheme, no alias
        "",                             # empty
        "   ",                          # whitespace
    ],
)
def test_resolve_repo_hint_unresolvable_returns_none(hint: str) -> None:
    # No aliases configured for any of these.
    assert resolve_repo_hint(hint, aliases={}) is None


def test_resolve_repo_hint_does_not_infer_org_from_target() -> None:
    """Design §8.3: no same-org inference. A bare 'platform-validators'
    must NOT resolve to e.g. 'https://github.com/<target-org>/platform-validators'
    even when there's an obvious-looking org to borrow from. The
    function takes no target-org parameter, so this is structural —
    the test just documents the property."""
    # Even with an alias present for a different name, the bare hint
    # doesn't resolve.
    aliases = {"other-name": "https://github.com/org/other.git"}
    assert resolve_repo_hint("platform-validators", aliases) is None


def test_resolve_repo_hint_handles_whitespace_padding() -> None:
    """Hints may arrive with surrounding whitespace from the verifier's
    free-form payload; .strip() normalizes."""
    aliases = {"foo": "https://github.com/org/foo.git"}
    assert (
        resolve_repo_hint("  foo  ", aliases)
        == "https://github.com/org/foo.git"
    )


# ---------- is_alias_hint ---------------------------------------------------


def test_is_alias_hint_matches_resolve_repo_hint_alias_strategy() -> None:
    """True exactly when ``resolve_repo_hint`` would resolve via an alias:
    an exact (whitespace-trimmed) key that is not URL-shaped."""
    aliases = {
        "foo": "https://github.com/org/foo.git",
        "org/bar": "https://github.com/org/bar",
        # URL-shaped keys never resolve as aliases (strategy 1 wins).
        "https://github.com/org/baz": "https://github.com/org/baz.git",
    }
    is_alias_hint = verify_resolve.is_alias_hint
    assert is_alias_hint("foo", aliases)
    assert is_alias_hint("  foo  ", aliases)
    assert is_alias_hint("org/bar", aliases)
    assert not is_alias_hint("Foo", aliases)
    assert not is_alias_hint("https://github.com/org/foo", aliases)
    assert not is_alias_hint("https://github.com/org/baz", aliases)
    assert not is_alias_hint("", aliases)
    assert not is_alias_hint("foo", {})


# ---------- clone_additional_repo (wiring with monkeypatch) ----------------


def test_clone_additional_repo_calls_shallow_clone_with_args(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict = {}

    def fake_shallow_clone(repo_url, clone_base_dir, **kwargs):
        captured["repo_url"] = repo_url
        captured["clone_base_dir"] = Path(clone_base_dir)
        captured["kwargs"] = kwargs
        return Path(clone_base_dir) / "fake"

    monkeypatch.setattr(verify_resolve, "shallow_clone", fake_shallow_clone)

    out = clone_additional_repo(
        "https://github.com/x/y.git",
        tmp_path / "extras",
        github_token="tok",
        github_host="github.com",
        timeout_seconds=42,
    )
    assert out == tmp_path / "extras" / "fake"
    assert captured["repo_url"] == "https://github.com/x/y.git"
    assert captured["clone_base_dir"] == tmp_path / "extras"
    assert captured["kwargs"]["github_token"] == "tok"
    assert captured["kwargs"]["github_host"] == "github.com"
    assert captured["kwargs"]["timeout_seconds"] == 42


def test_clone_additional_repo_wraps_runtime_error_as_resolve_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_shallow_clone(*a, **kw):
        raise RuntimeError("simulated clone failure")

    monkeypatch.setattr(verify_resolve, "shallow_clone", fake_shallow_clone)

    with pytest.raises(ResolveError, match="simulated clone failure"):
        clone_additional_repo(
            "https://github.com/x/y.git",
            tmp_path / "extras",
            github_token="",
            github_host="github.com",
            timeout_seconds=1,
        )


# ---------- clone_target_repo ----------------------------------------------


def test_clone_target_repo_uses_shallow_clone_when_no_commit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    called: dict = {}

    def fake_shallow_clone(repo_url, clone_base_dir, **kwargs):
        called["shallow"] = True
        return Path(clone_base_dir) / "x"

    def fake_clone_at_commit(*a, **kw):
        called["pinned"] = True
        return Path(a[1]) / "x"

    monkeypatch.setattr(verify_resolve, "shallow_clone", fake_shallow_clone)
    monkeypatch.setattr(verify_resolve, "clone_at_commit", fake_clone_at_commit)

    clone_target_repo(
        "https://github.com/x/y.git",
        tmp_path / "target",
        commit=None,
        github_token="",
        github_host="github.com",
        timeout_seconds=10,
    )
    assert called == {"shallow": True}


def test_clone_target_repo_uses_clone_at_commit_when_commit_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    called: dict = {}

    def fake_shallow_clone(*a, **kw):
        called["shallow"] = True
        return Path(a[1]) / "x"

    def fake_clone_at_commit(repo_url, clone_base_dir, commit, **kwargs):
        called["pinned"] = True
        called["commit"] = commit
        return Path(clone_base_dir) / "x"

    monkeypatch.setattr(verify_resolve, "shallow_clone", fake_shallow_clone)
    monkeypatch.setattr(verify_resolve, "clone_at_commit", fake_clone_at_commit)

    clone_target_repo(
        "https://github.com/x/y.git",
        tmp_path / "target",
        commit="abc1234",
        github_token="",
        github_host="github.com",
        timeout_seconds=10,
    )
    assert called == {"pinned": True, "commit": "abc1234"}


def test_clone_target_repo_wraps_runtime_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_shallow_clone(*a, **kw):
        raise RuntimeError("nope")

    monkeypatch.setattr(verify_resolve, "shallow_clone", fake_shallow_clone)

    with pytest.raises(ResolveError, match="nope"):
        clone_target_repo(
            "https://github.com/x/y.git",
            tmp_path / "target",
            commit=None,
            github_token="",
            github_host="github.com",
            timeout_seconds=10,
        )
