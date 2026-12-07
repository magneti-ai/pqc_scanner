"""Regression test for is_github_url's bypass-resistance.

is_github_url is currently correct because it checks a literal string
*prefix* - "https://github.com/" etc. - rather than parsing the URL and
checking the host. That matters: a host-confusion string like
"https://github.com.evil.com/x" does NOT start with "https://github.com/"
(there's no "/" immediately after "github.com" in it), so it's correctly
rejected today.

This test exists to catch a *future* "improvement" that would reintroduce
an SSRF/host-confusion bug - e.g. switching to
`urlparse(s).netloc.endswith("github.com")`, which "github.com.evil.com"
WOULD pass. If this file ever needs editing to make a refactor pass, that
refactor has very likely made is_github_url's host-confusion resistance
worse, not better."""
from pqc_scanner.github import is_github_url


def test_accepts_https_github_urls():
    assert is_github_url("https://github.com/some-org/some-repo")
    assert is_github_url("https://github.com/some-org/some-repo.git")
    assert is_github_url("https://github.com/some-org/some-repo/tree/main")


def test_accepts_http_github_url():
    assert is_github_url("http://github.com/some-org/some-repo")


def test_accepts_ssh_style_git_at_github_url():
    assert is_github_url("git@github.com:some-org/some-repo.git")
    assert is_github_url("git@github.com:some-org/some-repo")


def test_rejects_host_confusion_subdomain_lookalike():
    # "github.com.evil.com" is a different host entirely; the literal
    # prefix check correctly has no "/" right after "github.com" here.
    assert not is_github_url("https://github.com.evil.com/some-org/some-repo")


def test_rejects_github_com_as_a_path_component_on_another_host():
    assert not is_github_url("https://evil.com/github.com/some-org/some-repo")


def test_rejects_lookalike_domain():
    assert not is_github_url("https://notgithub.com/some-org/some-repo")


def test_rejects_github_com_with_trailing_dot():
    # A trailing-dot FQDN ("github.com.") is a different literal string;
    # DNS would treat it as the same host, but the prefix check isn't DNS-
    # aware and correctly doesn't special-case it.
    assert not is_github_url("https://github.com./some-org/some-repo")


def test_rejects_other_schemes():
    assert not is_github_url("ftp://github.com/some-org/some-repo")
    assert not is_github_url("ssh://github.com/some-org/some-repo")


def test_rejects_bare_host_with_no_scheme():
    assert not is_github_url("github.com/some-org/some-repo")


def test_rejects_unrelated_string():
    assert not is_github_url("./my-local-project")
    assert not is_github_url("")
