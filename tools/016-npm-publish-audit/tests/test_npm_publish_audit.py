"""Tests for npm_publish_audit. No network, no npm; all fixtures are synthetic."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import npm_publish_audit as npa  # noqa: E402

REPO = HERE / "fixtures" / "repo"
CLEAN = HERE / "fixtures" / "clean"


def audit(root: Path, repo: str | None = "acme/monorepo") -> list[npa.Finding]:
    a = npa.Auditor(repo)
    a.scan(root)
    return a.findings


def by_rule(findings: list[npa.Finding]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for f in findings:
        out.setdefault(f.rule, []).append(f.path)
    return out


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


@pytest.fixture(scope="module")
def repo_rules() -> dict[str, list[str]]:
    return by_rule(audit(REPO))


def test_token_direct_publish(repo_rules: dict[str, list[str]]) -> None:
    assert ".github/workflows/release.yml:publish" in repo_rules["token-direct-publish"]
    assert ".gitlab-ci.yml:publish-npm" in repo_rules["token-direct-publish"]


def test_staged_publish_with_token_is_accepted(repo_rules: dict[str, list[str]]) -> None:
    flagged = [p for paths in repo_rules.values() for p in paths]
    assert not any("staged.yml" in p for p in flagged)


def test_runners(repo_rules: dict[str, list[str]]) -> None:
    assert ".github/workflows/release.yml:publish" in repo_rules["self-hosted-runner"]
    assert ".circleci/config.yml:publish" in repo_rules["self-hosted-runner"]
    assert repo_rules["runner-unverified"] == [".gitlab-ci.yml:publish-npm"]


def test_oidc_rules(repo_rules: dict[str, list[str]]) -> None:
    assert repo_rules["wrong-oidc-audience"] == [".gitlab-ci.yml:publish-oidc-wrong-aud"]
    assert ".gitlab-ci.yml:publish-oidc-wrong-aud" not in repo_rules["missing-oidc"]
    assert ".github/workflows/release.yml:publish" in repo_rules["missing-oidc"]
    assert ".github/workflows/reusable-publish.yml:publish" not in repo_rules["missing-oidc"]
    assert repo_rules["reusable-caller-no-id-token"] == [".github/workflows/call-release.yml:release"]


def test_versions(repo_rules: dict[str, list[str]]) -> None:
    assert set(repo_rules["node-too-old"]) == {".github/workflows/release.yml:publish", ".gitlab-ci.yml:publish-npm"}
    assert repo_rules["npm-too-old"] == [".gitlab-ci.yml:publish-oidc-wrong-aud"]
    assert ".gitlab-ci.yml:publish-npm" in repo_rules["npm-maybe-old"]


def test_shared_token_and_provenance(repo_rules: dict[str, list[str]]) -> None:
    assert set(repo_rules["shared-token"]) == {".github/workflows/release.yml:publish", ".gitlab-ci.yml:publish-npm"}
    assert repo_rules["provenance-disabled"] == [".github/workflows/release.yml:publish"]


def test_npmrc_literal_token_is_masked() -> None:
    findings = [f for f in audit(REPO) if f.rule == "npmrc-literal-token"]
    assert [f.path for f in findings] == [".npmrc:2"]
    assert "fake-literal-token" not in findings[0].message


def test_package_repository(repo_rules: dict[str, list[str]]) -> None:
    assert repo_rules["repo-url-mismatch"] == ["packages/web/package.json"]
    assert repo_rules["repo-url-missing"] == ["packages/cli/package.json"]
    flagged = [p for paths in repo_rules.values() for p in paths]
    assert not any("internal" in p for p in flagged) and "package.json" not in flagged


def test_clean_fixture_has_no_findings() -> None:
    assert audit(CLEAN) == []


def test_git_origin_is_used_when_no_repo_given(tmp_path: Path) -> None:
    write(tmp_path, ".git/config", '[remote "origin"]\n\turl = git@github.com:acme/tool.git\n')
    write(tmp_path, "package.json", json.dumps({"name": "tool", "repository": "github:acme/tool"}))
    assert audit(tmp_path, repo=None) == []
    write(tmp_path, "package.json", json.dumps({"name": "tool", "repository": "github:acme/Tool"}))
    assert by_rule(audit(tmp_path, repo=None)) == {"repo-url-mismatch": ["package.json"]}


@pytest.mark.parametrize("url,expected", [
    ("git+https://github.com/a/b.git", "https://github.com/a/b"),
    ("git@github.com:a/b.git", "https://github.com/a/b"),
    ("ssh://git@github.com/a/b", "https://github.com/a/b"),
    ("a/b", "https://github.com/a/b"),
    ("https://gitlab.com/g/sub/p", "https://gitlab.com/g/sub/p"),
])
def test_normalize_repo(url: str, expected: str) -> None:
    assert npa.normalize_repo(url) == expected


def test_install_detection_ignores_npm_self_upgrade() -> None:
    assert not npa.is_install("npm install -g npm@latest\nnpm publish")
    assert npa.is_install("npm ci")
    assert not npa.is_install("yarn npm publish")


def test_publish_action_and_runner_group(tmp_path: Path) -> None:
    write(tmp_path, ".github/workflows/p.yml", """
on: push
permissions: {id-token: write}
jobs:
  p:
    runs-on: {group: release-runners}
    steps:
      - uses: JS-DevTools/npm-publish@v3
        with:
          token: ${{ secrets.NPM_TOKEN }}
""")
    rules = by_rule(audit(tmp_path))
    assert rules["token-direct-publish"] == [".github/workflows/p.yml:p"]
    assert rules["runner-unverified"] == [".github/workflows/p.yml:p"]
    assert "missing-oidc" not in rules


def test_invalid_files_do_not_crash(tmp_path: Path) -> None:
    write(tmp_path, ".github/workflows/bad.yml", "jobs: [unclosed")
    write(tmp_path, "package.json", "{not json")
    assert by_rule(audit(tmp_path)) == {"unreadable": ["package.json"]}


def test_cli_exit_codes_and_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert npa.run([str(REPO), "--repo", "acme/monorepo", "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["publish_jobs"] == 6
    assert data["counts"]["high"] >= 5
    assert npa.run([str(CLEAN), "--repo", "acme/monorepo"]) == 0
    capsys.readouterr()
    assert npa.run([str(REPO / ".github/workflows/staged.yml"), "--fail-on", "info"]) == 0
    assert npa.run(["/nonexistent/path"]) == 2


def test_fail_on_threshold(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write(tmp_path, ".npmrc", "provenance=false\n")
    assert npa.run([str(tmp_path)]) == 0
    assert npa.run([str(tmp_path), "--fail-on", "info"]) == 1
