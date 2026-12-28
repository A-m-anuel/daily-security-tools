"""Tests for tf_lock_audit. No network, no terraform binary; fixtures are synthetic."""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import tf_lock_audit as tla  # noqa: E402

FIX = HERE / "fixtures"


@pytest.fixture()
def risky(tmp_path: Path) -> Path:
    """Copy the risky repo and restore its .gitignore (stored under another name so
    that git still commits the fixture lock file)."""
    dest = tmp_path / "risky"
    shutil.copytree(FIX / "risky", dest)
    (dest / "dot-gitignore").rename(dest / ".gitignore")
    return dest


def audit(path: Path, holds: dict[str, str] | None = None, min_platforms: int = 1) -> list[tla.Finding]:
    a = tla.Auditor(holds, min_platforms)
    a.scan(path)
    return a.findings


def by_rule(findings: list[tla.Finding]) -> dict[str, list[tla.Finding]]:
    out: dict[str, list[tla.Finding]] = {}
    for f in findings:
        out.setdefault(f.rule, []).append(f)
    return out


def test_good_repo_is_clean() -> None:
    assert audit(FIX / "good") == []


def test_good_repo_cli_exit_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert tla.main([str(FIX / "good"), "--min-platforms", "1"]) == 0
    assert "No pinning gaps" in capsys.readouterr().out


def test_risky_repo_rules(risky: Path) -> None:
    rules = by_rule(audit(risky))
    expected = {"ci-init-upgrade", "lock-file-ignored", "lock-without-hashes", "provider-not-locked",
                "missing-lock-file", "unconstrained-provider", "unpinned-module",
                "single-platform-lock", "loose-module-version", "mutable-module-ref",
                "open-ended-constraint", "ci-init-not-readonly"}
    assert set(rules) == expected
    assert "hashicorp/google" in rules["provider-not-locked"][0].message
    assert rules["missing-lock-file"][0].path.endswith("staging")
    assert {f.message.split("'")[1] for f in rules["unconstrained-provider"]} == {
        "hashicorp/google", "hashicorp/random"}
    assert len(rules["unpinned-module"]) == 2


def test_child_module_without_backend_needs_no_lock(risky: Path) -> None:
    for f in audit(risky):
        assert "modules/network" not in f.path


def test_hold_list_flags_newer_lock(risky: Path) -> None:
    holds = tla.load_holds(FIX / "hold.txt")
    found = [f for f in audit(risky, holds) if f.rule == "version-above-hold"]
    assert len(found) == 1
    assert "6.21.0" in found[0].message and "6.20.0" in found[0].message


def test_hold_list_rejects_bad_line(tmp_path: Path) -> None:
    bad = tmp_path / "hold.txt"
    bad.write_text("hashicorp/aws 6.0\n")
    with pytest.raises(ValueError):
        tla.load_holds(bad)
    assert tla.main([str(FIX / "good"), "--hold", str(bad)]) == 2


def test_min_platforms_flags_thin_lock() -> None:
    found = by_rule(audit(FIX / "good", min_platforms=3))
    assert len(found["too-few-platforms"]) == 2


def test_gitignore_negation_unignores(tmp_path: Path) -> None:
    lock = tmp_path / "env" / tla.LOCK_NAME
    lock.parent.mkdir()
    lock.touch()
    gi = tmp_path / ".gitignore"
    assert tla.is_ignored(lock, gi, ["*.hcl"])
    assert not tla.is_ignored(lock, gi, ["*.hcl", "!.terraform.lock.hcl"])
    assert tla.is_ignored(lock, gi, ["**/.terraform.lock.hcl"])
    assert not tla.is_ignored(lock, gi, ["/other/.terraform.lock.hcl"])


def test_comments_do_not_hide_or_invent_blocks() -> None:
    text = '# provider "ghost" {}\nx = "a # not a comment"\n/* module "m" { } */\n'
    stripped = tla.strip_comments(text)
    assert "ghost" not in stripped and 'module "m"' not in stripped
    assert '"a # not a comment"' in stripped


def test_required_providers_forms() -> None:
    text = '''terraform {
      required_providers {
        aws = { source = "hashicorp/aws", version = "~> 6.0" }
        azurerm = "~> 4.0"
        acme = {
          source = "example.com/acme/acme"
        }
      }
    }'''
    got = {p.name: (p.source, p.version) for p in tla.parse_required_providers(text)}
    assert got == {"aws": ("hashicorp/aws", "~> 6.0"), "azurerm": ("hashicorp/azurerm", "~> 4.0"),
                   "acme": ("example.com/acme/acme", None)}


def test_lock_lookup_matches_short_and_full_sources() -> None:
    lock = tla.parse_lock((FIX / "good" / tla.LOCK_NAME).read_text())
    assert tla.lock_lookup(lock, "hashicorp/aws") is not None
    assert tla.lock_lookup(lock, "registry.terraform.io/hashicorp/aws") is not None
    assert tla.lock_lookup(lock, "registry.opentofu.org/hashicorp/aws") is None
    assert tla.lock_lookup(lock, "hashicorp/google") is None


@pytest.mark.parametrize("line,rule", [
    ("terraform init -upgrade", "ci-init-upgrade"),
    ("  - terraform -chdir=env/prod init -input=false -upgrade=true", "ci-init-upgrade"),
    ("terragrunt init", "ci-init-not-readonly"),
    ("terraform init -lockfile=readonly", None),
    ("# terraform init -upgrade", None),
    ("terraform plan -upgrade-notes", None),
])
def test_ci_init_lines(tmp_path: Path, line: str, rule: str | None) -> None:
    script = tmp_path / "ci.sh"
    script.write_text(line + "\n")
    a = tla.Auditor()
    a.check_ci(script)
    assert [f.rule for f in a.findings] == ([rule] if rule else [])


def test_cli_json_and_fail_on(risky: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert tla.main([str(risky), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data and {"rule", "severity", "path", "message"} <= set(data[0])
    assert data[0]["severity"] == "high"
    # Only low findings in a lone CI script: passes at the default threshold.
    assert tla.main([str(risky / "scripts")]) == 0
    assert tla.main([str(risky / "scripts"), "--fail-on", "low"]) == 1


def test_missing_path_is_usage_error(tmp_path: Path) -> None:
    assert tla.main([str(tmp_path / "nope")]) == 2
