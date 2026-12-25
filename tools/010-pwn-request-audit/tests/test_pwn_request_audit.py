"""Tests for pwn_request_audit. No network; fixtures are synthetic workflows."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import pwn_request_audit as pra  # noqa: E402

FIX = HERE / "fixtures"
WF = FIX / "vulnerable" / ".github" / "workflows"


def audit(path: Path) -> list[pra.Finding]:
    a = pra.Auditor()
    for f in pra.find_workflows([str(path)]):
        a.audit_file(f)
    return a.findings


def rules(findings: list[pra.Finding], file: str | None = None) -> set[tuple[str, str]]:
    return {(f.rule, f.severity) for f in findings if file is None or f.path.endswith(file)}


def audit_text(tmp_path: Path, text: str) -> list[pra.Finding]:
    p = tmp_path / "wf.yml"
    p.write_text(text, encoding="utf-8")
    return audit(p)


def test_artifact_derived_checkout_like_chained_e2e() -> None:
    found = audit(WF / "chained-e2e.yml")
    assert rules(found) == {("artifact-derived-checkout", "high")}
    f = found[0]
    assert f.job == "evals" and f.line == 28
    assert "EXAMPLE_API_KEY" in f.message and "runs 2 step(s)" in f.message and "workflow_run job" in f.message


def test_plugin_tests_flags_optout_gate_selfhosted_and_injection() -> None:
    got = rules(audit(WF / "plugin-tests.yml"))
    assert got == {
        ("unsafe-checkout-optout", "high"),
        ("untrusted-checkout", "high"),
        ("self-hosted-untrusted", "high"),
        ("expression-injection", "high"),
        ("spoofable-gate", "medium"),
    }


def test_agent_open_to_all_and_inspect_only_checkout() -> None:
    got = rules(audit(WF / "agent-review.yml"))
    assert ("agent-open-to-all", "high") in got
    # Nothing is run with `run:` after checkout, so it is medium, not high.
    assert ("untrusted-checkout", "medium") in got


def test_issue_comment_shell_fetch_dump_and_inherit() -> None:
    got = rules(audit(WF / "comment-run.yml"))
    assert got == {
        ("shell-pr-checkout", "high"),
        ("secrets-dump", "high"),
        ("inherit-in-privileged", "medium"),
    }


def test_artifact_unpacked_into_workspace() -> None:
    assert rules(audit(WF / "report.yml")) == {("artifact-in-workspace", "medium")}


def test_safe_fixtures_have_nothing_above_low() -> None:
    found = audit(FIX / "safe")
    assert all(f.severity in ("info", "low") for f in found), found
    # The guarded deploy job is still reported, at low.
    assert rules(found) == {("untrusted-checkout", "low")}


def test_pull_request_trigger_is_not_privileged(tmp_path: Path) -> None:
    found = audit_text(tmp_path, """
on: pull_request
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "${{ github.event.pull_request.title }}"
""")
    assert found == []


def test_on_list_and_refs_pull_ref(tmp_path: Path) -> None:
    found = audit_text(tmp_path, """
on: [push, issue_comment]
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: refs/pull/${{ github.event.issue.number }}/head
      - run: make
""")
    assert ("untrusted-checkout", "high") in rules(found)


def test_env_indirection_is_not_injection(tmp_path: Path) -> None:
    found = audit_text(tmp_path, """
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - run: echo "$BRANCH"
        env:
          BRANCH: ${{ github.event.workflow_run.head_branch }}
""")
    assert found == []


def test_step_output_from_download_in_same_job(tmp_path: Path) -> None:
    found = audit_text(tmp_path, """
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - id: dl
        run: gh run download ${{ github.event.workflow_run.id }} -n ctx
      - uses: actions/checkout@v7
        with:
          ref: ${{ steps.dl.outputs.sha }}
      - run: npm test
        env:
          K: ${{ secrets.K }}
""")
    assert ("artifact-derived-checkout", "high") in rules(found)


MULTI_HOP = """
on:
  workflow_run:
    workflows: [Trigger]
    types: [completed]
jobs:
  download:
    runs-on: ubuntu-latest
    outputs:
      sha: ${{ steps.r.outputs.sha }}
    steps:
      - uses: actions/download-artifact@v5
        with:
          name: ctx
          path: ctx
      - id: r
        run: echo "sha=$(cat ctx/sha)" >> "$GITHUB_OUTPUT"
  parse:
    needs: download
    runs-on: ubuntu-latest
    outputs:
      sha: ${{ steps.p.outputs.sha }}
    steps:
      - id: p
        env:
          SHA: ${{ needs.download.outputs.sha }}
        run: echo "sha=$SHA" >> "$GITHUB_OUTPUT"
%(approve)s
  e2e:
    needs: [parse%(needs)s]
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          ref: ${{ needs.parse.outputs.sha }}
      - run: npm ci && npm test
        env:
          KEY: ${{ secrets.KEY }}
"""


def test_taint_follows_job_outputs_across_hops(tmp_path: Path) -> None:
    found = audit_text(tmp_path, MULTI_HOP % {"approve": "", "needs": ""})
    hits = [f for f in found if f.rule == "artifact-derived-checkout"]
    assert len(hits) == 1 and hits[0].severity == "high" and hits[0].job == "e2e"
    assert "job 'parse'" in hits[0].message


def test_environment_gate_on_needed_job_lowers_severity(tmp_path: Path) -> None:
    approve = """  approve:
    needs: parse
    environment: fork-review
    runs-on: ubuntu-latest
    steps:
      - run: echo approved"""
    found = audit_text(tmp_path, MULTI_HOP % {"approve": approve, "needs": ", approve"})
    hits = [f for f in found if f.rule == "artifact-derived-checkout"]
    assert len(hits) == 1 and hits[0].severity == "low"
    assert "fork-review" in hits[0].message


def test_fetch_as_data_is_medium_checkout_is_high(tmp_path: Path) -> None:
    base = """
on: pull_request_target
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - run: |
          git fetch origin pull/${{ github.event.pull_request.number }}/head:pr
          %s
"""
    assert rules(audit_text(tmp_path, base % "git diff --stat main pr")) == {("shell-pr-fetch", "medium")}
    assert rules(audit_text(tmp_path, base % "git checkout pr && make")) == {("shell-pr-checkout", "high")}


def test_comment_command_with_author_check_is_quiet(tmp_path: Path) -> None:
    found = audit_text(tmp_path, """
on: issue_comment
jobs:
  t:
    if: contains(github.event.comment.body, '/assign') && github.event.comment.author_association == 'MEMBER'
    runs-on: ubuntu-latest
    steps:
      - run: gh issue edit "$N" --add-assignee "$U"
        env:
          N: ${{ github.event.issue.number }}
          U: ${{ github.event.comment.user.login }}
""")
    assert found == []


def test_guard_on_needed_job_carries_over_unless_always(tmp_path: Path) -> None:
    text = """
on: issue_comment
jobs:
  check:
    if: github.event.comment.author_association == 'OWNER'
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
  build:
    needs: check
    %s
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          ref: refs/pull/${{ github.event.issue.number }}/head
      - run: make
"""
    assert rules(audit_text(tmp_path, text % "")) == {("untrusted-checkout", "low")}
    assert rules(audit_text(tmp_path, text % "if: always()")) == {("untrusted-checkout", "high")}


def test_broken_yaml_is_reported_not_raised(tmp_path: Path) -> None:
    found = audit_text(tmp_path, "on: [\njobs: {")
    assert rules(found) == {("parse-error", "low")}


def test_cli_exit_codes_and_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert pra.main([str(FIX / "vulnerable"), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["scanned"] == 5
    assert len(data["findings"]) == 12
    assert {"severity", "rule", "path", "line", "job", "message"} <= set(data["findings"][0])
    assert data["findings"][0]["severity"] == "high"

    assert pra.main([str(FIX / "safe")]) == 0
    assert pra.main([str(FIX / "safe"), "--fail-on", "low"]) == 1
    capsys.readouterr()
    assert pra.main([str(FIX / "nope")]) == 2


def test_ignore_rule(capsys: pytest.CaptureFixture[str]) -> None:
    assert pra.main([str(WF / "report.yml"), "--ignore", "artifact-in-workspace"]) == 0
    assert "Summary: 0 high, 0 medium" in capsys.readouterr().out
