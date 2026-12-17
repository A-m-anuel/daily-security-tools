from __future__ import annotations

import gzip
import io
import json
import sys
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).parent
sys.path[:0] = [str(HERE.parent), str(HERE)]

import gc_token_trace as tool  # noqa: E402
from make_fixtures import CLUSTER_POD, CONTROLLER, DEV, GC, compromised, event, owned  # noqa: E402

FIX = HERE / "fixtures"


def run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, dict[str, Any]]:
    code = tool.main(["--json", *args])
    return code, json.loads(capsys.readouterr().out)


def write(tmp_path: Path, events: list[Any], name: str = "audit.jsonl") -> str:
    path = tmp_path / name
    path.write_text("".join(json.dumps(e) + "\n" for e in events))
    return str(path)


def kinds(report: dict[str, Any]) -> list[tuple[str, str]]:
    return [(f["kind"], f["severity"]) for f in report["findings"]]


THEFT = [("gc-proxy-request", "critical"), ("token-use", "critical"), ("crafted-owner", "high")]


def test_compromised_fixture(capsys: pytest.CaptureFixture[str]) -> None:
    code, report = run(capsys, str(FIX / "audit_compromised.jsonl"))
    assert code == 1 and kinds(report) == THEFT and not report["warnings"]
    proxy, use, owner = report["findings"]
    assert f"target written by {DEV} at 2026-12-10T08:55:00Z" in proxy["details"]
    assert any(d.startswith("1 write or Secret request(s)") for d in proxy["details"])
    assert CLUSTER_POD in use["title"] and use["details"][0].startswith("3 request(s)")
    assert DEV in owner["title"]


def test_healthy_fixture(capsys: pytest.CaptureFixture[str]) -> None:
    code, report = run(capsys, "--strict", str(FIX / "audit_healthy.jsonl"))
    assert code == 0 and not report["findings"] and not report["warnings"]
    assert report["summary"]["gc_source_addresses"] == [CONTROLLER]


def test_objects_fixture(capsys: pytest.CaptureFixture[str]) -> None:
    code, report = run(capsys, str(FIX / "objects.json"))
    assert code == 1 and kinds(report) == [("crafted-owner", "high")]
    assert report["summary"]["objects"] == 2


def test_fixtures_are_current() -> None:
    lines = (FIX / "audit_compromised.jsonl").read_text().splitlines()
    strip = lambda e: {k: v for k, v in e.items() if k != "auditID"}  # noqa: E731
    assert [strip(json.loads(line)) for line in lines] == [strip(e) for e in compromised()]


@pytest.mark.parametrize("status, severity", [
    ({"code": 422, "status": "Failure", "reason": "Invalid", "message": "ValidatingAdmissionPolicy denied"}, "high"),
    ({"code": 403}, "critical"),  # the attacker's backend picks this code
    ({"code": 503, "status": "Failure", "reason": "ServiceUnavailable", "message": "reset"}, "critical"),
])
def test_status_code_alone_is_not_a_refusal(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                            status: dict[str, Any], severity: str) -> None:
    events = [event("08:00:00", GC, "list", "pods"),
              event("09:00:00", GC, "get", "pods", "a", "p", "proxy", responseStatus=status)]
    _, report = run(capsys, write(tmp_path, events))
    assert kinds(report) == [("gc-proxy-request", severity)]


def test_stages_of_one_request_count_once(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    done = event("09:00:00", GC, "get", "pods", "a", "p", "proxy")
    _, report = run(capsys, write(tmp_path, [{**done, "stage": "RequestReceived"}, done]))
    assert kinds(report) == [("gc-proxy-request", "critical")]


def test_no_baseline_warns_instead_of_guessing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(tmp_path, compromised()[3:])
    _, report = run(capsys, path)
    assert kinds(report) == [("gc-proxy-request", "critical")]
    assert "--controller-ip" in report["warnings"][0]
    _, report = run(capsys, path, "--controller-ip", "192.0.2.0/24")
    assert kinds(report) == THEFT[:2] and not report["warnings"]


def test_controller_ip_finds_use_without_the_theft(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(tmp_path, [event("09:00:00", GC, "list", "pods", ip=CLUSTER_POD)])
    assert run(capsys, path)[0] == 0
    code, report = run(capsys, path, "--controller-ip", CONTROLLER)
    assert code == 1 and kinds(report) == [("token-use", "high")]


def test_only_last_source_address_is_trusted(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(tmp_path, [event("09:00:00", GC, "get", "secrets", "a", "s", ip=[CONTROLLER, CLUSTER_POD])])
    _, report = run(capsys, path, "--controller-ip", CONTROLLER)
    assert CLUSTER_POD in report["findings"][0]["title"]


def test_log_without_gc_requests_is_not_clean(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(tmp_path, [event("09:00:00", DEV, "get", "pods", "a", "p")])
    code, report = run(capsys, path)
    assert code == 0 and "no garbage collector requests" in report["warnings"][0]
    assert run(capsys, "--strict", path)[0] == 2


@pytest.mark.parametrize("name, unsafe", [
    ("a/b", True), ("a%b", True), (".", True), ("..", True), ("web.example", False), ("system:node", False), (None, False),
])
def test_owner_name_rule(name: Any, unsafe: bool) -> None:
    assert tool.unsafe_owner_name(name) is unsafe


@pytest.mark.parametrize("body", [
    owned("a/b"),
    [{"op": "add", "path": "/metadata/ownerReferences", "value": [{"name": "a/b"}]}],
    [{"op": "add", "path": "/metadata/ownerReferences/-", "value": {"name": "a/b"}}],
    [{"op": "replace", "path": "/metadata/ownerReferences/0/name", "value": "a/b"}],
    [{"op": "add", "path": "/metadata", "value": {"ownerReferences": [{"name": "a/b"}]}}],
])
def test_owner_in_objects_and_patches(body: Any) -> None:
    assert tool.unsafe_owners(body) == ["a/b"]


@pytest.mark.parametrize("wrap", [
    lambda es: json.dumps({"kind": "EventList", "items": es}, indent=2),
    lambda es: '{"kind": "EventList",\n"items": ' + json.dumps(es) + "}",
    lambda es: json.dumps(es),
    lambda es: json.dumps({"events": [{"message": json.dumps(e)} for e in es]}),
    lambda es: "\n".join(json.dumps({"properties": {"log": json.dumps(e)}}) for e in es),
    lambda es: "\n".join("2026-12-10T09:00:00Z " + json.dumps(e) for e in es),
])
def test_input_formats(tmp_path: Path, capsys: pytest.CaptureFixture[str], wrap: Any) -> None:
    path = tmp_path / "audit.json"
    path.write_text(wrap(compromised()))
    assert kinds(run(capsys, str(path))[1]) == THEFT


def test_gzip_and_stdin(tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    content = (FIX / "audit_compromised.jsonl").read_text()
    path = tmp_path / "audit.log.gz"
    path.write_bytes(gzip.compress(content.encode()))
    assert kinds(run(capsys, str(path))[1]) == THEFT
    monkeypatch.setattr("sys.stdin", io.StringIO(content))
    assert kinds(run(capsys, "-")[1]) == THEFT


def test_damaged_lines_are_reported(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    content = (FIX / "audit_compromised.jsonl").read_text()
    path = tmp_path / "cut.jsonl"
    path.write_text('{"auditID": "cut\n' + content + '{"auditID": "cu')
    _, report = run(capsys, str(path))
    assert kinds(report) == THEFT and "2 record(s)" in report["warnings"][0]


@pytest.mark.parametrize("content", ["", "hello\n", "{}\n", '{"a":\n', "[1, 2]"])
def test_unusable_input_is_an_error(tmp_path: Path, content: str) -> None:
    path = tmp_path / "x.json"
    path.write_text(content)
    assert tool.main([str(path)]) == 2
    assert tool.main([str(tmp_path / "missing.json")]) == 2


def test_text_output_escapes_control_characters(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    body = owned("a/\x1b[2Jb")
    path = write(tmp_path, [event("09:00:00", DEV, "create", "configmaps", "a", "n", requestObject=body)])
    assert tool.main([path]) == 1
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\\x1b[2Jb" in out
