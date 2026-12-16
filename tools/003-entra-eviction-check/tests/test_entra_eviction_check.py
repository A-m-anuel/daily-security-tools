from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).parent
sys.path[:0] = [str(HERE.parent), str(HERE)]

import entra_eviction_check as tool  # noqa: E402
from make_fixtures import ADMIN, ANA, BEN, MH, REVOKE, audit, register, signin  # noqa: E402

FIX = HERE / "fixtures"
T = "2026-11-10T09:{:02d}:00Z"


def run(tmp_path: Path, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    path = tmp_path / "log.json"
    path.write_text(json.dumps(records))
    return tool.analyse(tool.load([str(path)]))


def attack(name: str = "Work PC") -> list[dict[str, Any]]:
    return [signin(T.format(0), ANA, protocol="deviceCode"),
            *register(T.format(1), ANA, name, "id-1")]


def test_fixture_verdicts() -> None:
    logs = tool.load([str(FIX / "audit.json"), str(FIX / "signins.json")])
    got = {f["users"][0]: (f["severity"], f["status"]) for f in tool.analyse(logs)}
    assert got == {"ana@example.com": ("critical", "false-eviction"),
                   "cam@example.com": ("high", "open"),
                   "ben@example.com": ("info", "evicted")}
    assert not logs.warnings


def test_false_eviction_lists_reuse_and_work_left() -> None:
    logs = tool.load([str(FIX / "audit.json"), str(FIX / "signins.json")])
    ana = tool.analyse(logs)[0]
    assert "registered 15s after a device code sign-in" in ana["signals"][0]
    assert any("signed in 1 time(s) after" in e for e in ana["evidence"])
    assert len(ana["todo"]) == 3


def test_device_code_alone_is_enough(tmp_path: Path) -> None:
    assert [f["status"] for f in run(tmp_path, attack())] == ["open"]


@pytest.mark.parametrize("change", [
    {"createdDateTime": "2026-11-10T07:00:00Z"},     # outside the window
    {"createdDateTime": "2026-11-10T09:05:00Z"},     # after the registration
    {"userPrincipalName": BEN},                      # someone else
    {"status": {"errorCode": 50199}},                # not successful
    {"authenticationProtocol": "oAuth2"},
])
def test_unrelated_sign_in_is_not_linked(tmp_path: Path, change: dict[str, Any]) -> None:
    records = attack()
    records[0].update(change)
    assert run(tmp_path, records) == []


def test_later_token_use_of_device_code_session_is_linked(tmp_path: Path) -> None:
    records = attack()
    records[0].update(authenticationProtocol="none", originalTransferMethod="deviceCodeFlow")
    assert len(run(tmp_path, records)) == 1


def test_password_reset_alone_is_false_eviction(tmp_path: Path) -> None:
    records = attack() + [audit(T.format(9), "Reset password", user=ANA, actor=ADMIN)]
    assert run(tmp_path, records)[0]["status"] == "false-eviction"


def test_revoke_before_deletion_is_incomplete(tmp_path: Path) -> None:
    records = attack() + [
        audit(T.format(5), REVOKE, user=ANA),
        audit(T.format(6), "Delete device", device="Work PC", device_id="id-1", actor=ADMIN)]
    finding = run(tmp_path, records)[0]
    assert (finding["status"], finding["todo"]) == (
        "incomplete", ["then revoke the user's sessions"])


def test_leftover_key_is_incomplete(tmp_path: Path) -> None:
    records = attack() + [
        audit(T.format(2), "Add Windows Hello for Business credential", user=ANA),
        audit(T.format(6), "Delete device", device="Work PC", device_id="id-1"),
        audit(T.format(7), REVOKE, user=ANA)]
    assert "Windows Hello" in run(tmp_path, records)[0]["todo"][0]
    records.append(audit(T.format(8), "Delete Windows Hello for Business credential", user=ANA))
    assert run(tmp_path, records)[0]["status"] == "evicted"


def test_restored_or_failed_deletion_does_not_count(tmp_path: Path) -> None:
    gone = audit(T.format(6), "Delete device", device="Work PC", device_id="id-1")
    back = audit(T.format(7), "Restore device", device="Work PC", device_id="id-1")
    assert run(tmp_path, attack() + [gone, back])[0]["status"] == "open"
    assert run(tmp_path, attack() + [{**gone, "result": "failure"}])[0]["status"] == "open"


def test_deleting_a_namesake_does_not_clear_the_other_device(tmp_path: Path) -> None:
    records = [*register(T.format(1), ANA, MH, "id-1"), *register(T.format(1), BEN, MH, "id-2"),
               audit(T.format(5), "Delete device", device=MH),
               audit(T.format(6), REVOKE, user=ANA)]
    found = {f["users"][0]: f for f in run(tmp_path, records)}
    assert found[ANA]["status"] == "false-eviction" and found[BEN]["status"] == "open"
    assert "do not say which one" in found[BEN]["evidence"][0]


def test_same_name_at_the_same_time_stays_two_devices(tmp_path: Path) -> None:
    add1, reg1 = register(T.format(1), ANA, MH, "id-1")
    add2, reg2 = register(T.format(1), BEN, MH, "id-2")
    for order in ([add1, reg1, add2, reg2], [add1, add2, reg2, reg1]):
        found = {f["users"][0]: f["ids"] for f in run(tmp_path, order)}
        assert found == {ANA: ["id-1"], BEN: ["id-2"]}
    for record in (add1, reg1, add2, reg2):
        record["correlationId"] = ""
    found = {f["users"][0]: f["ids"] for f in run(tmp_path, [add1, reg1, add2, reg2])}
    assert found == {ANA: ["id-1"], BEN: ["id-2"]}


def test_reuse_is_seen_when_sign_in_has_another_id_type(tmp_path: Path) -> None:
    later = signin(T.format(30), ANA, device="Work PC")
    later["deviceDetail"]["deviceId"] = "device-guid-not-object-id"
    records = attack() + [audit(T.format(9), REVOKE, user=ANA), later]
    assert any("signed in 1 time(s)" in e for e in run(tmp_path, records)[0]["evidence"])


def test_weak_signal_is_medium(tmp_path: Path) -> None:
    records = register(T.format(1), ANA, "Work PC", "id-1", build="10.0.19041.928")
    assert run(tmp_path, records)[0]["severity"] == "medium"


def test_blind_spots_are_reported(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    old = signin(T.format(0), ANA)
    for key in ("authenticationProtocol", "originalTransferMethod"):
        del old[key]
    path = tmp_path / "v1.json"
    path.write_text(json.dumps({"@odata.nextLink": "https://example.com/next", "value": [
        old, *register(T.format(1), ANA, "Work PC", "id-1")]}))
    assert tool.main([str(path)]) == 0
    err = capsys.readouterr().err
    assert "cut off" in err and "beta endpoint" in err
    assert tool.main([str(path), "--strict"]) == 2


def test_powershell_export_utf16_and_pascal_case(tmp_path: Path) -> None:
    def pascal(value: Any) -> Any:
        if isinstance(value, dict):
            return {k[0].upper() + k[1:]: pascal(v) for k, v in value.items()}
        return [pascal(v) for v in value] if isinstance(value, list) else value
    path = tmp_path / "ps.json"
    path.write_text(json.dumps(pascal(attack())), encoding="utf-16")
    assert len(tool.analyse(tool.load([str(path)]))) == 1


def test_control_characters_are_escaped() -> None:
    assert "\x1b" not in tool.safe("PC\x1b[2J")


def test_cli_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    both = [str(FIX / "audit.json"), str(FIX / "signins.json")]
    assert tool.main([*both, "--json"]) == 1
    assert len(json.loads(capsys.readouterr().out)["findings"]) == 3
    assert tool.main([str(FIX / "clean_azure_monitor.jsonl"), "--strict"]) == 0
    assert tool.main([str(FIX / "signins.json")]) == 2  # no audit log: never report clean
    bad = tmp_path / "bad.json"
    bad.write_text("{oops")
    assert tool.main([str(bad)]) == 2
    assert tool.main([str(tmp_path / "missing.json")]) == 2
