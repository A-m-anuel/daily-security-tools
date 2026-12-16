"""Write the synthetic fixtures. Users, IDs and addresses are invented (RFC 2606 and 5737)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

HERE = Path(__file__).parent / "fixtures"
UA = "python-requests/2.32.5"


def audit(time: str, action: str, *, user: str = "", device: str = "", device_id: str = "",
          actor: str = "", agent: str = "", build: str = "", corr: str = "") -> dict[str, Any]:
    targets: list[dict[str, Any]] = []
    if device or device_id:
        props = [{"displayName": "DeviceOSVersion", "oldValue": "[]",
                  "newValue": f'["{build}"]'}] if build else []
        targets.append({"type": "Device", "id": device_id, "displayName": device,
                        "modifiedProperties": props})
    if user:
        targets.append({"type": "User", "id": None, "userPrincipalName": user,
                        "modifiedProperties": []})
    return {"activityDateTime": time, "activityDisplayName": action, "result": "success",
            "correlationId": corr,
            "initiatedBy": {"user": {"userPrincipalName": actor} if actor else None},
            "targetResources": targets,
            "additionalDetails": [{"key": "User-Agent", "value": agent}] if agent else []}


def signin(time: str, user: str, *, protocol: str = "none", device: str = "",
           error: int = 0, app: str = "Microsoft Authentication Broker") -> dict[str, Any]:
    return {"createdDateTime": time, "userPrincipalName": user, "appDisplayName": app,
            "ipAddress": "203.0.113.10", "authenticationProtocol": protocol,
            "originalTransferMethod": "none", "conditionalAccessStatus": "notApplied",
            "status": {"errorCode": error}, "deviceDetail": {"displayName": device}}


def register(time: str, user: str, device: str, device_id: str, **kw: str) -> list[dict[str, Any]]:
    return [audit(time, "Add device", device=device, device_id=device_id, corr=device_id, **kw),
            audit(time, "Register device", device=device, actor=user, corr=device_id, **kw)]


REVOKE = "Update StsRefreshTokenValidFrom Timestamp"
ANA, BEN, CAM, DEE = (f"{n}@example.com" for n in ("ana", "ben", "cam", "dee"))
ADMIN = "admin@example.com"
MH = "MH-00AA11BB22CC33DD"

AUDITS = [
    # ana: revoked, but the device stayed and was used again.
    *register("2026-11-10T09:00:20.1234567Z", ANA, "GraphSpy-Device", "id-ana", build="10.0.26100"),
    audit("2026-11-10T09:00:23Z", "Add Windows Hello for Business credential", user=ANA, actor=ANA),
    audit("2026-11-10T09:10:00Z", REVOKE, user=ANA, actor=ADMIN),
    # ben: cleaned up in the right order.
    *register("2026-11-11T10:00:00Z", BEN, MH, "id-ben", agent=UA),
    audit("2026-11-11T10:30:00Z", "Delete device", device=MH, device_id="id-ben", actor=ADMIN),
    audit("2026-11-11T10:31:00Z", REVOKE, user=BEN, actor=ADMIN),
    # cam: same device name as ben, never handled.
    *register("2026-11-11T11:00:00Z", CAM, MH, "id-cam", agent=UA),
    # dee: an ordinary new laptop.
    *register("2026-11-12T08:00:00Z", DEE, "LAPTOP-0042", "id-dee", build="10.0.26100.4349",
              agent="Dsreg/10.0 (Windows 10.0.26100.4349)"),
    audit("2026-11-12T08:01:00Z", "Add Windows Hello for Business credential", user=DEE, actor=DEE),
]
SIGNINS = [
    signin("2026-11-10T09:00:05Z", ANA, protocol="deviceCode"),
    signin("2026-11-10T15:30:00Z", ANA, device="GraphSpy-Device", app="Windows Sign In"),
    signin("2026-11-12T07:59:00Z", DEE),
]


def main() -> None:
    HERE.mkdir(exist_ok=True)
    (HERE / "audit.json").write_text(json.dumps({"value": AUDITS}, indent=1) + "\n")
    (HERE / "signins.json").write_text(json.dumps({"value": SIGNINS}, indent=1) + "\n")
    clean = [a for a in AUDITS if a["activityDateTime"].startswith("2026-11-12")]
    lines = [{"time": a["activityDateTime"], "operationName": a["activityDisplayName"],
              "category": "AuditLogs", "properties": a} for a in clean]
    lines += [{"time": s["createdDateTime"], "operationName": "Sign-in activity",
               "category": "SignInLogs", "properties": s} for s in SIGNINS[2:]]
    (HERE / "clean_azure_monitor.jsonl").write_text("".join(json.dumps(r) + "\n" for r in lines))


if __name__ == "__main__":
    main()
