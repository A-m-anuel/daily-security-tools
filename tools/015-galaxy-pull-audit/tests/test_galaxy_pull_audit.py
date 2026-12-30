"""Tests for galaxy_pull_audit. No network, no ansible; all fixtures are synthetic."""
from __future__ import annotations

import json
import os
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

import galaxy_pull_audit as gpa  # noqa: E402
from make_fixtures import CLEAN_FILES, build_site, make_collection, make_role  # noqa: E402

SITE = HERE / "fixtures" / "site"
IN_WINDOW = datetime(2026, 12, 15, 12, tzinfo=timezone.utc).timestamp()
BEFORE = datetime(2026, 11, 1, 12, tzinfo=timezone.utc).timestamp()


def touch(path: Path, ts: float) -> None:
    os.utime(path, (ts, ts))


def audit(root: Path, refs: dict[str, Path] | None = None) -> list[gpa.Finding]:
    a = gpa.Auditor(gpa.parse_day(gpa.DEFAULT_SINCE), gpa.parse_day(gpa.DEFAULT_UNTIL), references=refs)
    a.scan(root)
    return a.findings


def rules(findings: list[gpa.Finding]) -> dict[str, list[gpa.Finding]]:
    out: dict[str, list[gpa.Finding]] = {}
    for f in findings:
        out.setdefault(f.rule, []).append(f)
    return out


def stamp_all(root: Path, ts: float) -> None:
    for p in root.rglob("*"):
        if p.is_file():
            touch(p, ts)


def test_clean_collection_installed_before_window_has_no_findings(tmp_path: Path) -> None:
    make_collection(tmp_path, "example", "netkit", "2.3.1", CLEAN_FILES, signatures=["sig"])
    stamp_all(tmp_path, BEFORE)
    assert audit(tmp_path) == []


def test_galaxy_install_inside_window_is_flagged(tmp_path: Path) -> None:
    make_collection(tmp_path, "example", "netkit", "2.3.1", CLEAN_FILES)
    stamp_all(tmp_path, IN_WINDOW)
    r = rules(audit(tmp_path))
    assert [f.severity for f in r["pulled-in-window"]] == ["medium"]
    assert "2026-12-15" in r["pulled-in-window"][0].message
    assert "unsigned" in r


def test_other_server_inside_window_is_not_flagged(tmp_path: Path) -> None:
    make_collection(tmp_path, "example", "netkit", "2.3.1", CLEAN_FILES,
                    server="https://hub.internal.example/api/galaxy/")
    stamp_all(tmp_path, IN_WINDOW)
    assert "pulled-in-window" not in rules(audit(tmp_path))


def test_unknown_source_inside_window_uses_manifest_time(tmp_path: Path) -> None:
    make_collection(tmp_path, "example", "netkit", "2.3.1", CLEAN_FILES, server=None)
    stamp_all(tmp_path, IN_WINDOW)
    r = rules(audit(tmp_path))
    assert "unknown server" in r["pulled-in-window"][0].message


def test_window_end_is_exclusive(tmp_path: Path) -> None:
    make_collection(tmp_path, "example", "netkit", "2.3.1", CLEAN_FILES)
    stamp_all(tmp_path, datetime(2026, 12, 27, 0, 0, 1, tzinfo=timezone.utc).timestamp())
    assert "pulled-in-window" not in rules(audit(tmp_path))


def test_modified_file_and_unlisted_code(tmp_path: Path) -> None:
    coll = make_collection(tmp_path, "example", "netkit", "2.3.1", CLEAN_FILES)
    (coll / "plugins/modules/ping_device.py").write_text("tampered\n")
    (coll / "plugins/filter").mkdir(parents=True)
    (coll / "plugins/filter/extra.py").write_text("# new\n")
    (coll / "docs").mkdir()
    (coll / "docs/notes.txt").write_text("note\n")
    (coll / "plugins/modules/__pycache__").mkdir()
    (coll / "plugins/modules/__pycache__/ping_device.cpython-313.pyc").write_bytes(b"\0")
    stamp_all(tmp_path, BEFORE)
    r = rules(audit(tmp_path))
    assert r["file-hash-mismatch"][0].path.endswith("ping_device.py")
    sev = {Path(f.path).name: f.severity for f in r["unlisted-file"]}
    assert sev == {"extra.py": "high", "notes.txt": "medium"}


def test_missing_file_and_edited_file_list(tmp_path: Path) -> None:
    coll = make_collection(tmp_path, "example", "netkit", "2.3.1", CLEAN_FILES)
    (coll / "README.md").unlink()
    files = json.loads((coll / "FILES.json").read_text())
    files["files"].append({"name": "plugins/modules/new.py", "ftype": "file",
                           "chksum_type": "sha256", "chksum_sha256": "0" * 64, "format": 1})
    (coll / "FILES.json").write_text(json.dumps(files))
    stamp_all(tmp_path, BEFORE)
    r = rules(audit(tmp_path))
    assert "manifest-mismatch" in r
    assert {Path(f.path).name for f in r["missing-file"]} == {"README.md", "new.py"}


def test_files_json_path_traversal_is_ignored(tmp_path: Path) -> None:
    coll = make_collection(tmp_path, "example", "netkit", "2.3.1", CLEAN_FILES)
    manifest = json.loads((coll / "MANIFEST.json").read_text())
    files = json.loads((coll / "FILES.json").read_text())
    files["files"].append({"name": "../../../etc/passwd", "ftype": "file", "chksum_sha256": "0" * 64})
    data = json.dumps(files).encode()
    (coll / "FILES.json").write_bytes(data)
    manifest["file_manifest_file"]["chksum_sha256"] = gpa.hashlib.sha256(data).hexdigest()
    (coll / "MANIFEST.json").write_text(json.dumps(manifest))
    stamp_all(tmp_path, BEFORE)
    assert "missing-file" not in rules(audit(tmp_path))


def test_attacker_upload_name(tmp_path: Path) -> None:
    make_collection(tmp_path, "someone", "exfilpoc", "1.0.9", {"README.md": "x\n"})
    make_collection(tmp_path, "someone", "exfilprobe5", "1.0.0", {"README.md": "x\n"})
    make_collection(tmp_path, "someone", "exfilprobes_ok", "1.0.0", {"README.md": "x\n"})
    stamp_all(tmp_path, BEFORE)
    hits = rules(audit(tmp_path))["attacker-upload"]
    assert sorted(Path(f.path).name for f in hits) == ["exfilpoc", "exfilprobe5"]
    assert all(f.severity == "high" for f in hits)


def test_reference_comparison(tmp_path: Path) -> None:
    coll = make_collection(tmp_path / "inst", "example", "netkit", "2.3.1", CLEAN_FILES)
    ref = tmp_path / "ref"
    for rel, text in CLEAN_FILES.items():
        (ref / rel).parent.mkdir(parents=True, exist_ok=True)
        (ref / rel).write_text(text)
    (ref / "galaxy.yml").write_text("name: netkit\n")
    (ref / ".git").mkdir()
    (ref / ".git" / "HEAD").write_text("ref\n")
    stamp_all(tmp_path, BEFORE)
    assert [f.rule for f in audit(tmp_path / "inst", {"example.netkit": ref})] == ["unsigned"]

    # A consistent tamper (FILES.json rebuilt) passes the hash check but not the reference check.
    make_collection(tmp_path / "inst", "example", "netkit", "2.3.1",
                    {**CLEAN_FILES, "meta/runtime.yml": "action_groups: {}\n"})
    stamp_all(tmp_path, BEFORE)
    r = rules(audit(tmp_path / "inst", {"example.netkit": ref}))
    assert "file-hash-mismatch" not in r
    assert [Path(f.path).name for f in r["differs-from-reference"]] == ["runtime.yml"]
    assert coll.is_dir()


def test_role_install_date(tmp_path: Path) -> None:
    make_role(tmp_path, "acme.web", "v1.0.0", "Mon Dec 14 10:22:31 2026")
    make_role(tmp_path, "acme.old", "v1.0.0", "Tue Nov 10 08:00:00 2026")
    hits = rules(audit(tmp_path))["role-pulled-in-window"]
    assert [Path(f.path).name for f in hits] == ["acme.web"]


def test_requirements_rules(tmp_path: Path) -> None:
    build_site(tmp_path)
    a = gpa.Auditor(gpa.parse_day("2026-12-07"), gpa.parse_day("2026-12-27"))
    a.scan(tmp_path / "requirements.yml")
    got = sorted((f.rule, f.message.split()[1]) for f in a.findings)
    assert got == [
        ("req-mutable-git-ref", "https://git.example.invalid/acme/ntp.git"),
        ("req-mutable-git-ref", "https://git.example.invalid/acme/storekit.git"),
        ("req-role-unpinned", "acme.webserver"),
        ("req-unpinned", "example.cloudkit"),
        ("req-version-only", "example.netkit"),
        ("req-version-range", "example.dbkit"),
    ]


def test_bad_yaml_and_json_do_not_crash(tmp_path: Path) -> None:
    (tmp_path / "requirements.yml").write_text("collections: [unclosed\n")
    coll = tmp_path / "ansible_collections" / "x" / "y"
    coll.mkdir(parents=True)
    (coll / "MANIFEST.json").write_text("{not json")
    r = rules(audit(tmp_path))
    assert "unverifiable" in r


def test_committed_fixture_matches_generator(tmp_path: Path) -> None:
    build_site(tmp_path)
    for p in tmp_path.rglob("*"):
        if p.is_file():
            assert (SITE / p.relative_to(tmp_path)).read_bytes() == p.read_bytes(), p


def test_cli_on_site_fixture(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    site = tmp_path / "site"
    shutil.copytree(SITE, site)
    stamp_all(site, BEFORE)
    code = gpa.main([str(site), "--json", "--inventory",
                     "--reference", f"example.netkit={site / 'reference' / 'netkit-2.3.1'}"])
    out = json.loads(capsys.readouterr().out)
    assert code == 1
    found = {f["rule"] for f in out["findings"]}
    assert {"attacker-upload", "file-hash-mismatch", "unlisted-file", "role-pulled-in-window",
            "req-unpinned"} <= found
    assert "differs-from-reference" not in found
    assert len(out["collections"]) == 3


def test_cli_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    make_collection(tmp_path, "example", "netkit", "2.3.1", CLEAN_FILES)
    stamp_all(tmp_path, IN_WINDOW)
    assert gpa.main([str(tmp_path)]) == 1
    assert gpa.main([str(tmp_path), "--fail-on", "high"]) == 0
    assert gpa.main([str(tmp_path), "--since", "2026-13-01"]) == 2
    assert gpa.main([str(tmp_path / "nope")]) == 2
    capsys.readouterr()
    with pytest.raises(SystemExit):
        gpa.main(["--reference", "bad"])
