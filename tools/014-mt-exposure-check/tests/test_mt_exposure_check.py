import gzip
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import mt_exposure_check as m  # noqa: E402

FIX = Path(__file__).resolve().parent / "fixtures"


def make_install(root: Path, version_line: str, files=("mt.cgi",), exe=()) -> Path:
    app = root / "cgi-bin" / "mt"
    (app / "lib").mkdir(parents=True)
    (app / "lib" / "MT.pm").write_text(f"package MT;\n{version_line}\n1;\n")
    for name in files:
        p = app / name
        p.write_text("#!/usr/bin/perl\n")
        os.chmod(p, 0o755 if name in exe else 0o644)
    return app


def rules(findings):
    return {f.rule for f in findings}


# ---- version parsing and judging

@pytest.mark.parametrize("text,expected", [
    ("$VERSION_ID = '9.3.1';", (9, 3, 1)),
    ('$PRODUCT_VERSION = "8.8";', (8, 8, 0)),
    ("$VERSION = '9.003002';", (9, 3, 2)),
    ("nothing here", None),
])
def test_parse_version(text, expected):
    assert m.parse_version(text) == expected


@pytest.mark.parametrize("version,rule", [
    ((9, 3, 1), "version-below-wizard-fix"),
    ((9, 3, 2), "version-below-dec22-fix"),
    ((9, 0, 12), "version-below-dec22-fix"),
    ((8, 8, 7), "version-below-wizard-fix"),
    ((7, 9, 4), "version-unsupported"),
    ((8, 4, 0), "version-unsupported"),
])
def test_judge_version_flags(version, rule):
    assert m.judge_version(version)[0] == rule


@pytest.mark.parametrize("version", [(9, 3, 3), (9, 0, 13), (8, 8, 9), (9, 4, 0), (10, 0, 0)])
def test_judge_version_fixed(version):
    assert m.judge_version(version) is None


# ---- filesystem scan

def test_scan_finds_wizard_and_old_version(tmp_path):
    make_install(tmp_path, "$VERSION_ID = '9.3.1';",
                 files=("mt.cgi", "mt-wizard.cgi", "mt-upgrade.cgi", "mt-data-api.cgi"),
                 exe=("mt.cgi", "mt-upgrade.cgi", "mt-data-api.cgi"))
    findings, meta = m.cmd_scan([str(tmp_path)])
    assert len(meta["installs"]) == 1
    assert rules(findings) == {"wizard-present", "oct-script-executable",
                               "data-api-enabled", "version-below-wizard-fix"}
    wiz = next(f for f in findings if f.rule == "wizard-present")
    assert wiz.severity == "critical" and wiz.detail["executable"] is False


def test_scan_wizard_without_exec_bit_still_critical(tmp_path):
    make_install(tmp_path, "$VERSION_ID = '9.3.3';", files=("mt.cgi", "mt-wizard.cgi"))
    findings, _ = m.cmd_scan([str(tmp_path)])
    assert rules(findings) == {"wizard-present"}


def test_scan_clean_install(tmp_path):
    make_install(tmp_path, "$VERSION_ID = '9.0.13';", files=("mt.cgi", "mt-upgrade.cgi"),
                 exe=("mt.cgi",))
    findings, meta = m.cmd_scan([str(tmp_path)])
    assert findings == [] and meta["installs"]
    assert m.main(["scan", str(tmp_path)]) == 0


def test_scan_unknown_version_is_info(tmp_path):
    make_install(tmp_path, "# version stripped", files=("mt.cgi",))
    findings, _ = m.cmd_scan([str(tmp_path)])
    assert [f.severity for f in findings] == ["info"]


def test_scan_no_install(tmp_path):
    (tmp_path / "index.html").write_text("hi")
    findings, meta = m.cmd_scan([str(tmp_path)])
    assert findings == [] and meta["installs"] == []


def test_scan_missing_dir_exit_2(tmp_path):
    assert m.main(["scan", str(tmp_path / "nope")]) == 2


# ---- logs

def test_logs_fixture():
    findings, meta = m.cmd_logs([str(FIX / "access.log")], set())
    by_rule = {}
    for f in findings:
        by_rule.setdefault(f.rule, []).append(f)
    wiz = sorted(f.severity for f in by_rule["wizard-request"])
    # GET 200 (high), POST 200 (critical), 404 probe (low), admin GET 200 (high)
    assert wiz == ["critical", "high", "high", "low"]
    assert len(by_rule["oct-script-request"]) == 1
    api = by_rule["data-api-client"]
    assert len(api) == 1 and api[0].detail == {"ip": "192.0.2.10", "requests": 2}
    assert meta == {"lines": 9, "parsed": 8}


def test_logs_allow_ip_and_gzip(tmp_path):
    gz = tmp_path / "access.log.gz"
    with gzip.open(gz, "wt") as fh:
        fh.write((FIX / "access.log").read_text())
    findings, _ = m.cmd_logs([str(gz)], {"10.0.0.5"})
    assert not any(f.detail.get("ip") == "10.0.0.5" for f in findings)
    assert sum(f.rule == "wizard-request" for f in findings) == 3


def test_logs_encoded_path_detected(tmp_path):
    log = tmp_path / "a.log"
    log.write_text('198.51.100.9 - - [24/Dec/2026:01:00:00 +0000] '
                   '"GET /mt/MT-WIZARD%2Ecgi HTTP/1.1" 200 10 "-" "x"\n')
    findings, _ = m.cmd_logs([str(log)], set())
    assert [f.rule for f in findings] == ["wizard-request"]


def test_cli_exit_codes_and_json(capsys):
    assert m.main(["--json", "logs", str(FIX / "access.log")]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["parsed"] == 8 and data["findings"]
    assert m.main(["logs", str(FIX / "clean.log")]) == 0
    assert m.main(["--fail-on", "low", "logs", str(FIX / "clean.log")]) == 1


def test_no_network_imports():
    src = (Path(m.__file__)).read_text()
    for mod in ("socket", "urllib.request", "http.client", "requests"):
        assert f"import {mod}" not in src
