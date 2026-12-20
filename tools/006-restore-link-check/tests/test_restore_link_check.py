from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path

import pytest

sys.path[:0] = [str(Path(__file__).parent), str(Path(__file__).parent.parent)]

import make_fixtures as mk  # noqa: E402
import restore_link_check as rlc  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"


def run(capsys: pytest.CaptureFixture[str], *args: object) -> tuple[int, dict]:
    code = rlc.main(["--json", *map(str, args)])
    out = capsys.readouterr().out
    return code, json.loads(out) if out else {}


def rules(report: dict) -> list[tuple[str, str]]:
    return [(f["rule"], f["path"]) for f in report["findings"]]


def image(tmp_path: Path, *layers: list[mk.Entry], volumes: list[str] | None = None) -> Path:
    path = tmp_path / "image.tar"
    path.write_bytes(mk.docker_archive([mk.make_tar(layer) for layer in layers], volumes))
    return path


def test_clean_image_passes(capsys):
    code, report = run(capsys, FIXTURES / "clean_image.tar")
    assert (code, report["findings"], report["warnings"]) == (0, [], [])
    assert report["links"] == 3


def test_volume_behind_two_links_is_critical(capsys):
    code, report = run(capsys, FIXTURES / "linked_volume.tar")
    assert code == 1
    assert rules(report) == [("mount-key", "/data"), ("split-link", "/data"),
                             ("split-link", "/srv/data")]
    assert report["findings"][0]["resolved"] == mk.MARKED


def test_every_platform_is_checked(capsys):
    code, report = run(capsys, FIXTURES / "multi_arch_oci.tar")
    assert code == 1 and len(report["subjects"]) == 2
    assert [f["subject"].endswith("(linux/arm64)") for f in report["findings"]] == [True]


def test_checkpoint_finds_link_made_at_runtime(capsys):
    code, report = run(capsys, FIXTURES / "checkpoint_runtime_link.tar.zst")
    assert code == 1
    assert rules(report)[0] == ("mount-key", "/var/cache/app/tmp")
    assert "example/app:1" in report["warnings"][0]


def test_checkpoint_needs_base_image(tmp_path, capsys):
    """The link is in the image and the mount is in the checkpoint."""
    checkpoint = tmp_path / "cp.tar"
    checkpoint.write_bytes(mk.checkpoint_archive([], ["/data"]))
    assert run(capsys, checkpoint)[0] == 0
    assert run(capsys, "--strict", checkpoint)[0] == 2
    code, report = run(capsys, "--base", FIXTURES / "linked_volume.tar", checkpoint)
    assert code == 1 and rules(report)[0] == ("mount-key", "/data") and not report["warnings"]


def test_checkpoint_deleted_files(tmp_path, capsys):
    checkpoint = tmp_path / "cp.tar"
    checkpoint.write_bytes(mk.checkpoint_archive([], ["/data"], ["/data", "/srv/data"]))
    assert run(capsys, "--strict", "--base", FIXTURES / "linked_volume.tar", checkpoint)[0] == 0


def test_checkpoint_without_rootfs_diff_warns(tmp_path, capsys):
    checkpoint = tmp_path / "cp.tar"
    checkpoint.write_bytes(mk.checkpoint_archive(None, []))
    _, report = run(capsys, "--base", FIXTURES / "clean_image.tar", checkpoint)
    assert "rootfs-diff.tar" in report["warnings"][0]


def test_checkpoint_packed_as_image(tmp_path, capsys):
    inner = mk.checkpoint_archive([("a", f"link:{mk.MARKED}")], ["/a"])
    path = tmp_path / "cp-image.tar"
    path.write_bytes(mk.oci_archive({"amd64": [gzip.compress(inner)]}))
    code, report = run(capsys, path)
    assert code == 1 and rules(report)[0] == ("mount-key", "/a")


def test_deleted_link_is_not_reported(tmp_path, capsys):
    bad = [("a", f"link:{mk.MARKED}"), ("d/b", f"link:{mk.MARKED}")]
    path = image(tmp_path, bad, [(".wh.a", "file:"), ("d/.wh..wh..opq", "file:"), ("d/c", "file:")])
    assert run(capsys, path) == (0, {"subjects": [f"{path} (example/app:1)"], "links": 0,
                                     "findings": [], "warnings": []})


def test_whiteout_does_not_hide_link_in_same_layer(tmp_path, capsys):
    path = image(tmp_path, [("a", "file:")], [("a", f"link:{mk.MARKED}"), (".wh.a", "file:")])
    assert run(capsys, path)[0] == 1


def test_link_written_through_linked_parent(tmp_path, capsys):
    path = image(tmp_path, [("usr/lib", "dir"), ("lib", "link:usr/lib")],
                 [("lib/a", f"link:{mk.MARKED}")])
    assert rules(run(capsys, path)[1]) == [("split-link", "/usr/lib/a")]


def test_hard_link_to_symlink(tmp_path, capsys):
    path = image(tmp_path, [("a", f"link:{mk.MARKED}"), ("b", "hard:a")])
    assert rules(run(capsys, path)[1]) == [("split-link", "/a"), ("split-link", "/b")]


def test_directory_name_reported_once(tmp_path, capsys):
    path = image(tmp_path, [("x]:y/z]:q", "file:"), ("x]:y/l", "link:z"), ("ok", "link:/etc")])
    assert rules(run(capsys, path)[1]) == [("split-name", "/x]:y")]
    assert run(capsys, "--fail-on", "high", path)[0] == 0
    assert run(capsys, "--fail-on", "high", "--mount", "/x]:y", path)[0] == 1


def test_link_whose_own_name_is_marked_resolves_away(tmp_path, capsys):
    assert run(capsys, image(tmp_path, [("x]:y", "link:/etc")]))[0] == 0


@pytest.mark.parametrize("path,expected", [
    ("/l/x", "/t/x"), ("/../../etc", "/etc"), ("/up/x", "/x"), ("/missing/y", "/missing/y"),
])
def test_resolve_stays_in_root(path, expected):
    rootfs = rlc.RootFS()
    rootfs.put("l", rlc.Node(target="/t"))
    rootfs.put("up", rlc.Node(target="../../.."))
    assert rootfs.resolve(path) == expected


def test_link_loop_ends(tmp_path, capsys):
    assert run(capsys, image(tmp_path, [("a", "link:b"), ("b", "link:a")]))[0] == 0


def test_plain_rootfs_directory_and_tar(tmp_path, capsys):
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc/hosts").symlink_to(mk.MARKED)
    code, report = run(capsys, root)
    assert code == 1 and rules(report)[0] == ("mount-key", "/etc/hosts")
    tar = tmp_path / "root.tar"
    tar.write_bytes(mk.make_tar([("./etc/hosts", f"link:{mk.MARKED}")]))
    assert rules(run(capsys, tar)[1])[0] == ("mount-key", "/etc/hosts")


def test_oci_layout_directory(tmp_path, capsys):
    import tarfile
    with tarfile.open(FIXTURES / "multi_arch_oci.tar") as tar:
        tar.extractall(tmp_path, filter="data")
    assert run(capsys, tmp_path)[0] == 1


def test_absent_platform_warns(tmp_path, capsys):
    path = tmp_path / "i.tar"
    path.write_bytes(mk.oci_archive({"amd64": [mk.make_tar([])]}, absent=("s390x",)))
    code, report = run(capsys, "--strict", path)
    assert code == 2 and "linux/s390x" in report["warnings"][0]


def damaged_header() -> bytes:
    data = bytearray(mk.make_tar([("a", "dir"), ("b", f"link:{mk.MARKED}")]))
    data[512 + 148] ^= 0x55  # checksum of the second header
    return bytes(data)


@pytest.mark.parametrize("content", [
    b"not a tar archive" * 100,
    damaged_header(),
    mk.make_tar([("a", "dir"), ("b", "dir")])[:1024],  # cut between two entries
    mk.zstandard.compress(b"\0" * 10240)[:-1],
    gzip.compress(mk.make_tar([("a", "dir")]))[:-12],
    (FIXTURES / "checkpoint_runtime_link.tar.zst").read_bytes()[:-20],
    mk.bundle({"manifest.json": b"{"}),
    mk.bundle({"manifest.json": b'[{"Layers": []}]'}),
    mk.bundle({"index.json": b'{"manifests": [{"digest": "sha256:../../etc"}]}'}),
    mk.bundle({"index.json": b'{"manifests": []}'}),
])
def test_unreadable_input_is_an_error_not_clean(tmp_path, capsys, content):
    path = tmp_path / "bad.tar"
    path.write_bytes(content)
    assert rlc.main([str(path)]) == 2
    assert "error:" in capsys.readouterr().err


def test_zstd_with_several_frames(tmp_path, capsys):
    data = mk.make_tar([("a", f"link:{mk.MARKED}")])
    path = tmp_path / "frames.tar.zst"
    path.write_bytes(mk.zstandard.compress(data[:300]) + mk.zstandard.compress(data[300:]))
    assert run(capsys, path)[0] == 1


def test_missing_file_and_size_limit(tmp_path, capsys):
    assert rlc.main([str(tmp_path / "nope.tar")]) == 2
    assert rlc.main(["--max-unpacked-gib", "0.000001",
                     str(FIXTURES / "checkpoint_runtime_link.tar.zst")]) == 2


def test_control_characters_are_escaped(tmp_path, capsys):
    path = image(tmp_path, [("a\x1b[2J", f"link:{mk.MARKED}")])
    assert rlc.main([str(path)]) == 1
    assert "\x1b" not in capsys.readouterr().out
