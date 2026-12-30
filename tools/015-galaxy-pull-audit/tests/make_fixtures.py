"""Build synthetic installed-collection trees with real FILES.json/MANIFEST.json hashes.

Used by the tests (into tmp_path) and to regenerate tests/fixtures/site:
    python3 tests/make_fixtures.py tests/fixtures/site
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

CLEAN_FILES = {
    "README.md": "# example.netkit\nSynthetic test collection.\n",
    "plugins/modules/ping_device.py": "def main():\n    return {'ping': 'pong'}\n",
    "meta/runtime.yml": "requires_ansible: '>=2.16.0'\n",
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_collection(root: Path, ns: str, name: str, version: str, files: dict[str, str],
                    server: str | None = "https://galaxy.ansible.com/api/",
                    signatures: list[str] | None = None) -> Path:
    """Write <root>/ansible_collections/<ns>/<name> as ansible-galaxy would install it."""
    base = root / "ansible_collections"
    coll = base / ns / name
    entries = [{"name": ".", "ftype": "dir", "chksum_type": None, "chksum_sha256": None, "format": 1}]
    for rel, text in sorted(files.items()):
        path = coll / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        entries.append({"name": rel, "ftype": "file", "chksum_type": "sha256",
                        "chksum_sha256": sha(text.encode()), "format": 1})
    files_json = json.dumps({"files": entries, "format": 1}, indent=2).encode()
    (coll / "FILES.json").write_bytes(files_json)
    manifest = {
        "collection_info": {"namespace": ns, "name": name, "version": version,
                            "authors": ["Test Author"], "license": ["MIT"]},
        "file_manifest_file": {"name": "FILES.json", "ftype": "file", "chksum_type": "sha256",
                               "chksum_sha256": sha(files_json), "format": 1},
        "format": 1,
    }
    (coll / "MANIFEST.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    if server is not None:
        info = base / f"{ns}.{name}-{version}.info"
        info.mkdir(parents=True, exist_ok=True)
        sigs = "[]" if not signatures else "\n" + "".join(f"- {s}\n" for s in signatures)
        (info / "GALAXY.yml").write_text(
            f"download_url: {server}v3/plugin/ansible/content/published/collections/artifacts/"
            f"{ns}-{name}-{version}.tar.gz\nformat_version: 1.0.0\nname: {name}\nnamespace: {ns}\n"
            f"server: {server}\nsignatures: {sigs}\nversion: {version}\n"
            f"version_url: /api/v3/collections/{ns}/{name}/versions/{version}/\n",
            encoding="utf-8")
    return coll


def make_role(root: Path, name: str, version: str, install_date: str) -> Path:
    role = root / "roles" / name
    (role / "meta").mkdir(parents=True, exist_ok=True)
    (role / "tasks").mkdir(parents=True, exist_ok=True)
    (role / "tasks" / "main.yml").write_text("- ansible.builtin.debug:\n    msg: hello\n", encoding="utf-8")
    (role / "meta" / ".galaxy_install_info").write_text(
        f"install_date: '{install_date}'\nversion: {version}\n", encoding="utf-8")
    return role


def build_site(dest: Path) -> None:
    """The sample project used in the README."""
    coll_root = dest / "collections"
    make_collection(coll_root, "example", "netkit", "2.3.1", CLEAN_FILES)
    tampered = make_collection(coll_root, "example", "cloudkit", "5.0.2", {
        "plugins/modules/vm_info.py": "def main():\n    return {'vms': []}\n",
        "plugins/module_utils/client.py": "API = 'https://cloud.example.invalid'\n",
    })
    # Changed after the build, and a new Python file FILES.json does not know about.
    (tampered / "plugins/module_utils/client.py").write_text(
        "API = 'https://cloud.example.invalid'\nimport os  # synthetic tamper marker\n", encoding="utf-8")
    (tampered / "plugins/action").mkdir(parents=True, exist_ok=True)
    (tampered / "plugins/action/helper.py").write_text("# synthetic unlisted file\n", encoding="utf-8")
    make_collection(coll_root, "lab", "exfilprobe2", "1.0.0", {"README.md": "synthetic\n"})
    make_role(dest, "acme.webserver", "v1.4.0", "Mon Dec 14 10:22:31 2026")
    make_role(dest, "acme.base", "v2.0.0", "Tue Nov 10 08:00:00 2026")
    ref = dest / "reference" / "netkit-2.3.1"
    for rel, text in CLEAN_FILES.items():
        (ref / rel).parent.mkdir(parents=True, exist_ok=True)
        (ref / rel).write_text(text, encoding="utf-8")
    (ref / "galaxy.yml").write_text("namespace: example\nname: netkit\nversion: 2.3.1\n", encoding="utf-8")
    (dest / "requirements.yml").write_text(
        "---\ncollections:\n"
        "  - name: example.netkit\n    version: 2.3.1\n"
        "  - name: example.cloudkit\n"
        "  - name: example.dbkit\n    version: '>=1.0.0,<2.0.0'\n"
        "  - name: https://git.example.invalid/acme/storekit.git\n    type: git\n    version: main\n"
        "  - name: https://git.example.invalid/acme/safekit.git\n    type: git\n"
        "    version: 0123456789abcdef0123456789abcdef01234567\n"
        "roles:\n"
        "  - src: acme.webserver\n"
        "  - src: https://git.example.invalid/acme/ntp.git\n    version: v3\n",
        encoding="utf-8")


if __name__ == "__main__":
    build_site(Path(sys.argv[1]))
