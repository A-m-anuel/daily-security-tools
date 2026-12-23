"""Build synthetic site-packages trees for the tests.

Everything here is inert placeholder text: no fixture file does anything if
run. Run ``python3 tests/make_fixtures.py`` to rebuild tests/fixtures.
"""
from __future__ import annotations

import base64
import hashlib
import shutil
import sys
from pathlib import Path

SITE = "lib/python3.12/site-packages"

# The startup line setuptools ships in distutils-precedence.pth.
SETUPTOOLS_PTH = ("import os; var = 'SETUPTOOLS_USE_DISTUTILS'; "
                  "enabled = os.environ.get(var, 'local') == 'local'; "
                  "enabled and __import__('_distutils_hack').add_shim(); \n")
PLACEHOLDER = "# synthetic test fixture: inert placeholder, does nothing\n"


def _hash(data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
    return "sha256=" + digest.decode()


def _dist(site: Path, name: str, files: dict[str, str], record_override: dict[str, str] | None = None) -> None:
    """Write files plus a dist-info RECORD that lists them.

    record_override maps a path to the content RECORD should claim, so a file
    can be written with different (tampered) content than was installed.
    """
    info = site / f"{name}.dist-info"
    info.mkdir(parents=True, exist_ok=True)
    (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name.split('-')[0]}\n")
    rows = []
    for rel, content in files.items():
        path = site / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        claimed = (record_override or {}).get(rel, content).encode()
        rows.append(f"{rel},{_hash(claimed)},{len(claimed)}")
    rows.append(f"{name}.dist-info/METADATA,,")
    rows.append(f"{name}.dist-info/RECORD,,")
    (info / "RECORD").write_text("\n".join(rows) + "\n")


def _loose(site: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        path = site / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)


def build_clean(root: Path) -> Path:
    site = root / SITE
    _dist(site, "setuptools-80.9.0", {
        "distutils-precedence.pth": SETUPTOOLS_PTH,
        "_distutils_hack/__init__.py": PLACEHOLDER,
        "_distutils_hack/override.py": PLACEHOLDER,
    })
    _dist(site, "demo-1.0", {
        "__editable__.demo-1.0.pth": "import __editable___demo_1_0_finder; __editable___demo_1_0_finder.install()\n",
        "__editable___demo_1_0_finder.py": PLACEHOLDER,
    })
    _dist(site, "plainpath-2.0", {"plainpath.pth": "# extra source dir\nplainpath_src\n"})
    return site


def build_infected(root: Path) -> Path:
    site = root / SITE
    # DevGating-style: a .pth that belongs to no package, loading a hidden module.
    _loose(site, {
        "py_abi2-log.pth": "import py_log2",
        "py_log2/__init__.py": PLACEHOLDER,
        "py_log2/__cached__.py": PLACEHOLDER,
    })
    # Colook-style: the real setuptools hook, with an extra file planted beside it.
    _dist(site, "setuptools-80.9.0", {
        "distutils-precedence.pth": SETUPTOOLS_PTH,
        "_distutils_hack/__init__.py": PLACEHOLDER,
        "_distutils_hack/override.py": PLACEHOLDER,
    })
    _loose(site, {"_distutils_hack/__base__.py": PLACEHOLDER})
    # Garuda-style: an installed package that ships its own startup hook.
    _dist(site, "eth_wallet_utils-1.0.1", {
        "eth_wallet_utils.pth": "import eth_wallet_utils",
        "eth_wallet_utils/__init__.py": PLACEHOLDER,
    })
    # An owned hook whose content was rewritten after install, with an encoded blob.
    _dist(site, "colorhelper-3.1", {
        "colorhelper.pth": "import os; exec(__import__('base64').b64decode('cGFzcw=='))\n",
    }, record_override={"colorhelper.pth": "import colorhelper_init\n"})
    # A hidden .pth that adds a world-writable directory to sys.path.
    _loose(site, {".cache.pth": "/tmp/.pycache-shared\n"})
    return site


def build_all(fixtures: Path) -> None:
    for name, builder in (("clean", build_clean), ("infected", build_infected)):
        target = fixtures / name
        if target.exists():
            shutil.rmtree(target)
        builder(target)


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent / "fixtures"
    build_all(out)
    print(f"fixtures written to {out}")
