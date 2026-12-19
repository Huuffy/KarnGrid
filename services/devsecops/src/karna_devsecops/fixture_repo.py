"""Local fixture repo for scenario D9 and the fix-PR tests: a small AMI head-end adapter (synthetic code) with
known-vulnerable patterns that the real scanners find and the deterministic fixer can repair.

All credentials in it are synthetic placeholders generated for this fixture (never real secrets).
Create: .venv/Scripts/python -m karna_devsecops.fixture_repo [path]   (default targets/karna-ami-headend-fixture)
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from karna_common.settings import ROOT

DEFAULT_PATH = ROOT / "targets" / "karna-ami-headend-fixture"

FILES: dict[str, str] = {
    "README.md": "# AMI head-end adapter (Karna fixture)\n\nSynthetic code used by Karna's devsecops demo (scenario D9). "
                 "It pulls meter reads from a head-end system and forwards them to the MDM.\n",
    "requirements.txt": "PyYAML==5.3.1\nrequests==2.19.1\n",
    "headend/__init__.py": "",
    "headend/settings.py": (
        '"""Head-end connection settings (synthetic)."""\n'
        'HES_URL = "https://hes.discom.example/api/v1"\n'
        '# synthetic credential planted for the secrets scanner\n'
        'HES_AWS_ACCESS_KEY_ID = "AKIA' 'QX7VJ2LZM4TR8KWB"\n'
        'HES_AWS_SECRET_ACCESS_KEY = "kq7Wv2Zr9Lx4' 'Tb8Nm1Pc6Hd3Js5Fg0Ya2Ue7Ri9O"\n'
    ),
    "headend/adapter.py": (
        '"""Pull meter reads from the AMI head-end and forward them to the MDM (synthetic fixture)."""\n'
        "import hashlib\n"
        "import subprocess\n"
        "\n"
        "import requests\n"
        "import yaml\n"
        "\n"
        "from . import settings\n"
        "\n"
        "\n"
        "def load_profile(text):\n"
        '    """Parse a meter profile document."""\n'
        "    return yaml.load(text, Loader=yaml.Loader)\n"
        "\n"
        "\n"
        "def read_digest(payload: bytes) -> str:\n"
        "    return hashlib.md5(payload).hexdigest()\n"
        "\n"
        "\n"
        "def fetch_reads(meter_id: str):\n"
        '    r = requests.get(f"{settings.HES_URL}/meters/{meter_id}/reads", verify=False, timeout=10)\n'
        "    r.raise_for_status()\n"
        "    return r.json()\n"
        "\n"
        "\n"
        "def ping_mdm(host: str) -> int:\n"
        '    return subprocess.call("ping -n 1 " + host, shell=True)\n'
    ),
    "tests/test_adapter.py": (
        "from headend.adapter import load_profile, read_digest\n"
        "\n"
        "\n"
        "def test_profile_parses():\n"
        '    assert load_profile("meter: DT-1\\ninterval_min: 15\\n") == {"meter": "DT-1", "interval_min": 15}\n'
        "\n"
        "\n"
        "def test_digest_is_hex():\n"
        '    d = read_digest(b"kwh=12.5")\n'
        "    assert len(d) >= 32 and int(d, 16) >= 0\n"
    ),
}

GIT_ENV = {"GIT_AUTHOR_NAME": "Karna Fixture", "GIT_AUTHOR_EMAIL": "fixture@karna.invalid",
           "GIT_COMMITTER_NAME": "Karna Fixture", "GIT_COMMITTER_EMAIL": "fixture@karna.invalid",
           "GIT_AUTHOR_DATE": "2026-10-01T00:00:00+0530", "GIT_COMMITTER_DATE": "2026-10-01T00:00:00+0530"}


def git(path: Path, *args: str, env: dict[str, str] | None = None) -> str:
    e = {**os.environ, **GIT_ENV, **(env or {})}
    return subprocess.run(["git", "-C", str(path), *args], check=True, capture_output=True, text=True, env=e).stdout.strip()


def create(path: Path = DEFAULT_PATH) -> str:
    """(Re)create the fixture repo at `path` with one deterministic commit on `main`. Returns the commit SHA."""
    path = Path(path)
    if (path / ".git").exists():
        return git(path, "rev-parse", "HEAD")
    path.mkdir(parents=True, exist_ok=True)
    for rel, text in FILES.items():
        p = path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
    git(path, "init", "-q", "-b", "main")
    git(path, "config", "core.autocrlf", "false")
    git(path, "add", "-A")
    git(path, "commit", "-q", "-m", "AMI head-end adapter (fixture)")
    return git(path, "rev-parse", "HEAD")


if __name__ == "__main__":  # pragma: no cover
    print(create(Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_PATH))
