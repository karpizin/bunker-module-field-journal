"""Build a deterministic, unsigned macOS arm64 module bundle from one Git commit."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import platform
import re
import subprocess
import sys
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build(revision: str, wheel: Path, output: Path) -> dict:
    if (sys.platform, platform.machine(), sys.implementation.name, sys.version_info[:2]) != (
        "darwin", "arm64", "cpython", (3, 12),
    ):
        raise ValueError("build with the intended native macOS arm64 CPython 3.12 runtime")
    if os.path.lexists(output):
        raise ValueError("output already exists")
    root = Path(__file__).resolve().parents[1]
    commit = subprocess.check_output(
        ["git", "rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}"], cwd=root, text=True,
    ).strip()
    source = subprocess.check_output(
        ["git", "archive", "--format=tar", commit, "fieldjournal", "module.yaml", "requirements.txt", "README.md",
         "CHANGELOG.md", "docs/API.md", "docs/DEVELOPMENT.md", "docs/FIELD_JOURNAL_DEV_EVIDENCE.md",
         "docs/MVP_1_5.md", "docs/OFFLINE_1_5.md", "docs/OPERATIONS.md", "docs/USER_GUIDE.md"],
        cwd=root,
    )
    files = {}
    with tarfile.open(fileobj=io.BytesIO(source), mode="r:") as archive:
        for member in archive:
            if member.isfile():
                files[member.name] = archive.extractfile(member).read()
            elif not member.isdir():
                raise ValueError("bundle sources must contain only regular files")
    requirement = files["requirements.txt"].decode()
    module_version = re.search(r"^version: ([0-9]+\.[0-9]+\.[0-9]+)$", files["module.yaml"].decode(), re.MULTILINE)
    if module_version is None:
        raise ValueError("module manifest must declare a release version")
    pillow = re.match(r"Pillow==(\d+\.\d+\.\d+)(?:[ \t]|$)", requirement)
    if pillow is None or not re.fullmatch(rf"pillow-{re.escape(pillow[1])}-cp312-cp312-macosx_\d+_\d+_arm64\.whl", wheel.name):
        raise ValueError("expected the matching Darwin arm64 Pillow wheel")
    if wheel.stat().st_size > 16 * 1024 * 1024:
        raise ValueError("wheel exceeds the module build input limit")
    wheel_data = wheel.read_bytes()
    if digest(wheel_data) not in re.findall(r"--hash=sha256:([0-9a-f]{64})\b", requirement):
        raise ValueError("wheel does not match requirements.txt at the source revision")
    payload = {f"source/{path}": data for path, data in files.items()}
    payload[f"wheelhouse/{wheel.name}"] = wheel_data
    manifest = {
        "schema": "field-journal.native-offline/v1", "source_commit": commit, "platform": "macos/arm64",
        "module_version": module_version[1], "python": platform.python_version(),
        "files": {path: digest(data) for path, data in sorted(payload.items())},
    }
    payload["manifest.json"] = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
    with TemporaryDirectory(prefix=".fieldjournal-build-", dir=output.parent) as temporary:
        stage = Path(temporary) / "bundle.tar.gz"
        with stage.open("wb") as file, gzip.GzipFile(filename="", fileobj=file, mode="wb", mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
                for path, data in sorted(payload.items()):
                    entry = tarfile.TarInfo(path)
                    entry.mode = 0o644
                    entry.size = len(data)
                    archive.addfile(entry, io.BytesIO(data))
        with stage.open("rb") as file:
            sha256 = hashlib.file_digest(file, "sha256").hexdigest()
        os.link(stage, output)
    return {"path": str(output.absolute()), "size_bytes": output.stat().st_size, "sha256": sha256, **manifest}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision")
    parser.add_argument("wheel", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        report = build(args.revision, args.wheel, args.output)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Field Journal native bundle: {error}\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
