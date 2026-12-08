"""Operator-only, offline snapshots of the private Field Journal database."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import sys
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from .observations import JOURNAL_SCHEMA

TABLES = ("observations", "observation_photos", "observation_geo")
SIDECARS = ("-wal", "-shm", "-journal")


class BackupError(ValueError):
    """An input or requested destination cannot be used safely."""


def _private_file(path: Path) -> Path:
    path = path.absolute()
    mode = path.lstat().st_mode
    if not stat.S_ISREG(mode) or mode & 0o077:
        raise BackupError("input must be a private regular file, not a symlink")
    return path


def _without_sidecars(path: Path) -> None:
    if any(os.path.lexists(str(path) + suffix) for suffix in SIDECARS):
        raise BackupError("SQLite sidecars already exist; use a fresh path or a standalone snapshot")


def _fresh_destination(path: Path) -> None:
    if os.path.lexists(path):
        raise BackupError("destination already exists; choose a fresh path")
    _without_sidecars(path)


@contextmanager
def _stage(destination: Path) -> Iterator[tuple[Path, Path]]:
    parent = destination.parent.resolve(strict=True)
    mode = parent.stat().st_mode
    if not stat.S_ISDIR(mode) or mode & 0o077:
        raise BackupError("destination directory must be private (mode 0700)")
    destination = parent / destination.name
    _fresh_destination(destination)
    with TemporaryDirectory(dir=parent, prefix=".fieldjournal-") as temporary:
        stage = Path(temporary) / "snapshot.sqlite"
        stage.touch(mode=0o600, exist_ok=False)
        yield stage, destination


def _readonly(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)


def _schema(db: sqlite3.Connection) -> tuple:
    objects = db.execute("SELECT type, name FROM sqlite_schema ORDER BY type, name").fetchall()
    tables = tuple((
        db.execute(f"PRAGMA table_xinfo({table})").fetchall(),
        db.execute(f"PRAGMA foreign_key_list({table})").fetchall(),
    ) for table in TABLES)
    return db.execute("PRAGMA user_version").fetchone(), objects, tables


def _validate(path: Path) -> dict[str, int]:
    _without_sidecars(path)
    with closing(_readonly(path)) as db, closing(sqlite3.connect(":memory:")) as reference:
        db.execute("PRAGMA trusted_schema=OFF")
        if db.execute("PRAGMA journal_mode").fetchone() != ("delete",):
            raise BackupError("expected a standalone SQLite snapshot created by Field Journal")
        reference.executescript(JOURNAL_SCHEMA)
        if _schema(db) != _schema(reference):
            raise BackupError("unsupported Field Journal database schema")
        if (db.execute("PRAGMA integrity_check").fetchone() != ("ok",)
                or db.execute("PRAGMA foreign_key_check").fetchone() is not None):
            raise BackupError("Field Journal database failed integrity validation")
        return {table: db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in TABLES}


def _publish(stage: Path, destination: Path, digest: str, counts: dict[str, int]) -> dict:
    with stage.open("r+b") as file:
        os.fsync(file.fileno())
    _fresh_destination(destination)
    # A hard link publishes the completed file atomically without replacing a concurrent writer's file.
    os.link(stage, destination)
    directory = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return {"path": str(destination), "size_bytes": stage.stat().st_size, "sha256": digest, "counts": counts}


def _stop_if_busy(status: int, _remaining: int, _total: int) -> None:
    if status in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
        raise BackupError("live database is busy; retry the snapshot when it is available")


def create_snapshot(database: Path, destination: Path) -> dict:
    database = _private_file(database)
    with _stage(destination) as (stage, target):
        with closing(_readonly(database)) as source, closing(sqlite3.connect(stage)) as copy:
            source.backup(copy, progress=_stop_if_busy)
            if copy.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
                raise BackupError("could not finalize a standalone SQLite snapshot")
        counts = _validate(stage)
        with stage.open("rb") as file:
            digest = hashlib.file_digest(file, "sha256").hexdigest()
        return _publish(stage, target, digest, counts)


def restore_snapshot(snapshot: Path, destination: Path, expected_sha256: str) -> dict:
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise BackupError("expected SHA-256 must be 64 lowercase hex characters")
    snapshot = _private_file(snapshot)
    _without_sidecars(snapshot)
    with _stage(destination) as (stage, target):
        with snapshot.open("rb") as source, stage.open("wb") as copy:
            shutil.copyfileobj(source, copy, length=1024 * 1024)
        with stage.open("rb") as file:
            digest = hashlib.file_digest(file, "sha256").hexdigest()
        if digest != expected_sha256:
            raise BackupError("snapshot SHA-256 mismatch; nothing was restored")
        return _publish(stage, target, digest, _validate(stage))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create", help="create a standalone snapshot")
    create.add_argument("source", type=Path)
    create.add_argument("destination", type=Path)
    restore = commands.add_parser("restore", help="verify and restore into a new database file")
    restore.add_argument("source", type=Path)
    restore.add_argument("destination", type=Path)
    restore.add_argument("--sha256", required=True)
    args = parser.parse_args()
    try:
        if args.command == "create":
            result = create_snapshot(args.source, args.destination)
        else:
            result = restore_snapshot(args.source, args.destination, args.sha256)
    except (BackupError, OSError, sqlite3.Error) as error:
        print(f"Field Journal backup: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
