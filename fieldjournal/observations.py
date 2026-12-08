"""Private SQLite-backed notes and photos, scoped to a verified caller."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryFile
from typing import BinaryIO
from uuid import uuid4
from zipfile import ZipFile

from .geo_context import GeoRegion, GeoTrack, ObservationGeo, observation_geo
from .photos import sanitize_photo


_ID = re.compile(r"[0-9a-f]{32}")
_COLUMNS = "id, title, notes, revision, created_at, updated_at"
_PHOTO_COLUMNS = "id, width, height, length(jpeg), created_at"
_GEO_COLUMNS = "region_id, fieldguide_region, track_id, point_sequence, latitude, longitude"
_MAX_REVISION = 2**63 - 1
MAX_PHOTOS_PER_OBSERVATION = 6
MAX_PHOTO_BYTES_PER_OBSERVATION = 24 * 1024 * 1024
MAX_EXPORT_OBSERVATIONS = 500
MAX_EXPORT_PHOTO_BYTES = 128 * 1024 * 1024


class ObservationError(ValueError):
    """An observation operation has invalid inputs."""


class RevisionConflict(ObservationError):
    """The caller owns the observation, but supplied an outdated revision."""


class PhotoQuotaExceeded(ObservationError):
    """An observation has reached its attachment limit."""


class ExportLimitExceeded(ObservationError):
    """The journal is too large for a single export."""


@dataclass(frozen=True)
class Observation:
    id: str
    title: str
    notes: str
    revision: int
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class PhotoInfo:
    id: str
    width: int
    height: int
    size_bytes: int
    created_at: str


@dataclass(frozen=True)
class StoredPhoto:
    info: PhotoInfo
    jpeg: bytes


def _caller(owner: str) -> None:
    if not isinstance(owner, str) or not 1 <= len(owner) <= 255 or not all(
        character.isprintable() and not character.isspace() for character in owner
    ):
        raise ObservationError("invalid caller subject")


def _identifier(identifier: str) -> None:
    if not isinstance(identifier, str) or not _ID.fullmatch(identifier):
        raise ObservationError("invalid observation ID")


def _text(title: str, notes: str) -> None:
    for value, limit in ((title, 200), (notes, 8_000)):
        if not isinstance(value, str) or len(value) > limit or "\x00" in value:
            raise ObservationError("invalid observation text")
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ObservationError("invalid observation text") from exc
    if not title.strip():
        raise ObservationError("observation title is required")


def _revision(revision: int) -> None:
    if type(revision) is not int or not 1 <= revision <= _MAX_REVISION:
        raise ObservationError("invalid observation revision")


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


class ObservationStore:
    """Use a service-private directory. Owner arguments must be verified token subjects."""

    def __init__(self, database: Path):
        self.database = Path(database).absolute()
        descriptor = os.open(self.database, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "rb") as db_file:
            mode = os.fstat(db_file.fileno()).st_mode
            if not stat.S_ISREG(mode) or mode & 0o077:
                raise ObservationError("observation database must be a private regular file")
        with closing(self._connect()) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS observations (
                    owner TEXT NOT NULL,
                    id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    notes TEXT NOT NULL,
                    revision INTEGER NOT NULL CHECK (revision >= 1),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (owner, id)
                ) WITHOUT ROWID
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS observation_photos (
                    owner TEXT NOT NULL,
                    observation_id TEXT NOT NULL,
                    id TEXT NOT NULL,
                    width INTEGER NOT NULL,
                    height INTEGER NOT NULL,
                    jpeg BLOB NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (owner, observation_id, id),
                    FOREIGN KEY (owner, observation_id)
                        REFERENCES observations (owner, id) ON DELETE CASCADE
                ) WITHOUT ROWID
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS observation_geo (
                    owner TEXT NOT NULL,
                    observation_id TEXT NOT NULL,
                    region_id TEXT,
                    fieldguide_region TEXT,
                    track_id TEXT,
                    point_sequence INTEGER,
                    latitude REAL,
                    longitude REAL,
                    PRIMARY KEY (owner, observation_id),
                    FOREIGN KEY (owner, observation_id)
                        REFERENCES observations (owner, id) ON DELETE CASCADE
                ) WITHOUT ROWID
            """)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database.as_uri() + "?mode=rw", uri=True)
        db.execute("PRAGMA foreign_keys = ON")
        return db

    def create(self, *, owner: str, title: str, notes: str = "") -> Observation:
        _caller(owner)
        _text(title, notes)
        timestamp = _now()
        record = Observation(uuid4().hex, title, notes, 1, timestamp, timestamp)
        with closing(self._connect()) as db, db:
            db.execute(
                f"INSERT INTO observations (owner, {_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (owner, record.id, record.title, record.notes, record.revision, timestamp, timestamp),
            )
        return record

    def get(self, identifier: str, *, owner: str) -> Observation | None:
        _caller(owner)
        _identifier(identifier)
        with closing(self._connect()) as db:
            row = db.execute(
                f"SELECT {_COLUMNS} FROM observations WHERE owner = ? AND id = ?", (owner, identifier),
            ).fetchone()
        return Observation(*row) if row is not None else None

    def list(self, *, owner: str, after: str | None = None, limit: int = 50) -> tuple[Observation, ...]:
        _caller(owner)
        if after is not None:
            _identifier(after)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ObservationError("list limit must be between 1 and 100")
        with closing(self._connect()) as db:
            rows = db.execute(
                f"SELECT {_COLUMNS} FROM observations WHERE owner = ? AND id > ? ORDER BY id LIMIT ?",
                (owner, after or "", limit),
            ).fetchall()
        return tuple(Observation(*row) for row in rows)

    @staticmethod
    def _require_current_or_missing(db: sqlite3.Connection, owner: str, identifier: str) -> None:
        if db.execute(
            "SELECT 1 FROM observations WHERE owner = ? AND id = ?", (owner, identifier),
        ).fetchone() is not None:
            raise RevisionConflict("observation revision has changed")

    def update(
        self, identifier: str, *, owner: str, revision: int, title: str, notes: str,
    ) -> Observation | None:
        _caller(owner)
        _identifier(identifier)
        _revision(revision)
        if revision == _MAX_REVISION:
            raise ObservationError("observation revision cannot be incremented")
        _text(title, notes)
        with closing(self._connect()) as db, db:
            row = db.execute(
                f"""UPDATE observations SET title = ?, notes = ?, revision = revision + 1, updated_at = ?
                    WHERE owner = ? AND id = ? AND revision = ? RETURNING {_COLUMNS}""",
                (title, notes, _now(), owner, identifier, revision),
            ).fetchone()
            if row is None:
                self._require_current_or_missing(db, owner, identifier)
        return Observation(*row) if row is not None else None

    def delete(self, identifier: str, *, owner: str, revision: int) -> bool:
        _caller(owner)
        _identifier(identifier)
        _revision(revision)
        with closing(self._connect()) as db, db:
            cursor = db.execute(
                "DELETE FROM observations WHERE owner = ? AND id = ? AND revision = ?",
                (owner, identifier, revision),
            )
            if not cursor.rowcount:
                self._require_current_or_missing(db, owner, identifier)
            return bool(cursor.rowcount)

    def add_photo(
        self, identifier: str, *, owner: str, revision: int, raw: bytes,
    ) -> PhotoInfo | None:
        _revision(revision)
        if revision == _MAX_REVISION:
            raise ObservationError("observation revision cannot be incremented")
        observation = self.get(identifier, owner=owner)
        if observation is None:
            return None
        if observation.revision != revision:
            raise RevisionConflict("observation revision has changed")
        photo = sanitize_photo(raw)
        record = PhotoInfo(uuid4().hex, photo.width, photo.height, len(photo.jpeg), _now())

        with closing(self._connect()) as db, db:
            # Reserve the revision before enforcing quotas so concurrent writers cannot both pass.
            cursor = db.execute(
                """UPDATE observations SET revision = revision + 1, updated_at = ?
                   WHERE owner = ? AND id = ? AND revision = ?""",
                (record.created_at, owner, identifier, revision),
            )
            if not cursor.rowcount:
                self._require_current_or_missing(db, owner, identifier)
                return None
            count, size = db.execute(
                """SELECT count(*), coalesce(sum(length(jpeg)), 0) FROM observation_photos
                   WHERE owner = ? AND observation_id = ?""",
                (owner, identifier),
            ).fetchone()
            if count >= MAX_PHOTOS_PER_OBSERVATION or size + record.size_bytes > MAX_PHOTO_BYTES_PER_OBSERVATION:
                raise PhotoQuotaExceeded("observation photo quota exceeded")
            db.execute(
                """INSERT INTO observation_photos
                   (owner, observation_id, id, width, height, jpeg, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (owner, identifier, record.id, record.width, record.height, photo.jpeg, record.created_at),
            )
        return record

    def list_photos(self, identifier: str, *, owner: str) -> tuple[PhotoInfo, ...]:
        _caller(owner)
        _identifier(identifier)
        with closing(self._connect()) as db:
            rows = db.execute(
                f"""SELECT {_PHOTO_COLUMNS} FROM observation_photos
                    WHERE owner = ? AND observation_id = ? ORDER BY created_at, id""",
                (owner, identifier),
            ).fetchall()
        return tuple(PhotoInfo(*row) for row in rows)

    def get_photo(self, identifier: str, photo_id: str, *, owner: str) -> StoredPhoto | None:
        _caller(owner)
        _identifier(identifier)
        _identifier(photo_id)
        with closing(self._connect()) as db:
            row = db.execute(
                f"""SELECT {_PHOTO_COLUMNS}, jpeg FROM observation_photos
                    WHERE owner = ? AND observation_id = ? AND id = ?""",
                (owner, identifier, photo_id),
            ).fetchone()
        return StoredPhoto(PhotoInfo(*row[:-1]), row[-1]) if row is not None else None

    def delete_photo(self, identifier: str, photo_id: str, *, owner: str, revision: int) -> int | None:
        _caller(owner)
        _identifier(identifier)
        _identifier(photo_id)
        _revision(revision)
        if revision == _MAX_REVISION:
            raise ObservationError("observation revision cannot be incremented")
        keys = (owner, identifier, photo_id)
        with closing(self._connect()) as db, db:
            cursor = db.execute(
                """DELETE FROM observation_photos WHERE owner = ? AND observation_id = ? AND id = ?
                   AND EXISTS (SELECT 1 FROM observations WHERE owner = ? AND id = ? AND revision = ?)""",
                (*keys, owner, identifier, revision),
            )
            if not cursor.rowcount:
                if db.execute(
                    "SELECT 1 FROM observation_photos WHERE owner = ? AND observation_id = ? AND id = ?", keys,
                ).fetchone() is not None:
                    self._require_current_or_missing(db, owner, identifier)
                return None
            db.execute(
                "UPDATE observations SET revision = revision + 1, updated_at = ? WHERE owner = ? AND id = ?",
                (_now(), owner, identifier),
            )
        return revision + 1

    @staticmethod
    def _geo(db: sqlite3.Connection, identifier: str, owner: str) -> ObservationGeo | None:
        row = db.execute(
            f"SELECT {_GEO_COLUMNS} FROM observation_geo WHERE owner = ? AND observation_id = ?",
            (owner, identifier),
        ).fetchone()
        return ObservationGeo(*row) if row is not None else None

    def get_geo(self, identifier: str, *, owner: str) -> ObservationGeo | None:
        _caller(owner)
        _identifier(identifier)
        with closing(self._connect()) as db:
            return self._geo(db, identifier, owner)

    def _write_geo(
        self, identifier: str, owner: str, revision: int, geo: ObservationGeo | None,
    ) -> int | None:
        _caller(owner)
        _identifier(identifier)
        _revision(revision)
        if revision == _MAX_REVISION:
            raise ObservationError("observation revision cannot be incremented")
        with closing(self._connect()) as db, db:
            cursor = db.execute(
                """UPDATE observations SET revision = revision + 1, updated_at = ?
                   WHERE owner = ? AND id = ? AND revision = ?""",
                (_now(), owner, identifier, revision),
            )
            if not cursor.rowcount:
                self._require_current_or_missing(db, owner, identifier)
                return None
            db.execute("DELETE FROM observation_geo WHERE owner = ? AND observation_id = ?", (owner, identifier))
            if geo is not None:
                db.execute(
                    f"INSERT INTO observation_geo (owner, observation_id, {_GEO_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (owner, identifier, geo.region_id, geo.fieldguide_region, geo.track_id,
                     geo.point_sequence, geo.latitude, geo.longitude),
                )
        return revision + 1

    def bind_geo(
        self, identifier: str, *, owner: str, revision: int,
        region: GeoRegion | None = None, track: GeoTrack | None = None,
    ) -> int | None:
        """Replace the link using only projections from the same trusted subject."""
        try:
            geo = observation_geo(owner, region, track)
        except ValueError as exc:
            raise ObservationError("invalid Geo context") from exc
        return self._write_geo(identifier, owner, revision, geo)

    def clear_geo(self, identifier: str, *, owner: str, revision: int) -> int | None:
        return self._write_geo(identifier, owner, revision, None)

    @contextmanager
    def export_journal(self, *, owner: str, include_geo: bool = False) -> Iterator[BinaryIO]:
        """Yield a completed private ZIP assembled from one owner-scoped read snapshot."""
        _caller(owner)
        with TemporaryFile(mode="w+b", dir=self.database.parent) as output:
            with closing(self._connect()) as db, ZipFile(output, "w") as archive:
                db.execute("BEGIN")
                rows = db.execute(
                    f"SELECT {_COLUMNS} FROM observations WHERE owner = ? ORDER BY id LIMIT ?",
                    (owner, MAX_EXPORT_OBSERVATIONS + 1),
                ).fetchall()
                if len(rows) > MAX_EXPORT_OBSERVATIONS:
                    raise ExportLimitExceeded("journal exceeds the observation export limit")
                size, = db.execute(
                    "SELECT coalesce(sum(length(jpeg)), 0) FROM observation_photos WHERE owner = ?",
                    (owner,),
                ).fetchone()
                if size > MAX_EXPORT_PHOTO_BYTES:
                    raise ExportLimitExceeded("journal exceeds the photo byte export limit")

                observations = []
                for row in rows:
                    record = Observation(*row)
                    _identifier(record.id)
                    attachments = db.execute(
                        f"""SELECT {_PHOTO_COLUMNS}, jpeg FROM observation_photos
                            WHERE owner = ? AND observation_id = ? ORDER BY created_at, id""",
                        (owner, record.id),
                    )
                    photos = []
                    for *metadata, jpeg in attachments:
                        info = PhotoInfo(*metadata)
                        _identifier(info.id)
                        path = f"photos/{record.id}/{info.id}.jpg"
                        archive.writestr(path, jpeg)
                        photos.append({**asdict(info), "path": path, "media_type": "image/jpeg"})
                    entry = {**asdict(record), "photos": photos}
                    if include_geo is True and (geo := self._geo(db, record.id, owner)) is not None:
                        entry["geo"] = asdict(geo)
                    observations.append(entry)
                archive.writestr("journal.json", json.dumps(
                    {"schema_version": "fieldguide.journal-export/v1", "observations": observations},
                    ensure_ascii=False,
                ).encode("utf-8"))
            output.seek(0)
            yield output
