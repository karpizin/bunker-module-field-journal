import json
import os
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from io import BytesIO
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from PIL import Image

from fieldjournal.geo_context import GeoPoint, GeoTrack, ObservationGeo, project_region, project_track
from fieldjournal.observations import (
    MAX_PHOTOS_PER_OBSERVATION, ExportLimitExceeded, ObservationError, ObservationStore, PhotoQuotaExceeded,
    RevisionConflict,
)
from fieldjournal.photos import PhotoError


class ObservationStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.database = Path(temporary.name) / "field#guide.sqlite"
        self.store = ObservationStore(self.database)

    def test_database_is_private_and_records_survive_reopen(self) -> None:
        record = self.store.create(owner="alice", title="Походная заметка", notes="Описание\nНа русском")
        self.assertEqual(self.database.stat().st_mode & 0o777, 0o600)
        self.assertEqual(record.revision, 1)
        self.assertEqual(record.created_at, record.updated_at)
        self.assertEqual(ObservationStore(self.database).get(record.id, owner="alice"), record)
        self.database.chmod(0o644)
        with self.assertRaisesRegex(ObservationError, "private regular file"):
            ObservationStore(self.database)

    def test_wrong_owner_cannot_read_mutate_delete_or_learn_revision(self) -> None:
        alice = self.store.create(owner="alice", title="Alice's record")
        bob = self.store.create(owner="bob", title="Bob's record")
        self.assertIsNone(self.store.get(alice.id, owner="bob"))
        self.assertEqual(self.store.list(owner="bob"), (bob,))
        for revision in (alice.revision, 99):
            self.assertIsNone(self.store.update(alice.id, owner="bob", revision=revision, title="x", notes=""))
            self.assertFalse(self.store.delete(alice.id, owner="bob", revision=revision))
        self.assertEqual(self.store.get(alice.id, owner="alice"), alice)
        self.assertIsNone(self.store.get(bob.id, owner="alice"))

    def test_conditional_update_and_delete(self) -> None:
        record = self.store.create(owner="alice", title="Original")
        updated = self.store.update(record.id, owner="alice", revision=1, title="New", notes="note")
        self.assertEqual((updated.title, updated.notes, updated.revision), ("New", "note", 2))
        self.assertEqual(updated.created_at, record.created_at)
        with self.assertRaises(RevisionConflict):
            self.store.update(record.id, owner="alice", revision=1, title="stale", notes="")
        with self.assertRaises(RevisionConflict):
            self.store.delete(record.id, owner="alice", revision=1)
        self.assertTrue(self.store.delete(record.id, owner="alice", revision=2))
        self.assertFalse(self.store.delete(record.id, owner="alice", revision=2))
        self.assertIsNone(self.store.get(record.id, owner="alice"))

    def test_concurrent_writers_cannot_both_update_same_revision(self) -> None:
        record = self.store.create(owner="alice", title="Original")

        def change(title):
            try:
                return self.store.update(record.id, owner="alice", revision=1, title=title, notes="")
            except RevisionConflict:
                return None

        with ThreadPoolExecutor(max_workers=2) as workers:
            results = tuple(workers.map(change, ("Left", "Right")))
        winner, = (result for result in results if result is not None)
        self.assertEqual(winner.revision, 2)
        self.assertEqual(self.store.get(record.id, owner="alice"), winner)

    def test_paged_list_stays_inside_owner_namespace(self) -> None:
        ids = sorted(self.store.create(owner="alice", title="item").id for _ in range(3))
        self.store.create(owner="bob", title="unrelated")
        first = self.store.list(owner="alice", limit=2)
        self.assertEqual([item.id for item in first], ids[:2])
        self.assertEqual([item.id for item in self.store.list(owner="alice", after=first[-1].id)], ids[2:])

    def test_invalid_inputs_are_rejected(self) -> None:
        record = self.store.create(owner="alice", title="Valid")
        cases = (
            lambda: self.store.list(owner=""),
            lambda: self.store.list(owner="alice", limit=101),
            lambda: self.store.list(owner="alice", after="../bad"),
            lambda: self.store.create(owner="alice", title=" "),
            lambda: self.store.create(owner="alice", title="a", notes="x" * 8_001),
            lambda: self.store.delete(record.id, owner="alice", revision=True),
        )
        for operation in cases:
            with self.assertRaises(ObservationError):
                operation()

    @staticmethod
    def photo(color="red") -> bytes:
        data = BytesIO()
        with Image.new("RGB", (24, 12), color) as image:
            image.save(data, "JPEG", comment=b"PRIVATE_COMMENT")
        return data.getvalue()

    def test_multiple_photos_persist_and_inherit_acl(self) -> None:
        alice = self.store.create(owner="alice", title="Alice")
        bob = self.store.create(owner="bob", title="Bob")
        first = self.store.add_photo(alice.id, owner="alice", revision=1, raw=self.photo())
        second = self.store.add_photo(alice.id, owner="alice", revision=2, raw=self.photo("blue"))
        self.assertNotEqual(first.id, second.id)
        self.assertEqual(self.store.get(alice.id, owner="alice").revision, 3)
        reopened = ObservationStore(self.database)
        self.assertEqual(reopened.list_photos(alice.id, owner="alice"), (first, second))
        self.assertEqual(reopened.list_photos(alice.id, owner="bob"), ())
        self.assertIsNone(reopened.get_photo(alice.id, first.id, owner="bob"))
        self.assertIsNone(reopened.get_photo(bob.id, first.id, owner="bob"))
        with patch("fieldjournal.observations.sanitize_photo") as sanitizer:
            self.assertIsNone(reopened.add_photo(alice.id, owner="bob", revision=3, raw=b"invalid"))
            sanitizer.assert_not_called()
        stored = reopened.get_photo(alice.id, first.id, owner="alice")
        self.assertEqual(stored.info, first)
        self.assertEqual(first.size_bytes, len(stored.jpeg))
        self.assertNotIn(b"PRIVATE_COMMENT", stored.jpeg)
        with Image.open(BytesIO(stored.jpeg)) as image:
            self.assertEqual(image.size, (24, 12))
            self.assertNotIn("comment", image.info)
        self.assertTrue(reopened.delete(alice.id, owner="alice", revision=3))
        self.assertEqual(reopened.list_photos(alice.id, owner="alice"), ())
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM observation_photos").fetchone(), (0,))

    def test_attachment_limit_and_bad_photo_do_not_consume_revisions(self) -> None:
        record = self.store.create(owner="alice", title="Photos")
        raw = self.photo()
        with self.assertRaises(PhotoError):
            self.store.add_photo(record.id, owner="alice", revision=1, raw=b"bad")
        with patch("fieldjournal.observations.MAX_PHOTO_BYTES_PER_OBSERVATION", 1):
            with self.assertRaises(PhotoQuotaExceeded):
                self.store.add_photo(record.id, owner="alice", revision=1, raw=raw)
        for revision in range(1, MAX_PHOTOS_PER_OBSERVATION + 1):
            self.assertIsNotNone(self.store.add_photo(record.id, owner="alice", revision=revision, raw=raw))
        latest = MAX_PHOTOS_PER_OBSERVATION + 1
        with self.assertRaises(PhotoQuotaExceeded):
            self.store.add_photo(record.id, owner="alice", revision=latest, raw=raw)
        self.assertEqual(self.store.get(record.id, owner="alice").revision, latest)
        self.assertEqual(len(self.store.list_photos(record.id, owner="alice")), MAX_PHOTOS_PER_OBSERVATION)

    def test_concurrent_uploads_cannot_share_the_same_revision(self) -> None:
        record = self.store.create(owner="alice", title="Photos")
        raw = self.photo()

        def add():
            try:
                return self.store.add_photo(record.id, owner="alice", revision=1, raw=raw)
            except RevisionConflict:
                return None

        with ThreadPoolExecutor(max_workers=2) as workers:
            submitted = (workers.submit(add), workers.submit(add))
            winner, = (photo for task in submitted if (photo := task.result()) is not None)
        self.assertEqual(self.store.list_photos(record.id, owner="alice"), (winner,))

    def test_photo_deletion_and_note_edit_cannot_share_a_revision(self) -> None:
        record = self.store.create(owner="alice", title="Before")
        photo = self.store.add_photo(record.id, owner="alice", revision=1, raw=self.photo())

        def try_write(operation):
            try:
                return operation()
            except RevisionConflict:
                return None

        with ThreadPoolExecutor(max_workers=2) as workers:
            removed = workers.submit(try_write, lambda: self.store.delete_photo(
                record.id, photo.id, owner="alice", revision=2,
            ))
            edited = workers.submit(try_write, lambda: self.store.update(
                record.id, owner="alice", revision=2, title="After", notes="",
            ))
        self.assertNotEqual(removed.result() is None, edited.result() is None)
        updated = self.store.get(record.id, owner="alice")
        self.assertEqual(updated.revision, 3)
        self.assertEqual(updated.title, "After" if edited.result() is not None else "Before")
        self.assertEqual(self.store.list_photos(record.id, owner="alice"),
                         () if removed.result() is not None else (photo,))

    def test_adding_photo_table_preserves_existing_notes(self) -> None:
        record = self.store.create(owner="alice", title="Before photos")
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("DROP TABLE observation_photos")
        upgraded = ObservationStore(self.database)
        self.assertEqual(upgraded.get(record.id, owner="alice"), record)
        self.assertIsNotNone(upgraded.add_photo(record.id, owner="alice", revision=1, raw=self.photo()))

    def test_export_is_private_and_contains_only_the_owners_notes_and_clean_photos(self) -> None:
        alice = self.store.create(owner="alice", title="A", notes="private text A")
        bob = self.store.create(owner="bob", title="B", notes="private text B")
        alice_photo = self.store.add_photo(alice.id, owner="alice", revision=1, raw=self.photo())
        bob_photo = self.store.add_photo(bob.id, owner="bob", revision=1, raw=self.photo("blue"))
        for owner, observation, photo in (("alice", alice, alice_photo), ("bob", bob, bob_photo)):
            with self.subTest(owner=owner), self.store.export_journal(owner=owner) as data:
                expected = f"photos/{observation.id}/{photo.id}.jpg"
                self.assertEqual(os.fstat(data.fileno()).st_mode & 0o077, 0)
                with ZipFile(data) as archive:
                    self.assertCountEqual(archive.namelist(), ["journal.json", expected])
                    manifest = json.loads(archive.read("journal.json"))
                    row, = manifest["observations"]
                    self.assertEqual(manifest["schema_version"], "fieldguide.journal-export/v1")
                    self.assertEqual(row["id"], observation.id)
                    self.assertEqual(row["notes"], observation.notes)
                    self.assertEqual(row["revision"], 2)
                    self.assertNotIn("owner", row)
                    attachment, = row["photos"]
                    self.assertEqual(attachment["path"], expected)
                    self.assertEqual(attachment["media_type"], "image/jpeg")
                    jpeg = archive.read(expected)
                    self.assertEqual(jpeg, self.store.get_photo(observation.id, photo.id, owner=owner).jpeg)
                    self.assertNotIn(b"PRIVATE_COMMENT", jpeg)
            self.assertTrue(data.closed)

    def test_export_limits_fail_before_exposing_archive_and_are_owner_scoped(self) -> None:
        alice = self.store.create(owner="alice", title="A")
        self.store.add_photo(alice.id, owner="alice", revision=1, raw=self.photo())
        for limit in ("MAX_EXPORT_OBSERVATIONS", "MAX_EXPORT_PHOTO_BYTES"):
            with self.subTest(limit=limit), patch(f"fieldjournal.observations.{limit}", 0):
                with self.assertRaises(ExportLimitExceeded), self.store.export_journal(owner="alice"):
                    self.fail("partial archive was exposed")
                with self.store.export_journal(owner="bob") as data, ZipFile(data) as archive:
                    self.assertEqual(archive.namelist(), ["journal.json"])
                    self.assertEqual(json.loads(archive.read("journal.json"))["observations"], [])

    def test_export_rejects_noncanonical_archive_paths(self) -> None:
        record = self.store.create(owner="alice", title="A")
        photo = self.store.add_photo(record.id, owner="alice", revision=1, raw=self.photo())
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("UPDATE observation_photos SET id = ? WHERE id = ?", ("../../../bad", photo.id))
        with self.assertRaises(ObservationError), self.store.export_journal(owner="alice"):
            self.fail("archive with an invalid filename was exposed")

    def test_export_uses_one_snapshot_while_another_connection_writes(self) -> None:
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
        record = self.store.create(owner="alice", title="Before")
        first = self.store.add_photo(record.id, owner="alice", revision=1, raw=self.photo())
        write = ZipFile.writestr
        inserted = []

        def write_with_concurrent_update(archive, path, data):
            if path.endswith(".jpg") and not inserted:
                self.store.update(record.id, owner="alice", revision=2, title="After", notes="")
                inserted.append(self.store.add_photo(record.id, owner="alice", revision=3, raw=self.photo()))
            return write(archive, path, data)

        with patch.object(ZipFile, "writestr", write_with_concurrent_update):
            with self.store.export_journal(owner="alice") as data, ZipFile(data) as archive:
                row, = json.loads(archive.read("journal.json"))["observations"]
                self.assertEqual((row["title"], row["revision"]), ("Before", 2))
                self.assertEqual([photo["id"] for photo in row["photos"]], [first.id])
                self.assertEqual(len(archive.namelist()), 2)
        self.assertEqual(self.store.get(record.id, owner="alice").revision, 4)
        self.assertEqual(len(inserted), 1)

    def test_geo_link_is_owner_bound_replaceable_and_revocable(self) -> None:
        alice = self.store.create(owner="alice", title="A")
        bob = self.store.create(owner="bob", title="B")
        region = project_region(
            {"ok": True, "result": {"count": 1, "regions": [{"id": "test-map"}]}},
            picked_id="test-map", subject="alice", geo_subject="alice", consent=True,
            region_codes={"test-map": "ZZ-TEST"},
        )
        track = project_track(
            requested_id="test-track", returned_id="test-track", subject="alice", geo_subject="alice",
            consent=True, selected_sequence=0,
            selected_point={"sequence": 0, "latitude": 45.5, "longitude": 10, "altitude_m": 17},
        )
        with self.assertRaises(ObservationError):
            self.store.bind_geo(bob.id, owner="bob", revision=1, track=track)
        self.assertIsNone(self.store.bind_geo(
            alice.id, owner="bob", revision=1, track=GeoTrack("bob-track", subject="bob"),
        ))
        self.assertEqual(self.store.bind_geo(alice.id, owner="alice", revision=1, region=region, track=track), 2)
        self.assertIsNone(self.store.get_geo(alice.id, owner="bob"))
        self.assertIsNone(self.store.clear_geo(alice.id, owner="bob", revision=2))
        self.assertEqual(
            ObservationStore(self.database).get_geo(alice.id, owner="alice"),
            ObservationGeo("test-map", "ZZ-TEST", "test-track", 0, 45.5, 10.0),
        )
        with self.assertRaises(RevisionConflict):
            self.store.clear_geo(alice.id, owner="alice", revision=1)
        self.assertEqual(self.store.bind_geo(alice.id, owner="alice", revision=2, region=region), 3)
        self.assertIsNone(self.store.get_geo(alice.id, owner="alice").track_id)
        self.assertEqual(self.store.clear_geo(alice.id, owner="alice", revision=3), 4)
        self.assertIsNone(self.store.get_geo(alice.id, owner="alice"))

    def test_geo_is_opt_in_for_export_and_deleted_with_observation(self) -> None:
        note = self.store.create(owner="alice", title="A")
        self.store.create(owner="bob", title="B")
        self.store.bind_geo(note.id, owner="alice", revision=1, track=GeoTrack(
            "test-track", GeoPoint(0, 12.5, -30.0), subject="alice",
        ))
        for owner, include, should_include in (("alice", False, False), ("bob", True, False), ("alice", True, True)):
            with self.subTest(owner=owner, include=include):
                with self.store.export_journal(owner=owner, include_geo=include) as data, ZipFile(data) as archive:
                    row, = json.loads(archive.read("journal.json"))["observations"]
                    self.assertEqual("geo" in row, should_include)
                    if should_include:
                        self.assertEqual(row["geo"]["track_id"], "test-track")
                        self.assertEqual(row["geo"]["latitude"], 12.5)
                        self.assertNotIn("subject", row["geo"])
        self.assertEqual(self.store.clear_geo(note.id, owner="alice", revision=2), 3)
        with self.store.export_journal(owner="alice", include_geo=True) as data, ZipFile(data) as archive:
            row, = json.loads(archive.read("journal.json"))["observations"]
            self.assertNotIn("geo", row)
        self.store.bind_geo(note.id, owner="alice", revision=3, track=GeoTrack("test-track", subject="alice"))
        self.assertTrue(self.store.delete(note.id, owner="alice", revision=4))
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM observation_geo").fetchone(), (0,))
