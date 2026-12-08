from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

from PIL import Image

from fieldjournal.app import FieldJournalServer, Settings
from fieldjournal.backup import BackupError, create_snapshot, restore_snapshot
from fieldjournal.geo_context import GeoTrack
from fieldjournal.observations import ObservationStore


class BackupTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "live.sqlite"
        self.snapshot = self.root / "backup.sqlite"
        self.target = self.root / "clean.sqlite"
        self.store = ObservationStore(self.source)

    @staticmethod
    def digest(path: Path) -> str:
        with path.open("rb") as file:
            return hashlib.file_digest(file, "sha256").hexdigest()

    def cli(self, *args: str | Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-B", "-m", "fieldjournal.backup", *map(str, args)],
            capture_output=True, text=True, timeout=10,
        )

    def test_cli_restores_two_owners_photos_and_revisions_from_live_wal(self) -> None:
        data = {}
        with closing(sqlite3.connect(self.source)) as writer:
            self.assertEqual(writer.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute("BEGIN")
            writer.execute("SELECT count(*) FROM observations").fetchone()
            for owner, color in (("alice", "red"), ("bob", "blue")):
                with Image.new("RGB", (18, 10), color) as image, BytesIO() as raw:
                    image.save(raw, "PNG")
                    note = self.store.create(owner=owner, title=f"Заметка {owner}", notes="Текст до снимка")
                    upload = self.store.add_photo(note.id, owner=owner, revision=1, raw=raw.getvalue())
                self.store.bind_geo(note.id, owner=owner, revision=2, track=GeoTrack(f"track-{owner}", subject=owner))
                data[owner] = (
                    self.store.get(note.id, owner=owner),
                    self.store.get_photo(note.id, upload.id, owner=owner),
                    self.store.get_geo(note.id, owner=owner),
                )
            self.assertGreater(self.source.with_name("live.sqlite-wal").stat().st_size, 32)
            with closing(sqlite3.connect(self.source)) as uncommitted:
                uncommitted.execute("UPDATE observations SET notes = 'not committed'")
                create = self.cli("create", self.source, self.snapshot)
                self.assertEqual(create.returncode, 0, create.stderr)
            writer.rollback()
            alice, _, _ = data["alice"]
            self.store.update(alice.id, owner="alice", revision=3, title=alice.title, notes="Поздняя запись")

        receipt = json.loads(create.stdout)
        self.assertEqual(receipt["counts"], {"observations": 2, "observation_photos": 2, "observation_geo": 2})
        self.assertEqual(receipt["size_bytes"], self.snapshot.stat().st_size)
        self.assertEqual(receipt["sha256"], self.digest(self.snapshot))
        self.assertEqual(stat.S_IMODE(self.snapshot.stat().st_mode), 0o600)
        self.assertFalse(self.snapshot.with_name("backup.sqlite-wal").exists())
        self.assertNotIn("alice", create.stdout)
        self.assertNotIn("bob", create.stdout)

        restore = self.cli("restore", self.snapshot, self.target, "--sha256", receipt["sha256"])
        self.assertEqual(restore.returncode, 0, restore.stderr)
        self.assertEqual(json.loads(restore.stdout)["counts"], receipt["counts"])
        self.assertEqual(self.digest(self.target), receipt["sha256"])
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o600)
        self.assertEqual(self.store.get(alice.id, owner="alice").notes, "Поздняя запись")

        with FieldJournalServer(("127.0.0.1", 0), Settings("127.0.0.1", 0, b"t" * 32, self.target)) as restored:
            for owner, other in (("alice", "bob"), ("bob", "alice")):
                note, photo, geo = data[owner]
                with self.subTest(owner=owner):
                    self.assertEqual(restored.journal.list(owner=owner), (note,))
                    self.assertEqual(restored.journal.get_photo(note.id, photo.info.id, owner=owner), photo)
                    self.assertEqual(restored.journal.get_geo(note.id, owner=owner), geo)
                    self.assertIsNone(restored.journal.get(note.id, owner=other))
                    self.assertIsNone(restored.journal.get_photo(note.id, photo.info.id, owner=other))
            self.assertIsNotNone(restored.journal.update(
                alice.id, owner="alice", revision=3, title=alice.title, notes="Работа после восстановления",
            ))
        self.assertEqual(ObservationStore(self.target).get(alice.id, owner="alice").revision, 4)
        self.assertEqual(self.store.get(alice.id, owner="alice").notes, "Поздняя запись")

    def test_refuses_to_overwrite_live_database_snapshot_symlink_or_sidecars(self) -> None:
        receipt = create_snapshot(self.source, self.snapshot)
        source_digest = self.digest(self.source)
        with self.assertRaisesRegex(BackupError, "already exists"):
            create_snapshot(self.source, self.snapshot)
        with self.assertRaisesRegex(BackupError, "already exists"):
            restore_snapshot(self.snapshot, self.source, receipt["sha256"])
        self.target.symlink_to(self.root / "nonexistent.sqlite")
        with self.assertRaisesRegex(BackupError, "already exists"):
            restore_snapshot(self.snapshot, self.target, receipt["sha256"])
        self.assertTrue(self.target.is_symlink())
        different = self.root / "new.sqlite"
        sidecar = different.with_name("new.sqlite-wal")
        sidecar.write_bytes(b"existing sidecar")
        with self.assertRaisesRegex(BackupError, "sidecars"):
            restore_snapshot(self.snapshot, different, receipt["sha256"])
        self.assertEqual(sidecar.read_bytes(), b"existing sidecar")
        self.assertFalse(different.exists())
        self.assertEqual(self.digest(self.source), source_digest)
        self.assertEqual(self.digest(self.snapshot), receipt["sha256"])

    def test_rejects_changed_bytes_and_never_publishes_partial_restore(self) -> None:
        receipt = create_snapshot(self.source, self.snapshot)
        with self.snapshot.open("ab") as file:
            file.write(b"unexpected bytes")
        result = self.cli("restore", self.snapshot, self.target, "--sha256", receipt["sha256"])
        self.assertEqual(result.returncode, 1)
        self.assertIn("SHA-256 mismatch", result.stderr)
        self.assertFalse(self.target.exists())
        self.assertEqual(list(self.root.glob(".fieldjournal-*")), [])

    def test_rejects_main_file_copied_without_wal_even_with_correct_hash(self) -> None:
        with closing(sqlite3.connect(self.source)) as db:
            self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
            shutil.copyfile(self.source, self.snapshot)
            self.snapshot.chmod(0o600)
        with self.assertRaisesRegex(BackupError, "standalone SQLite snapshot"):
            restore_snapshot(self.snapshot, self.target, self.digest(self.snapshot))
        self.assertFalse(self.target.exists())

    def test_rejects_wrong_schema_and_orphaned_attachment_even_with_correct_hash(self) -> None:
        with closing(sqlite3.connect(self.snapshot)) as db:
            db.execute("CREATE TABLE unrelated(data TEXT)")
        self.snapshot.chmod(0o600)
        with self.assertRaisesRegex(BackupError, "unsupported Field Journal database schema"):
            restore_snapshot(self.snapshot, self.target, self.digest(self.snapshot))
        with closing(sqlite3.connect(self.source)) as db, db:
            db.execute("INSERT INTO observation_photos VALUES ('alice', 'orphan', 'photo', 1, 1, x'00', 'now')")
        with self.assertRaisesRegex(BackupError, "integrity validation"):
            create_snapshot(self.source, self.target)
        self.assertFalse(self.target.exists())
        self.assertEqual(list(self.root.glob(".fieldjournal-*")), [])

    def test_refuses_shared_output_directory_and_shared_input_file(self) -> None:
        shared = self.root / "shared"
        shared.mkdir(mode=0o755)
        with self.assertRaisesRegex(BackupError, "private.*0700"):
            create_snapshot(self.source, shared / "snapshot.sqlite")
        self.source.chmod(0o644)
        with self.assertRaisesRegex(BackupError, "private regular file"):
            create_snapshot(self.source, self.snapshot)
        self.assertFalse(self.snapshot.exists())

    def test_live_exclusive_lock_refuses_backup_without_publishing(self) -> None:
        with closing(sqlite3.connect(self.source)) as writer:
            writer.execute("BEGIN EXCLUSIVE")
            with patch("fieldjournal.backup._readonly") as readonly:
                readonly.side_effect = lambda path: sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=0)
                with self.assertRaisesRegex(BackupError, "live database is busy"):
                    create_snapshot(self.source, self.snapshot)
        self.assertFalse(self.snapshot.exists())
