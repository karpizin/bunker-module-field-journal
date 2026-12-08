from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import tempfile
import threading
import time
import unittest
from contextlib import closing
from io import BytesIO
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from PIL import Image

from fieldjournal.app import EXPORT_PATH, EXPORT_SCOPE, NOTES_PATH, FieldJournalServer, Settings, verify_token
from fieldjournal.geo_context import GeoTrack

KEY = b"k" * 32
def encoded(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def token(**overrides: object) -> str:
    now = int(time.time())
    claims = {
        "iss": "bunker-core", "aud": "field-journal", "sub": "user-a", "sid": "session-a",
        "jti": "token-a", "scp": ["field-journal.read"], "iat": now, "exp": now + 120,
    }
    claims.update(overrides)
    header = encoded(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    unsigned = f"{header}.{encoded(json.dumps(claims).encode())}"
    signature = hmac.new(KEY, unsigned.encode(), hashlib.sha256).digest()
    return f"{unsigned}.{encoded(signature)}"


class AuthTests(unittest.TestCase):
    def test_accepts_core_token(self) -> None:
        claims = verify_token(token(), KEY, "field-journal.read")
        self.assertEqual(claims["sub"], "user-a")

    def test_rejects_bad_signature_audience_expiry_and_identity(self) -> None:
        for candidate in (
            token()[:-2] + "xx",
            "не-токен",
            token(aud="geo"),
            token(exp=int(time.time()) - 1),
            token(sub=""),
        ):
            with self.subTest(candidate=candidate[:25]), self.assertRaises(ValueError):
                verify_token(candidate, KEY, "field-journal.read")

    def test_rejects_missing_scope(self) -> None:
        with self.assertRaises(PermissionError):
            verify_token(token(scp=["field-journal.edit"]), KEY, "field-journal.read")


class JournalExportHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        database = Path(temporary.name) / "observations.sqlite"
        cls.server = FieldJournalServer(("127.0.0.1", 0), Settings("127.0.0.1", 0, KEY, database))
        cls.addClassCleanup(cls.server.server_close)
        with Image.new("RGB", (18, 10), "red") as image:
            raw = BytesIO()
            image.save(raw, "JPEG", comment=b"PRIVATE_COMMENT")
        cls.data = {}
        for subject in ("alice", "bob"):
            note = cls.server.journal.create(owner=subject, title=f"{subject} note")
            photo = cls.server.journal.add_photo(note.id, owner=subject, revision=1, raw=raw.getvalue())
            cls.server.journal.bind_geo(
                note.id, owner=subject, revision=2, track=GeoTrack(f"{subject}-track", subject=subject),
            )
            cls.data[subject] = (note, photo)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.thread.join()

    def export(self, bearer=None, *, path=EXPORT_PATH, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        headers = dict(headers or {})
        if bearer is not None:
            headers["Authorization"] = f"Bearer {bearer}"
        try:
            connection.request("GET", path, body=body, headers=headers)
            result = connection.getresponse()
            return result.status, result.headers, result.read()
        finally:
            connection.close()

    def test_each_signed_subject_gets_only_its_own_archive(self) -> None:
        for owner, other in (("alice", "bob"), ("bob", "alice")):
            with self.subTest(owner=owner):
                bearer = token(sub=owner, scp=[EXPORT_SCOPE])
                status, headers, data = self.export(bearer, headers={"X-Owner-Id": other})
                self.assertEqual(status, 200)
                self.assertEqual(headers["Content-Type"], "application/zip")
                self.assertIn("no-store", headers["Cache-Control"])
                self.assertEqual(int(headers["Content-Length"]), len(data))
                note, photo = self.data[owner]
                expected = f"photos/{note.id}/{photo.id}.jpg"
                with ZipFile(BytesIO(data)) as archive:
                    self.assertCountEqual(archive.namelist(), ["journal.json", expected])
                    row, = json.loads(archive.read("journal.json"))["observations"]
                    self.assertEqual(row["id"], note.id)
                    self.assertNotIn("geo", row)
                    self.assertNotIn(b"PRIVATE_COMMENT", archive.read(expected))

    def test_export_requires_valid_signature_audience_expiry_and_scope(self) -> None:
        unsigned, signature = token(sub="alice", scp=[EXPORT_SCOPE]).rsplit(".", 1)
        tampered = f"{unsigned}.{'B' if signature[0] == 'A' else 'A'}{signature[1:]}"
        for bearer in (None, tampered, token(aud="geo", scp=[EXPORT_SCOPE]),
                       token(exp=int(time.time()) - 1, scp=[EXPORT_SCOPE])):
            with self.subTest(bearer=bearer), patch.object(self.server.journal, "export_journal") as export:
                self.assertEqual(self.export(bearer)[0], 401)
                export.assert_not_called()
        self.assertEqual(self.export(token())[0], 403)

    def test_export_rejects_arguments_and_refuses_busy_or_over_limit(self) -> None:
        bearer = token(sub="alice", scp=[EXPORT_SCOPE])
        self.assertEqual(self.export(bearer, path=EXPORT_PATH + "?owner_id=bob")[0], 400)
        self.assertEqual(self.export(bearer, body=b'{"owner_id":"bob"}')[0], 400)
        with self.server.export_slot:
            self.assertEqual(self.export(bearer)[0], 503)
        with patch("fieldjournal.observations.MAX_EXPORT_OBSERVATIONS", 0):
            status, headers, body = self.export(bearer)
        self.assertEqual(status, 413)
        self.assertEqual(headers["Content-Type"], "application/json; charset=utf-8")
        self.assertEqual(json.loads(body)["error"]["code"], "export_limit")
        self.assertEqual(self.export(bearer)[0], 200)

    def test_ui_is_separate_and_returns_no_private_data(self) -> None:
        status, headers, body = self.export(path="/")
        self.assertEqual(status, 200)
        self.assertIn("Полевой дневник", body.decode())
        self.assertNotIn(b"alice note", body)
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertEqual(self.export(path="/journal.js")[0], 200)
        self.assertEqual(self.export(path="/tools/search")[0], 404)

    def test_read_scope_and_audience_do_not_leak_notes(self) -> None:
        self.assertEqual(self.export(path=NOTES_PATH)[0], 401)
        old_audience = token(aud="fieldguide", scp=["field-journal.read"])
        self.assertEqual(self.export(old_audience, path=NOTES_PATH)[0], 401)
        self.assertEqual(self.export(token(scp=[EXPORT_SCOPE]), path=NOTES_PATH)[0], 403)
        bearer = token(sub="alice")
        status, headers, body = self.export(bearer, path=NOTES_PATH, headers={"X-Owner-Id": "bob"})
        self.assertEqual(status, 200)
        self.assertIn("no-store", headers["Cache-Control"])
        self.assertIn(b"alice note", body)
        self.assertNotIn(b"bob note", body)
        self.assertEqual(self.export(bearer, path=NOTES_PATH + "?owner=bob")[0], 400)

    def test_create_requires_edit_scope_and_uses_signed_subject(self) -> None:
        def create(bearer, body):
            with closing(http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)) as connection:
                connection.request("POST", NOTES_PATH, json.dumps(body), {
                    "Content-Type": "application/json", "Authorization": "Bearer " + bearer,
                })
                reply = connection.getresponse()
                return reply.status, json.loads(reply.read())

        payload = {"title": "Synthetic journal entry", "notes": "Synthetic test"}
        self.assertEqual(create(token(sub="carol"), payload)[0], 403)
        bearer = token(sub="carol", scp=["field-journal.edit"])
        self.assertEqual(create(bearer, dict(payload, owner="alice"))[0], 400)
        status, response = create(bearer, payload)
        self.assertEqual(status, 201)
        identifier = response["result"]["id"]
        self.assertIsNotNone(self.server.journal.get(identifier, owner="carol"))
        self.assertIsNone(self.server.journal.get(identifier, owner="alice"))

    def test_list_cursor_does_not_change_owner(self) -> None:
        subject = "list-test"
        journals = sorted(
            self.server.journal.create(owner=subject, title=label).id for label in ("one", "two")
        )
        bearer = token(sub=subject)
        with patch("fieldjournal.app.PAGE_SIZE", 1):
            status, _, first = self.export(bearer, path=NOTES_PATH)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(first)["result"]["next"], journals[0])
            status, _, second = self.export(bearer, path=NOTES_PATH + "?after=" + journals[0])
            self.assertEqual(status, 200)
            result = json.loads(second)["result"]
            self.assertIsNone(result["next"])
            self.assertEqual([row["id"] for row in result["items"]], journals[1:])

    def mutate(self, method, identifier, bearer=None, *, revision=1, body=None, extra_headers=None):
        headers = dict(extra_headers or {})
        if bearer is not None:
            headers["Authorization"] = f"Bearer {bearer}"
        if revision is not None:
            headers["If-Match"] = f'"{revision}"'
        if body is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(body)
        with closing(http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)) as connection:
            connection.request(method, f"{NOTES_PATH}/{identifier}", body=body, headers=headers)
            response = connection.getresponse()
            return response.status, json.loads(response.read())

    def test_owner_can_edit_and_delete_only_current_revision(self) -> None:
        owner = "edit-test"
        bearer = token(sub=owner, scp=["field-journal.edit"])
        note = self.server.journal.create(owner=owner, title="Before")
        payload = {"title": "Новая запись", "notes": "Содержимое"}
        status, response = self.mutate("PUT", note.id, bearer, body=payload)
        self.assertEqual(status, 200)
        row = response["result"]
        self.assertEqual((row["id"], row["title"], row["notes"], row["revision"]),
                         (note.id, payload["title"], payload["notes"], 2))
        self.assertEqual(row["created_at"], note.created_at)
        for method, body in (("PUT", {"title": "Stale", "notes": ""}), ("DELETE", None)):
            with self.subTest(method=method):
                status, response = self.mutate(method, note.id, bearer, body=body)
                self.assertEqual(status, 412)
                self.assertEqual(response["error"]["code"], "revision_conflict")
                self.assertEqual(self.server.journal.get(note.id, owner=owner).title, payload["title"])
        status, response = self.mutate("DELETE", note.id, bearer, revision=2)
        self.assertEqual(status, 200)
        self.assertEqual(response["result"], {"id": note.id, "deleted": True})
        self.assertIsNone(self.server.journal.get(note.id, owner=owner))
        self.assertEqual(self.mutate("DELETE", note.id, bearer, revision=2)[0], 404)

    def test_mutations_require_edit_scope_and_do_not_disclose_other_subjects(self) -> None:
        bob_note, _ = self.data["bob"]
        alice = token(sub="alice", scp=["field-journal.edit"])
        for method, body in (("PUT", {"title": "Test", "notes": ""}), ("DELETE", None)):
            with self.subTest(method=method):
                self.assertEqual(self.mutate(method, bob_note.id, body=body)[0], 401)
                self.assertEqual(self.mutate(method, bob_note.id, token(sub="bob"), body=body)[0], 403)
                missing = self.mutate(method, "0" * 32, alice, body=body)
                self.assertEqual(missing[0], 404)
                foreign = self.mutate(method, bob_note.id, alice, body=body,
                                      extra_headers={"X-Owner-Id": "bob"})
                self.assertEqual(foreign, missing)
        self.assertEqual(self.server.journal.get(bob_note.id, owner="bob").title, "bob note")

    def test_mutations_reject_missing_revision_or_unexpected_arguments(self) -> None:
        bearer = token(sub="alice", scp=["field-journal.edit"])
        note, _ = self.data["alice"]
        for method, body in (("PUT", {"title": "Test", "notes": ""}), ("DELETE", None)):
            with self.subTest(method=method):
                status, response = self.mutate(method, note.id, bearer, revision=None, body=body)
                self.assertEqual(status, 428)
                self.assertEqual(response["error"]["code"], "revision_required")
                self.assertEqual(self.mutate(method, note.id, bearer, revision=0, body=body)[0], 400)
        self.assertEqual(self.mutate("PUT", note.id, bearer, revision=3,
                                     body={"title": "Test", "notes": "", "owner": "bob"})[0], 400)
        self.assertEqual(self.mutate("DELETE", note.id, bearer, revision=3, body={})[0], 400)
        self.assertEqual(self.server.journal.get(note.id, owner="alice").title, "alice note")


if __name__ == "__main__":
    unittest.main()
