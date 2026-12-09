"""HTTP service for the Field Journal module."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import shutil
import sqlite3
import time
from contextlib import ExitStack
from dataclasses import asdict, dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import BoundedSemaphore
from typing import Any
from urllib.parse import parse_qs, urlsplit

from .observations import ExportLimitExceeded, ObservationError, ObservationStore, PhotoQuotaExceeded, RevisionConflict
from .photos import MAX_PHOTO_BYTES, PhotoError

MODULE_ID = "field-journal"
MAX_BODY_BYTES = 65536
PAGE_SIZE = 50
EXPORT_PATH = "/v1/observations/export"
EXPORT_SCOPE = "field-journal.export"
GATEWAY_EXPORT_SCOPE = "field-journal.export.read"
NOTES_PATH = "/v1/observations"
PHOTO_PATH = re.compile(rf"{NOTES_PATH}/([0-9a-f]{{32}})/photos(?:/([0-9a-f]{{32}}))?")
EDIT_SCOPE = "field-journal.edit"
UI_DIR = Path(__file__).with_name("ui")
READ_SCOPE = "field-journal.read"


def _unique_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _decode_base64url(value: str) -> bytes:
    try:
        return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise ValueError("invalid token encoding") from exc


@dataclass(frozen=True)
class Settings:
    host: str
    port: int
    signing_key: bytes
    observation_db: Path

    @classmethod
    def from_env(cls) -> Settings:
        encoded_key = os.environ.get("BUNKER_MODULE_SIGNING_KEY", "")
        key = _decode_base64url(encoded_key)
        if len(key) < 32:
            raise ValueError("BUNKER_MODULE_SIGNING_KEY must contain at least 32 bytes")
        host = os.environ.get("FIELDJOURNAL_LISTEN_HOST", "127.0.0.1")
        port = int(os.environ.get("FIELDJOURNAL_LISTEN_PORT", "8100"))
        if host not in ("127.0.0.1", "localhost"):
            raise ValueError("Field Journal pilot must listen on loopback")
        if not 0 < port < 65536:
            raise ValueError("FIELDJOURNAL_LISTEN_PORT must be between 1 and 65535")
        configured_db = os.environ.get("FIELDJOURNAL_OBSERVATION_DB")
        if not configured_db or not Path(configured_db).is_absolute():
            raise ValueError("FIELDJOURNAL_OBSERVATION_DB must be an absolute path")
        return cls(host=host, port=port, signing_key=key, observation_db=Path(configured_db))


def verify_token(token: str, signing_key: bytes, required_scope: str | tuple[str, ...]) -> dict[str, Any]:
    if not token.isascii():
        raise ValueError("invalid token encoding")
    parts = token.split(".")
    if len(parts) != 3 or any(not part for part in parts):
        raise ValueError("invalid token format")
    header_part, claims_part, signature_part = parts
    try:
        header = json.loads(_decode_base64url(header_part))
        claims = json.loads(_decode_base64url(claims_part))
        signature = _decode_base64url(signature_part)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        raise ValueError("invalid token payload") from exc
    if header != {"alg": "HS256", "typ": "JWT"} or not isinstance(claims, dict):
        raise ValueError("unsupported token")
    expected = hmac.new(signing_key, f"{header_part}.{claims_part}".encode("ascii"), hashlib.sha256).digest()
    if not hmac.compare_digest(expected, signature):
        raise ValueError("invalid token signature")
    now = int(time.time())
    if claims.get("iss") != "bunker-core" or claims.get("aud") != MODULE_ID:
        raise ValueError("invalid token issuer or audience")
    if type(claims.get("iat")) is not int or claims["iat"] > now + 30:
        raise ValueError("invalid token issue time")
    if type(claims.get("exp")) is not int or claims["exp"] <= now:
        raise ValueError("token expired")
    if any(not isinstance(claims.get(name), str) or not claims[name] for name in ("sub", "sid", "jti")):
        raise ValueError("token identity is incomplete")
    scopes = claims.get("scp")
    if not isinstance(scopes, list) or not all(isinstance(scope, str) for scope in scopes):
        raise ValueError("invalid token scopes")
    accepted = (required_scope,) if isinstance(required_scope, str) else required_scope
    if not any(scope in scopes for scope in accepted):
        raise PermissionError("required scope is missing")
    return claims


class FieldJournalServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address: tuple[str, int], settings: Settings):
        self.settings = settings
        self.journal = ObservationStore(settings.observation_db)
        self.export_slot = BoundedSemaphore(1)
        self.photo_upload_slot = BoundedSemaphore(1)
        super().__init__(address, FieldJournalHandler)


class FieldJournalHandler(BaseHTTPRequestHandler):
    server: FieldJournalServer

    def _respond(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/health/ready":
            self._respond(HTTPStatus.OK, {"status": "ready", "module": MODULE_ID})
        elif self.path == "/" or self.path == "/journal.js" or self.path == "/journal.css":
            self._serve_ui()
        elif self.path.partition("?")[0] == NOTES_PATH:
            self._list_notes()
        elif self.path.partition("?")[0] == EXPORT_PATH:
            self._export_journal(self.server.journal)
        elif match := PHOTO_PATH.fullmatch(self.path):
            self._serve_photos(*match.groups())
        else:
            self._respond(HTTPStatus.NOT_FOUND, {"ok": False, "error": {"code": "not_found", "message": "Route not found", "retryable": False}})

    def _authenticate(self, scope: str | tuple[str, ...]) -> dict[str, Any] | None:
        values = self.headers.get_all("Authorization", [])
        authorization = values[0] if len(values) == 1 else ""
        if not authorization.lower().startswith("bearer "):
            self._respond(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": {"code": "unauthorized", "message": "Module token required", "retryable": False}})
            return None
        try:
            return verify_token(authorization[7:].strip(), self.server.settings.signing_key, scope)
        except PermissionError:
            self._respond(HTTPStatus.FORBIDDEN, {"ok": False, "error": {"code": "forbidden", "message": "Required scope missing", "retryable": False}})
        except ValueError:
            self._respond(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": {"code": "unauthorized", "message": "Invalid module token", "retryable": False}})
        return None

    def _export_error(self, status: HTTPStatus, code: str, message: str) -> None:
        self._respond(status, {"ok": False, "error": {
            "code": code, "message": message, "retryable": status == HTTPStatus.SERVICE_UNAVAILABLE,
        }})

    def _export_journal(self, journal: ObservationStore) -> None:
        claims = self._authenticate((EXPORT_SCOPE, GATEWAY_EXPORT_SCOPE))
        if claims is None:
            return
        lengths = self.headers.get_all("Content-Length", [])
        if self.path != EXPORT_PATH or self.headers.get_all("Transfer-Encoding") or lengths not in ([], ["0"]):
            self._export_error(HTTPStatus.BAD_REQUEST, "invalid_arguments", "Export accepts no URL or body arguments")
            return
        if not self.server.export_slot.acquire(blocking=False):
            self._export_error(HTTPStatus.SERVICE_UNAVAILABLE, "export_busy", "Another export is in progress")
            return
        with ExitStack() as stack:
            stack.callback(self.server.export_slot.release)
            try:
                archive = stack.enter_context(journal.export_journal(owner=claims["sub"]))
                length = archive.seek(0, os.SEEK_END)
                archive.seek(0)
            except ExportLimitExceeded:
                self._export_error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "export_limit", "Journal exceeds export limits")
                return
            except ObservationError:
                self._export_error(HTTPStatus.BAD_REQUEST, "invalid_export", "Journal cannot be exported")
                return
            except (OSError, sqlite3.Error):
                self._export_error(HTTPStatus.SERVICE_UNAVAILABLE, "export_unavailable", "Journal export is unavailable")
                return
            try:
                self.connection.settimeout(15)
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Disposition", 'attachment; filename="field-journal.zip"')
                self.send_header("Content-Length", str(length))
                self.send_header("Cache-Control", "no-store, private")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                shutil.copyfileobj(archive, self.wfile, length=64 * 1024)
            except OSError:
                self.close_connection = True

    def _fail(self, status: HTTPStatus, code: str) -> None:
        self._respond(status, {"ok": False, "error": {"code": code}})

    def _read_body(self, content_type: str, max_bytes: int) -> bytes | None:
        content_types = self.headers.get_all("Content-Type", [])
        if (self.headers.get_all("Transfer-Encoding") or len(content_types) != 1
                or content_types[0].split(";")[0].strip().lower() != content_type):
            self._fail(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "invalid_body")
            return None
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,8}", lengths[0]):
            self._respond(HTTPStatus.BAD_REQUEST, {"ok": False, "error": {"code": "invalid_body", "message": "One valid Content-Length is required", "retryable": False}})
            return None
        size = int(lengths[0])
        if size > max_bytes:
            self._fail(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "invalid_body")
            return None
        try:
            self.connection.settimeout(10)
            raw = self.rfile.read(size)
            if len(raw) == size:
                return raw
            self._fail(HTTPStatus.BAD_REQUEST, "invalid_body")
        except OSError:
            self.close_connection = True
        return None

    def _read_arguments(self) -> dict[str, Any] | None:
        raw = self._read_body("application/json", MAX_BODY_BYTES)
        if raw is None:
            return None
        try:
            arguments = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_json_pairs)
            if not isinstance(arguments, dict):
                raise ValueError("expected an object")
            return arguments
        except (ValueError, RecursionError):
            self._respond(HTTPStatus.BAD_REQUEST, {"ok": False, "error": {"code": "invalid_arguments", "message": "Expected a JSON object without duplicate keys", "retryable": False}})
        return None

    def _serve_ui(self) -> None:
        files = {
            "/": ("index.html", "text/html"),
            "/journal.js": ("journal.js", "text/javascript"),
            "/journal.css": ("journal.css", "text/css"),
        }
        filename, content_type = files[self.path]
        body = (UI_DIR / filename).read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def _list_notes(self) -> None:
        claims = self._authenticate(READ_SCOPE)
        if claims is None:
            return
        try:
            query = parse_qs(urlsplit(self.path).query, strict_parsing=True, keep_blank_values=True, max_num_fields=1)
            if query.keys() - {"after"}:
                raise ValueError("unexpected list arguments")
            rows = self.server.journal.list(
                owner=claims["sub"], after=query.get("after", [None])[0], limit=PAGE_SIZE + 1,
            )
        except ValueError:
            self._respond(HTTPStatus.BAD_REQUEST, {"ok": False, "error": {"code": "invalid_arguments"}})
            return
        except sqlite3.Error:
            self._respond(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": {"code": "storage_unavailable"}})
            return
        self._respond(HTTPStatus.OK, {"ok": True, "result": {
            "items": [asdict(row) for row in rows[:PAGE_SIZE]],
            "next": rows[PAGE_SIZE - 1].id if len(rows) > PAGE_SIZE else None,
        }})

    def do_PUT(self) -> None:
        self._mutate_note(delete=False)

    def do_DELETE(self) -> None:
        if (match := PHOTO_PATH.fullmatch(self.path)) and match[2] is not None:
            self._write_photo(match[1], match[2])
            return
        self._mutate_note(delete=True)

    def _read_revision(self) -> int | None:
        versions = self.headers.get_all("If-Match", [])
        if not versions:
            self._fail(HTTPStatus.PRECONDITION_REQUIRED, "revision_required")
        elif len(versions) != 1 or not re.fullmatch(r'"[1-9][0-9]{0,18}"', versions[0]):
            self._fail(HTTPStatus.BAD_REQUEST, "invalid_revision")
        else:
            return int(versions[0][1:-1])
        return None

    def _has_body(self) -> bool:
        return bool(self.headers.get_all("Transfer-Encoding")) or self.headers.get_all("Content-Length", []) not in ([], ["0"])

    def _serve_photos(self, identifier: str, photo_id: str | None) -> None:
        claims = self._authenticate(READ_SCOPE)
        if claims is None:
            return
        if self._has_body():
            self._fail(HTTPStatus.BAD_REQUEST, "invalid_arguments")
            return
        owner = claims["sub"]
        journal = self.server.journal
        try:
            if photo_id is None:
                photos = journal.list_photos(identifier, owner=owner)
                if photos or journal.get(identifier, owner=owner) is not None:
                    self._respond(HTTPStatus.OK, {"ok": True, "result": {"items": [asdict(p) for p in photos]}})
                    return
                photo = None
            else:
                photo = journal.get_photo(identifier, photo_id, owner=owner)
        except ObservationError:
            self._fail(HTTPStatus.BAD_REQUEST, "invalid_arguments")
            return
        except sqlite3.Error:
            self._fail(HTTPStatus.SERVICE_UNAVAILABLE, "storage_unavailable")
            return
        if photo is None:
            self._fail(HTTPStatus.NOT_FOUND, "not_found")
            return
        try:
            self.connection.settimeout(10)
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "image/jpeg")
            self.send_header("Content-Length", str(len(photo.jpeg)))
            self.send_header("Cache-Control", "no-store, private")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(photo.jpeg)
        except OSError:
            self.close_connection = True

    def _write_photo(self, identifier: str, photo_id: str | None) -> None:
        claims = self._authenticate(EDIT_SCOPE)
        if claims is None:
            return
        revision = self._read_revision()
        if revision is None:
            return
        owner = claims["sub"]
        journal = self.server.journal
        try:
            if photo_id is not None:
                if self._has_body():
                    raise ObservationError("delete does not accept a body")
                updated = journal.delete_photo(identifier, photo_id, owner=owner, revision=revision)
                if updated is not None:
                    self._respond(HTTPStatus.OK, {"ok": True, "result": {"revision": updated}})
                    return
            else:
                if not self.server.photo_upload_slot.acquire(blocking=False):
                    self._fail(HTTPStatus.SERVICE_UNAVAILABLE, "photo_upload_busy")
                    return
                try:
                    raw = self._read_body("application/octet-stream", MAX_PHOTO_BYTES)
                    if raw is None:
                        return
                    photo = journal.add_photo(identifier, owner=owner, revision=revision, raw=raw)
                finally:
                    self.server.photo_upload_slot.release()
                if photo is not None:
                    self._respond(HTTPStatus.CREATED, {"ok": True, "result": {
                        "photo": asdict(photo), "revision": revision + 1,
                    }})
                    return
        except RevisionConflict:
            self._fail(HTTPStatus.PRECONDITION_FAILED, "revision_conflict")
            return
        except PhotoQuotaExceeded:
            self._fail(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "photo_quota")
            return
        except PhotoError:
            self._fail(HTTPStatus.UNPROCESSABLE_ENTITY, "invalid_photo")
            return
        except ObservationError:
            self._fail(HTTPStatus.BAD_REQUEST, "invalid_arguments")
            return
        except sqlite3.Error:
            self._fail(HTTPStatus.SERVICE_UNAVAILABLE, "storage_unavailable")
            return
        self._fail(HTTPStatus.NOT_FOUND, "not_found")

    def _mutate_note(self, *, delete: bool) -> None:
        prefix = NOTES_PATH + "/"
        if not self.path.startswith(prefix):
            self._fail(HTTPStatus.NOT_FOUND, "not_found")
            return
        claims = self._authenticate(EDIT_SCOPE)
        if claims is None:
            return
        identifier = self.path.removeprefix(prefix)
        revision = self._read_revision()
        if revision is None:
            return
        journal = self.server.journal
        try:
            if delete:
                if self._has_body():
                    raise ObservationError("delete does not accept a body")
                found = journal.delete(identifier, owner=claims["sub"], revision=revision)
                result = {"id": identifier, "deleted": True}
            else:
                arguments = self._read_arguments()
                if arguments is None:
                    return
                if arguments.keys() != {"title", "notes"}:
                    raise ObservationError("unexpected update fields")
                row = journal.update(identifier, owner=claims["sub"], revision=revision, **arguments)
                found = row is not None
                result = asdict(row) if row is not None else None
        except RevisionConflict:
            self._fail(HTTPStatus.PRECONDITION_FAILED, "revision_conflict")
            return
        except ObservationError:
            self._fail(HTTPStatus.BAD_REQUEST, "invalid_arguments")
            return
        except sqlite3.Error:
            self._fail(HTTPStatus.SERVICE_UNAVAILABLE, "storage_unavailable")
            return
        if not found:
            self._fail(HTTPStatus.NOT_FOUND, "not_found")
            return
        self._respond(HTTPStatus.OK, {"ok": True, "result": result})

    def do_POST(self) -> None:
        if (match := PHOTO_PATH.fullmatch(self.path)) and match[2] is None:
            self._write_photo(match[1], None)
            return
        if self.path not in (NOTES_PATH, "/tools/capabilities"):
            self._respond(HTTPStatus.NOT_FOUND, {"ok": False, "error": {"code": "not_found"}})
            return
        claims = self._authenticate(EDIT_SCOPE if self.path == NOTES_PATH else READ_SCOPE)
        if claims is None:
            return
        arguments = self._read_arguments()
        if arguments is None:
            return
        try:
            if self.path == NOTES_PATH:
                if not {"title"} <= arguments.keys() <= {"title", "notes"}:
                    raise ObservationError("unexpected fields")
                result = asdict(self.server.journal.create(owner=claims["sub"], **arguments))
            else:
                if arguments:
                    raise ObservationError("expected an empty object")
                result = {"module": MODULE_ID, "status": "ready", "features": ["notes", "export"]}
        except ObservationError:
            self._respond(HTTPStatus.BAD_REQUEST, {"ok": False, "error": {"code": "invalid_arguments"}})
            return
        except sqlite3.Error:
            self._respond(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": {"code": "storage_unavailable"}})
            return
        status = HTTPStatus.CREATED if self.path == NOTES_PATH else HTTPStatus.OK
        self._respond(status, {"ok": True, "result": result})


def main() -> None:
    settings = Settings.from_env()
    with FieldJournalServer((settings.host, settings.port), settings) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
