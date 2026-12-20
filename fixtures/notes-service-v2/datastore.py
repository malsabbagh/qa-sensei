"""Pure stdlib durable/volatile HTTP+JSON datastore fixture for QA-Sensei v2."""
import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import threading
import urllib.parse
import uuid

MAX_BODY_BYTES = 65536


def _write_json_atomic(path, payload):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".notes-")
    try:
        view = memoryview(data)
        total = 0
        while total < len(view):
            written = os.write(fd, view[total:])
            if written <= 0:
                raise OSError("short write to datastore notes file")
            total += written
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.replace(tmp_name, path)
    finally:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass


class NoteStore:
    """Thread-safe note store supporting durable file-backed and volatile memory modes."""

    def __init__(self, *, data_dir=None, volatile=False, instance_id=None, volume_id=None):
        self.volatile = bool(volatile)
        self.data_dir = Path(data_dir) if data_dir else None
        self.notes_file = (self.data_dir / "notes.json") if (self.data_dir and not self.volatile) else None
        self.instance_id = instance_id or f"ds-{uuid.uuid4().hex[:12]}"
        self.start_identity = f"dsstart-{uuid.uuid4().hex[:16]}"
        if volume_id:
            self.volume_id = volume_id
        elif self.data_dir:
            digest = hashlib.sha256(str(self.data_dir).encode("utf-8")).hexdigest()[:12]
            self.volume_id = f"vol-{digest}"
        else:
            self.volume_id = "vol-volatile"
        self._lock = threading.Lock()
        self._notes = {}
        if self.notes_file and self.notes_file.exists():
            raw = self.notes_file.read_text(encoding="utf-8")
            loaded = json.loads(raw)
            if isinstance(loaded, dict):
                self._notes = loaded

    def health(self):
        with self._lock:
            count = len(self._notes)
        return {
            "ok": True,
            "mode": "volatile" if self.volatile else "durable",
            "instance_id": self.instance_id,
            "start_identity": self.start_identity,
            "volume_id": self.volume_id,
            "note_count": count,
        }

    def put_note(self, payload):
        note_id = str(payload.get("id") or uuid.uuid4().hex[:16])
        title = str(payload.get("title") or "")
        text = payload.get("text")
        if text is None:
            text = payload.get("body")
        if not isinstance(text, str):
            raise ValueError("note text/body must be a string")
        record = {"id": note_id, "title": title, "text": text, "body": text}
        with self._lock:
            self._notes[note_id] = record
            if self.notes_file is not None:
                _write_json_atomic(self.notes_file, self._notes)
        return {"id": note_id, "title": title, "text": text, "body": text, "saved": True}

    def get_note(self, note_id):
        with self._lock:
            record = self._notes.get(note_id)
        if record is None:
            return None
        return dict(record)

    def list_notes(self):
        with self._lock:
            return [dict(self._notes[k]) for k in sorted(self._notes)]

    def delete_note(self, note_id):
        with self._lock:
            existed = self._notes.pop(note_id, None) is not None
            if existed and self.notes_file is not None:
                _write_json_atomic(self.notes_file, self._notes)
        return existed


def _make_handler(store):
    class DatastoreHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return

        def _send_json(self, status, payload):
            raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self):
            raw_len = self.headers.get("Content-Length")
            try:
                length = int(raw_len or "0")
            except ValueError:
                return None, "invalid Content-Length"
            if length < 0 or length > MAX_BODY_BYTES:
                return None, "request body exceeds limit"
            body = self.rfile.read(length) if length else b"{}"
            try:
                data = json.loads(body.decode("utf-8"))
            except Exception as exc:
                return None, f"invalid JSON: {exc}"
            if not isinstance(data, dict):
                return None, "JSON body must be an object"
            return data, None

        def do_GET(self):
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            if path == "/health":
                return self._send_json(200, store.health())
            if path == "/notes":
                return self._send_json(200, {"notes": store.list_notes()})
            if path.startswith("/notes/"):
                note_id = urllib.parse.unquote(path[len("/notes/"):])
                if not note_id or "/" in note_id:
                    return self._send_json(400, {"error": "invalid note id"})
                note = store.get_note(note_id)
                if note is None:
                    return self._send_json(
                        404,
                        {"found": False, "same_id": False, "id": note_id, "text": None, "body": None},
                    )
                return self._send_json(
                    200,
                    {
                        "found": True,
                        "same_id": note["id"] == note_id,
                        "id": note["id"],
                        "title": note["title"],
                        "text": note["text"],
                        "body": note["body"],
                    },
                )
            return self._send_json(404, {"error": "not found"})

        def do_POST(self):
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path != "/notes":
                return self._send_json(404, {"error": "not found"})
            data, err = self._read_json()
            if err:
                return self._send_json(400, {"error": err})
            try:
                saved = store.put_note(data)
            except ValueError as exc:
                return self._send_json(400, {"error": str(exc)})
            return self._send_json(201, saved)

        def do_DELETE(self):
            parsed = urllib.parse.urlsplit(self.path)
            if not parsed.path.startswith("/notes/"):
                return self._send_json(404, {"error": "not found"})
            note_id = urllib.parse.unquote(parsed.path[len("/notes/"):])
            if not note_id or "/" in note_id:
                return self._send_json(400, {"error": "invalid note id"})
            existed = store.delete_note(note_id)
            return self._send_json(200 if existed else 404, {"deleted": existed, "id": note_id})

    return DatastoreHandler


def create_datastore_server(
    *,
    host="127.0.0.1",
    port=0,
    data_dir=None,
    volatile=False,
    instance_id=None,
    volume_id=None,
):
    store = NoteStore(
        data_dir=data_dir,
        volatile=volatile,
        instance_id=instance_id,
        volume_id=volume_id,
    )
    server = ThreadingHTTPServer((host, port), _make_handler(store))
    server.daemon_threads = True
    server.note_store = store
    return server


def main(argv=None):
    parser = argparse.ArgumentParser(description="QA-Sensei v2 notes datastore fixture")
    parser.add_argument("--host", default=os.environ.get("NOTES_DATA_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("NOTES_DATA_PORT", "8081")))
    parser.add_argument("--data-dir", default=os.environ.get("NOTES_DATA_DIR", "/data"))
    parser.add_argument(
        "--volatile",
        action="store_true",
        default=os.environ.get("NOTES_VOLATILE", "0") == "1",
    )
    args = parser.parse_args(argv)
    server = create_datastore_server(
        host=args.host,
        port=args.port,
        data_dir=args.data_dir,
        volatile=args.volatile,
        instance_id=os.environ.get("NOTES_DATASTORE_INSTANCE_ID"),
        volume_id=os.environ.get("NOTES_VOLUME_ID"),
    )

    def _stop(_signum, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
