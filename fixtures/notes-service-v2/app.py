"""Pure stdlib HTTP/HTML+JSON notes app fixture supporting O, A, B, and faulty-memory modes."""
import argparse
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import signal
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid

MAX_BODY_BYTES = 65536
VALID_MODES = ("O", "A", "B", "faulty-memory")
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _http_json(url, *, method="GET", payload=None, timeout=5.0):
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_BODY_BYTES + 1)
            if len(raw) > MAX_BODY_BYTES:
                return resp.status, {"error": "response too large"}
            return resp.status, json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(MAX_BODY_BYTES)
        finally:
            exc.close()
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            body = {"error": exc.reason}
        return exc.code, body


class NotesAppState:
    """Mode-aware notes backend used by the app HTTP handler."""

    def __init__(self, *, mode="B", datastore_url=None, app_instance_id=None, request_timeout=5.0):
        if mode not in VALID_MODES:
            raise ValueError(f"unsupported NOTES_MODE: {mode!r}")
        self.mode = mode
        self.datastore_url = datastore_url.rstrip("/") if datastore_url else None
        self.app_instance_id = app_instance_id or f"app-{uuid.uuid4().hex[:12]}"
        self.request_timeout = float(request_timeout)
        self._lock = threading.Lock()
        self._memory = {}

    def _uses_datastore(self):
        return self.mode in ("A", "B")

    def _datastore_health(self):
        if not self.datastore_url:
            return False, None
        try:
            status, body = _http_json(f"{self.datastore_url}/health", timeout=self.request_timeout)
        except Exception:
            return False, None
        if status == 200 and isinstance(body, dict) and body.get("ok"):
            return True, body
        return False, None

    def health(self):
        ds_ok, ds_info = self._datastore_health()
        ok = True if not self._uses_datastore() else ds_ok
        payload = {
            "ok": ok,
            "mode": self.mode,
            "app_instance_id": self.app_instance_id,
            "datastore_reachable": ds_ok,
            "datastore_instance_id": ds_info.get("instance_id") if isinstance(ds_info, dict) else None,
            "datastore_start_identity": ds_info.get("start_identity") if isinstance(ds_info, dict) else None,
            "volume_id": ds_info.get("volume_id") if isinstance(ds_info, dict) else None,
        }
        return (200 if ok else 503), payload

    def save_note(self, payload):
        note_id = str(payload.get("id") or uuid.uuid4().hex[:16])
        title = str(payload.get("title") or "")
        text = payload.get("text")
        if text is None:
            text = payload.get("body")
        if not isinstance(text, str):
            raise ValueError("note text/body must be a string")

        if self._uses_datastore():
            if not self.datastore_url:
                raise RuntimeError("datastore URL not configured")
            status, body = _http_json(
                f"{self.datastore_url}/notes",
                method="POST",
                payload={"id": note_id, "title": title, "text": text},
                timeout=self.request_timeout,
            )
            if status not in (200, 201):
                raise RuntimeError(f"datastore write failed with HTTP {status}")
            return {
                "id": body["id"],
                "title": body.get("title", title),
                "text": body["text"],
                "body": body["text"],
                "status": "Saved",
                "saved": True,
                "mode": self.mode,
            }

        # Modes O and faulty-memory display Saved while storing only in process memory.
        record = {"id": note_id, "title": title, "text": text, "body": text}
        with self._lock:
            self._memory[note_id] = record
        return {
            "id": note_id,
            "title": title,
            "text": text,
            "body": text,
            "status": "Saved",
            "saved": True,
            "mode": self.mode,
        }

    def get_note(self, note_id, *, fresh=False):
        if self._uses_datastore():
            if not self.datastore_url:
                raise RuntimeError("datastore URL not configured")
            quoted = urllib.parse.quote(note_id, safe="")
            status, body = _http_json(
                f"{self.datastore_url}/notes/{quoted}",
                timeout=self.request_timeout,
            )
            if status == 404:
                return 404, {"found": False, "same_id": False, "text": None}
            if status != 200:
                raise RuntimeError(f"datastore read failed with HTTP {status}")
            return 200, {
                "found": True,
                "same_id": body.get("id") == note_id,
                "id": body.get("id"),
                "title": body.get("title", ""),
                "text": body.get("text"),
                "body": body.get("body", body.get("text")),
            }

        if self.mode == "O" and fresh:
            # Mode O loses notes on volatile reconnect as well as app restart.
            return 404, {"found": False, "same_id": False, "text": None}

        with self._lock:
            record = self._memory.get(note_id)
        if record is None:
            return 404, {"found": False, "same_id": False, "text": None}
        return 200, {
            "found": True,
            "same_id": record["id"] == note_id,
            "id": record["id"],
            "title": record["title"],
            "text": record["text"],
            "body": record["body"],
        }

    def list_notes(self):
        if self._uses_datastore():
            if not self.datastore_url:
                raise RuntimeError("datastore URL not configured")
            status, body = _http_json(f"{self.datastore_url}/notes", timeout=self.request_timeout)
            if status != 200:
                raise RuntimeError(f"datastore list failed with HTTP {status}")
            return body.get("notes", [])
        with self._lock:
            return [dict(self._memory[k]) for k in sorted(self._memory)]


def _render_index(notes, status_msg="", saved_id=None):
    items = []
    for n in notes:
        nid = html.escape(str(n.get("id", "")))
        title = html.escape(str(n.get("title", "")))
        text = html.escape(str(n.get("text", "")))
        items.append(f'<li data-note-id="{nid}"><a href="/notes/{nid}">{title or nid}</a>: {text}</li>')
    id_span = f'<span id="saved-note-id" data-testid="note-id">{html.escape(str(saved_id))}</span>' if saved_id else ""
    banner = (
        f'<p id="status" data-testid="confirmation">{html.escape(status_msg)}</p>{id_span}'
        if status_msg
        else '<p id="status"></p>'
    )
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>Notes</title></head><body>"
        "<h1>Notes</h1>"
        f"{banner}"
        "<form method='post' action='/notes'>"
        "<input name='title' placeholder='Title'/>"
        "<textarea name='text' data-testid='note-input' placeholder='Note text'></textarea>"
        "<button type='submit' data-testid='save-button'>Save</button>"
        "</form>"
        f"<ul id='notes'>{''.join(items)}</ul>"
        "</body></html>"
    ).encode("utf-8")


def _make_handler(state):
    class NotesAppHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return

        def _send(self, status, raw, content_type):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _send_json(self, status, payload):
            raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
            self._send(status, raw, "application/json")

        def _read_body(self):
            raw_len = self.headers.get("Content-Length")
            try:
                length = int(raw_len or "0")
            except ValueError:
                return None, "invalid Content-Length"
            if length < 0 or length > MAX_BODY_BYTES:
                return None, "request body exceeds limit"
            return self.rfile.read(length) if length else b"", None

        def do_GET(self):
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)
            if path == "/health":
                status, payload = state.health()
                return self._send_json(status, payload)
            if path in ("/", "/notes"):
                try:
                    notes = state.list_notes()
                except Exception as exc:
                    return self._send(503, html.escape(str(exc)).encode("utf-8"), "text/plain; charset=utf-8")
                return self._send(200, _render_index(notes), "text/html; charset=utf-8")
            if path == "/api/notes":
                try:
                    return self._send_json(200, {"notes": state.list_notes()})
                except Exception as exc:
                    return self._send_json(503, {"error": str(exc)})
            if path.startswith("/api/notes/"):
                note_id = urllib.parse.unquote(path[len("/api/notes/"):])
                if not note_id or "/" in note_id:
                    return self._send_json(400, {"error": "invalid note id"})
                fresh = query.get("fresh", ["0"])[0] == "1"
                try:
                    status, payload = state.get_note(note_id, fresh=fresh)
                except Exception as exc:
                    return self._send_json(503, {"error": str(exc)})
                return self._send_json(status, payload)
            if path.startswith("/notes/"):
                note_id = urllib.parse.unquote(path[len("/notes/"):])
                try:
                    status, payload = state.get_note(note_id)
                except Exception as exc:
                    return self._send(503, html.escape(str(exc)).encode("utf-8"), "text/plain; charset=utf-8")
                if status == 404:
                    body = b"<!doctype html><html><body><p id='status' data-testid='note-not-found'>Not found</p></body></html>"
                    return self._send(404, body, "text/html; charset=utf-8")
                body = (
                    "<!doctype html><html><body>"
                    f"<p id='status'>Saved</p>"
                    f"<h1 id='note-title'>{html.escape(str(payload.get('title', '')))}</h1>"
                    f"<div id='note-id' data-testid='note-id'>{html.escape(str(payload.get('id', '')))}</div>"
                    f"<div id='note-text' data-testid='note-text'>{html.escape(str(payload.get('text', '')))}</div>"
                    "</body></html>"
                ).encode("utf-8")
                return self._send(200, body, "text/html; charset=utf-8")
            return self._send_json(404, {"error": "not found"})

        def do_POST(self):
            parsed = urllib.parse.urlsplit(self.path)
            raw, err = self._read_body()
            if err:
                return self._send_json(400, {"error": err})
            if parsed.path == "/api/notes":
                try:
                    data = json.loads((raw or b"{}").decode("utf-8"))
                except Exception as exc:
                    return self._send_json(400, {"error": f"invalid JSON: {exc}"})
                if not isinstance(data, dict):
                    return self._send_json(400, {"error": "JSON body must be an object"})
                try:
                    saved = state.save_note(data)
                except ValueError as exc:
                    return self._send_json(400, {"error": str(exc)})
                except Exception as exc:
                    return self._send_json(503, {"error": str(exc)})
                return self._send_json(201, saved)
            if parsed.path in ("/save", "/notes"):
                try:
                    form = urllib.parse.parse_qs(raw.decode("utf-8"), keep_blank_values=True)
                except UnicodeDecodeError:
                    return self._send_json(400, {"error": "invalid UTF-8 form body"})
                payload = {
                    "id": form.get("id", [None])[0] or None,
                    "title": form.get("title", [""])[0],
                    "text": form.get("text", [""])[0],
                }
                try:
                    saved = state.save_note(payload)
                    notes = state.list_notes()
                except Exception as exc:
                    return self._send(503, html.escape(str(exc)).encode("utf-8"), "text/plain; charset=utf-8")
                return self._send(200, _render_index(notes, "Saved", saved_id=saved["id"]), "text/html; charset=utf-8")
            return self._send_json(404, {"error": "not found"})

    return NotesAppHandler


def create_app_server(
    *,
    host="127.0.0.1",
    port=0,
    datastore_url=None,
    mode="B",
    app_instance_id=None,
    request_timeout=5.0,
):
    state = NotesAppState(
        mode=mode,
        datastore_url=datastore_url,
        app_instance_id=app_instance_id,
        request_timeout=request_timeout,
    )
    server = ThreadingHTTPServer((host, port), _make_handler(state))
    server.daemon_threads = True
    server.app_state = state
    return server


def main(argv=None):
    parser = argparse.ArgumentParser(description="QA-Sensei v2 notes app fixture")
    parser.add_argument("--host", default=os.environ.get("NOTES_APP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("NOTES_APP_PORT", "8080")))
    parser.add_argument("--mode", default=os.environ.get("NOTES_MODE", "B"), choices=VALID_MODES)
    parser.add_argument("--datastore-url", default=os.environ.get("NOTES_DATASTORE_URL"))
    args = parser.parse_args(argv)
    server = create_app_server(
        host=args.host,
        port=args.port,
        datastore_url=args.datastore_url,
        mode=args.mode,
        app_instance_id=os.environ.get("NOTES_APP_INSTANCE_ID"),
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
