"""Local web page. Binds to 127.0.0.1 only; files are checked in memory and never saved."""

from __future__ import annotations

import json
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from urllib.parse import parse_qs, unquote, urlsplit

from . import _LINK_ONLY, __version__, check_bytes
from .links import check_url
from .text import check_text

MAX_UPLOAD = 64 * 1024 * 1024


class Handler(BaseHTTPRequestHandler):
    server_version = f"forwardcheck/{__version__}"

    def log_message(self, fmt: str, *args) -> None:  # noqa: ANN002 - keep the console quiet
        pass

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' blob: data:")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj: dict, code: int = 200) -> None:
        self._send(code, json.dumps(obj, ensure_ascii=False).encode(), "application/json; charset=utf-8")

    def _same_origin(self) -> bool:
        # Stops other websites open in your browser from using this server.
        origin = self.headers.get("Origin")
        host = self.headers.get("Host", "")
        return origin is None or urlsplit(origin).netloc == host

    def do_GET(self) -> None:  # noqa: N802
        if urlsplit(self.path).path in ("/", "/index.html"):
            page = files("forwardcheck").joinpath("static/index.html").read_bytes()
            self._send(200, page, "text/html; charset=utf-8")
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self) -> None:  # noqa: N802
        if not self._same_origin() or self.headers.get("X-Forwardcheck") != "1":
            self._json({"error": "forbidden"}, 403)
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_UPLOAD:
            self._json({"error": "file is larger than 64 MB"}, 413)
            return
        body = self.rfile.read(length)
        parts = urlsplit(self.path)
        try:
            if parts.path == "/api/file":
                name = unquote(parse_qs(parts.query).get("name", ["file"])[0])[:255]
                rep = check_bytes(body, name)
            elif parts.path == "/api/text":
                text = json.loads(body or b"{}").get("text", "")[:200_000]
                # Never treat page input as a local file path.
                rep = check_url(text.strip()) if _LINK_ONLY.match(text.strip()) else check_text(text)
            else:
                self._json({"error": "unknown endpoint"}, 404)
                return
        except Exception as e:  # noqa: BLE001 - report instead of crashing the page
            self._json({"error": f"could not check this: {type(e).__name__}"}, 500)
            return
        self._json(rep.to_dict())


def serve(port: int = 8787, open_browser: bool = True) -> None:
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{port}/"
    print(f"forwardcheck is running at {url}  (Ctrl+C to stop; nothing leaves this computer)")
    if open_browser:
        webbrowser.open(url)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
