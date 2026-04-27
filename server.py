from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from radar import analyze_target, to_markdown


ROOT = Path(__file__).resolve().parent
HOST = "127.0.0.1"
PORT = 8775


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/":
            return self.send_file(ROOT / "index.html", "text/html; charset=utf-8")
        if parsed.path in {"/styles.css", "/app.js"}:
            mime = "text/css" if parsed.path.endswith(".css") else "application/javascript"
            return self.send_file(ROOT / parsed.path.lstrip("/"), mime)
        if parsed.path == "/api/scan":
            query = parse_qs(parsed.query)
            target = query.get("target", [str(ROOT / "sample-repo")])[0]
            try:
                return self.send_json(analyze_target(target))
            except Exception as exc:
                return self.send_json({"error": str(exc)}, status=400)
        if parsed.path == "/api/report.md":
            query = parse_qs(parsed.query)
            target = query.get("target", [str(ROOT / "sample-repo")])[0]
            try:
                markdown = to_markdown(analyze_target(target))
                return self.send_bytes(markdown.encode("utf-8"), "text/markdown; charset=utf-8")
            except Exception as exc:
                return self.send_json({"error": str(exc)}, status=400)
        self.send_error(404)

    def send_file(self, path: Path, mime: str) -> None:
        if not path.exists():
            self.send_error(404)
            return
        self.send_bytes(path.read_bytes(), mime)

    def send_json(self, payload: dict, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8"))

    def send_bytes(self, body: bytes, mime: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:
        return


def main() -> int:
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"Action Blast Radius is running at http://{HOST}:{PORT}")
    print(f"Sample target: {ROOT / 'sample-repo'}")
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
