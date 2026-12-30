from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
import json
from devmind.analyzer import analyze_zip, analyze_impact, AnalysisError, MAX_ARCHIVE_BYTES

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"

class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        route = parse_qs(urlsplit(self.path).query).get("route", ["home"])[0]
        assets = {
            "home": ("index.html", "text/html; charset=utf-8"),
            "index": ("index.html", "text/html; charset=utf-8"),
            "app": ("app.js", "text/javascript; charset=utf-8"),
            "styles": ("styles.css", "text/css; charset=utf-8"),
        }
        if route not in assets:
            return self.reply(404, {"error": "Not found."})
        name, content_type = assets[route]
        try:
            body = (WEB / name).read_bytes()
        except OSError:
            return self.reply(500, {"error": "Web asset unavailable."})
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        route = parse_qs(urlsplit(self.path).query).get("route", [""])[0]
        try:
            size = int(self.headers.get("Content-Length", "0"))
            limit = MAX_ARCHIVE_BYTES if route == "analyze" else 5 * 1024 * 1024
            if size <= 0 or size > limit:
                return self.reply(413, {"error": "Request is empty or exceeds the size limit."})
            raw = self.rfile.read(size)
            if route == "analyze":
                result = analyze_zip(raw)
            elif route == "impact":
                payload = json.loads(raw.decode("utf-8"))
                if not isinstance(payload, dict) or not isinstance(payload.get("report"), dict) or not isinstance(payload.get("changed_file"), str):
                    raise AnalysisError("Invalid impact request.")
                result = analyze_impact(payload["report"], payload["changed_file"])
            else:
                return self.reply(404, {"error": "Not found."})
            self.reply(200, result)
        except (AnalysisError, ValueError, UnicodeDecodeError) as exc:
            self.reply(400, {"error": str(exc)})
        except Exception:
            self.reply(500, {"error": "Internal analysis error."})

    def reply(self, status, data):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)
