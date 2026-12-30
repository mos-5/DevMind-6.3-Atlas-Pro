from http.server import BaseHTTPRequestHandler
import json
from devmind.analyzer import analyze_zip, AnalysisError, MAX_ARCHIVE_BYTES

class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if size <= 0 or size > MAX_ARCHIVE_BYTES:
                return self.reply(413, {"error": "Upload is empty or exceeds the 30 MB limit."})
            result = analyze_zip(self.rfile.read(size))
            self.reply(200, result)
        except (AnalysisError, ValueError) as exc:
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
