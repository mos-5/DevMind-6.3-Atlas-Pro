from http.server import BaseHTTPRequestHandler
import json
from devmind.analyzer import analyze_impact, AnalysisError

class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if size <= 0 or size > 5 * 1024 * 1024:
                return self.reply(413, {"error": "Invalid request size."})
            payload = json.loads(self.rfile.read(size).decode("utf-8"))
            if not isinstance(payload, dict) or not isinstance(payload.get("report"), dict) or not isinstance(payload.get("changed_file"), str):
                raise AnalysisError("Invalid impact request.")
            self.reply(200, analyze_impact(payload["report"], payload["changed_file"]))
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
