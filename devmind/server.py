from __future__ import annotations
import json, os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
from .analyzer import AnalysisError, analyze_zip, analyze_impact, MAX_ARCHIVE_BYTES
WEB_DIR=Path(__file__).resolve().parent.parent/"web"
class Handler(BaseHTTPRequestHandler):
    server_version="DevMind/6.3"
    def send_bytes(self,status,data,ctype):
        self.send_response(status); self.send_header("Content-Type",ctype); self.send_header("Content-Length",str(len(data)))
        self.send_header("X-Content-Type-Options","nosniff"); self.send_header("Referrer-Policy","no-referrer")
        self.send_header("Content-Security-Policy","default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:")
        self.send_header("Cache-Control","no-store"); self.end_headers(); self.wfile.write(data)
    def send_json(self,status,obj): self.send_bytes(status,json.dumps(obj,ensure_ascii=False).encode(),"application/json; charset=utf-8")
    def do_GET(self):
        path=urlparse(self.path).path
        if path=="/api/v1/health": return self.send_json(200,{"status":"ok","name":"DevMind 6.3 Atlas Pro","version":"6.3.0"})
        assets={"/":("index.html","text/html; charset=utf-8"),"/index.html":("index.html","text/html; charset=utf-8"),"/app.js":("app.js","text/javascript; charset=utf-8"),"/styles.css":("styles.css","text/css; charset=utf-8")}
        if path not in assets: return self.send_json(404,{"error":"Not found"})
        name,ctype=assets[path]
        try: self.send_bytes(200,(WEB_DIR/name).read_bytes(),ctype)
        except OSError: self.send_json(500,{"error":"Web asset unavailable"})
    def do_POST(self):
        path=urlparse(self.path).path
        try: length=int(self.headers.get("Content-Length","0"))
        except ValueError: return self.send_json(400,{"error":"Invalid Content-Length"})
        limit=MAX_ARCHIVE_BYTES+1024*1024
        if length<=0 or length>limit: return self.send_json(413,{"error":"Request is empty or exceeds the request limit"})
        body=self.rfile.read(length)
        try:
            if path=="/api/v1/analyze": return self.send_json(200,analyze_zip(body))
            if path=="/api/v1/impact":
                obj=json.loads(body.decode("utf-8"))
                if not isinstance(obj,dict) or not isinstance(obj.get("report"),dict) or not isinstance(obj.get("changed_file"),str): raise AnalysisError("Invalid impact request.")
                return self.send_json(200,analyze_impact(obj["report"],obj["changed_file"]))
            return self.send_json(404,{"error":"Not found"})
        except (AnalysisError,UnicodeDecodeError,json.JSONDecodeError) as e: return self.send_json(400,{"error":str(e)})
        except Exception: self.log_error("Unexpected request failure"); return self.send_json(500,{"error":"Internal analysis error"})
    def log_message(self,fmt,*args): super().log_message(fmt,*args)
def serve(host="127.0.0.1",port=8000):
    server=ThreadingHTTPServer((host,port),Handler)
    print(f"DevMind 6.3 Atlas Pro: http://{host}:{port}")
    if host not in ("127.0.0.1","localhost","::1"): print("WARNING: non-local binding. Add authentication/TLS and review deployment security before exposure.")
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()
def main():
    serve(os.getenv("DEVMIND_HOST","127.0.0.1"),int(os.getenv("DEVMIND_PORT","8000")))
    return 0
