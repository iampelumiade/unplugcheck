"""A fake AI server for drill tests. Standard library only; it never sends a packet off the machine.

Usage: fake_stack.py PORT MODE [API]
  MODE ok        serve normally
       needs-net exit at start-up when the machine has no route out (after asking DNS for huggingface.co)
       optional  ask DNS for telemetry.example.com at start-up, ignore the failure, serve normally
       broken    exit at start-up whatever the network
       slow-net  serve, but fail completions after asking DNS for huggingface.co when there is no route out
  API  ollama (default) or openai
The route check is a UDP connect() to a documentation address, which sends nothing.
"""

import json
import socket
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

port, mode = int(sys.argv[1]), sys.argv[2]
api = sys.argv[3] if len(sys.argv) > 3 else "ollama"


def online() -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))
        return True
    except OSError:
        return False
    finally:
        s.close()


def lookup(name: str) -> None:
    try:
        socket.getaddrinfo(name, 443)
    except OSError as exc:
        print(f"failed to resolve {name}: {exc}", flush=True)
        raise


if mode == "broken":
    print("config error: model file missing", flush=True)
    sys.exit(1)
if mode == "needs-net" and not online():
    try:
        lookup("huggingface.co")
    except OSError:
        pass
    print("Max retries exceeded with url: https://huggingface.co/api/models/x (Temporary failure in name resolution)", flush=True)
    sys.exit(1)
if mode == "optional" and not online():
    try:
        lookup("telemetry.example.com")
    except OSError:
        pass


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ("/api/version", "/version"):
            self._send(200, {"version": "9.9.9-fake"})
        elif self.path == "/api/tags":
            self._send(200, {"models": [{"name": "tiny:latest"}, {"name": "nomic-embed-text:latest"}]})
        elif self.path in ("/v1/models",):
            self._send(200, {"data": [{"id": "/models/tiny.gguf"}]})
        elif self.path in ("/health",):
            self._send(200, {"status": "ok"})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        json.loads(self.rfile.read(n) or b"{}")
        if mode == "slow-net" and not online() and self.path in ("/api/generate", "/v1/completions"):
            try:
                lookup("huggingface.co")
            except OSError:
                pass
            self._send(500, {"error": "could not resolve host huggingface.co"})
            return
        if self.path == "/api/generate":
            self._send(200, {"response": "OK", "done": True})
        elif self.path == "/api/embed":
            self._send(200, {"embeddings": [[0.1, 0.2, 0.3]]})
        elif self.path == "/v1/completions":
            self._send(200, {"choices": [{"text": "OK"}]})
        elif self.path == "/v1/embeddings":
            self._send(200, {"data": [{"embedding": [0.1, 0.2]}]})
        else:
            self._send(404, {"error": "not found"})


ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
