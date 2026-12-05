"""A tiny fake Ollama server (real HTTP on 127.0.0.1) for testing the provider and end-to-end scans."""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Callable, Optional


class FakeOllama:
    def __init__(self, models: Optional[list[str]] = None,
                 responder: Optional[Callable[[dict[str, Any]], str]] = None, delay: float = 0.0):
        self.models = models if models is not None else ["qwen2.5-coder:3b"]
        self.responder = responder or (lambda body: json.dumps({"findings": []}))
        self.delay = delay
        self.requests: list[dict[str, Any]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:  # silence
                pass

            def _send(self, code: int, payload: Any) -> None:
                data = json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                if self.path == "/api/version":
                    self._send(200, {"version": "0.0-fake"})
                elif self.path == "/api/tags":
                    self._send(200, {"models": [{"name": m, "size": 123, "details": {"parameter_size": "3B",
                                                                                      "quantization_level": "Q4_K_M"}}
                                                for m in outer.models]})
                else:
                    self._send(404, {"error": "not found"})

            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                outer.requests.append(body)
                if self.path != "/api/chat":
                    return self._send(404, {"error": "not found"})
                if body.get("model") not in outer.models:
                    return self._send(404, {"error": f"model '{body.get('model')}' not found"})
                if outer.delay:
                    time.sleep(outer.delay)
                try:
                    self._send(200, {"message": {"role": "assistant", "content": outer.responder(body)}})
                except (BrokenPipeError, ConnectionResetError):
                    pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "FakeOllama":
        self.thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.server.shutdown()
        self.server.server_close()


def free_closed_port_url() -> str:
    """URL of a loopback port with nothing listening."""
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return f"http://127.0.0.1:{port}"
