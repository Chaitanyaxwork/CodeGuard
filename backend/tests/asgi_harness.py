"""A minimal ASGI client so the middleware can be tested for real without any web framework."""
import asyncio
import json


def call(app, method="GET", path="/", headers=None, body=b"", host="127.0.0.1:8765", query=b""):
    hdrs = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    if host is not None and not any(k == b"host" for k, _ in hdrs):
        hdrs.append((b"host", host.encode()))
    if body and not any(k == b"content-length" for k, _ in hdrs):
        hdrs.append((b"content-length", str(len(body)).encode()))
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "path": path, "raw_path": path.encode(),
             "query_string": query, "headers": hdrs, "server": ("127.0.0.1", 8765), "client": ("127.0.0.1", 50000), "scheme": "http"}
    out = {"status": None, "headers": [], "body": b""}
    chunks = [body] if not isinstance(body, list) else body

    async def receive():
        if chunks:
            c = chunks.pop(0)
            return {"type": "http.request", "body": c, "more_body": bool(chunks)}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(msg):
        if msg["type"] == "http.response.start":
            out["status"], out["headers"] = msg["status"], [(k.decode(), v.decode()) for k, v in msg["headers"]]
        elif msg["type"] == "http.response.body":
            out["body"] += msg.get("body", b"")

    asyncio.run(app(scope, receive, send))
    h = {}
    for k, v in out["headers"]:
        h.setdefault(k.lower(), v)
    out["h"] = h
    try:
        out["json"] = json.loads(out["body"]) if out["body"] else None
    except ValueError:
        out["json"] = None
    return out


class Recorder:
    """Inner ASGI app that records whether it was reached and what it received."""

    def __init__(self):
        self.calls = []

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return
        body = b""
        while True:
            m = await receive()
            body += m.get("body", b"")
            if not m.get("more_body"):
                break
        self.calls.append((scope["method"], scope["path"], body))
        payload = json.dumps({"reached": True, "body_len": len(body)}).encode()
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(payload)).encode())]})
        await send({"type": "http.response.body", "body": payload})
