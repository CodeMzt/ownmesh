"""Control side of Go TestOnlineTargetDrain. Only the nonce GET is exposed over TCP.

The Go client owns the SSH private key. Forward its nonce to the real internal
ASGI endpoint with the test target's overlay source, preserving response bytes.
Admin mutations go through the Fresh API, triggered only by the parent on stdin.
"""

from __future__ import annotations

import json
import re
import sys
import tempfile
import threading
from contextlib import closing
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import Harness, make_harness  # noqa: E402
from test_hostpolicy import _action, _pins, _policy, _setup  # noqa: E402


def serve(h: Harness, public_key: str) -> None:
    ctx = _setup(h, grant=False, ssh_pub=public_key)
    target = ctx["target"]
    response = ctx["client"].put(
        "/api/v1/access/rules/phone-a/work-pc",
        json={"remote": "deny", "files": "read"},
        headers=h.admin_headers(ctx["csrf"]),
    )
    response.raise_for_status()

    class PolicyHandler(BaseHTTPRequestHandler):
        timeout = 3

        def log_message(self, *args):
            pass  # No request/nonce logging.

        def do_GET(self):  # noqa: N802
            match = re.fullmatch(r"/internal/v1/host-policy\?nonce=([0-9a-f]{32})", self.path)
            if not match:
                self.send_error(404)
                return
            result, _ = _policy(h, nonce=match[1])
            self.send_response(result.status_code)
            self.send_header("Content-Type", result.headers["Content-Type"])
            self.send_header("Content-Length", str(len(result.content)))
            self.end_headers()
            self.wfile.write(result.content)

    with HTTPServer(("127.0.0.1", 0), PolicyHandler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            print(json.dumps({
                "origin": f"http://127.0.0.1:{server.server_port}",
                "target_id": target["id"], "target_name": target["name"], "initial_pins": _pins(h),
            }), flush=True)
            action = sys.stdin.readline().strip()
            if action not in ("disable", "revoke"):
                raise ValueError("expected one target action")
            args = {"confirmation": target["name"]} if action == "revoke" else {}
            result = _action(h, ctx["client"], ctx["csrf"], target["id"], action, **args)
            result.raise_for_status()
            device = result.json()["device"]
            if device["id"] != target["id"] or device["status"] != action + "d":
                raise ValueError("target status mismatch")
            print(json.dumps({"ok": True}), flush=True)
            if sys.stdin.readline():
                raise ValueError("expected EOF")
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    try:
        with tempfile.TemporaryDirectory(prefix="ownmesh-drain-") as root:
            harness = make_harness(Path(root))
            with closing(harness.runtime):
                serve(harness, sys.argv[1])
    except Exception:
        sys.exit("host-policy fixture failed")
