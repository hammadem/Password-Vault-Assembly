"""Python serves the website and routes HTTP requests to the 8086 module."""
from http.server import SimpleHTTPRequestHandler, HTTPServer
from pathlib import Path
import json
import secrets

from vault import Vault

FRONTEND = Path(__file__).resolve().parent.parent / "frontend"


class VaultServer(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(FRONTEND), **kwargs)

    def send_json(self, data, status=200):
        response = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(response)

    def get_body(self):
        length = int(self.headers.get("Content-Length", 0))
        if not 0 <= length <= 10000:
            raise ValueError("Invalid request size")
        body = json.loads(self.rfile.read(length) or b"{}")
        if not isinstance(body, dict):
            raise ValueError("Expected JSON object")
        return body

    def is_authenticated(self):
        token = self.headers.get("X-Session-Token", "")
        return bool(self.server.session and secrets.compare_digest(
            token.encode("utf-8"), self.server.session.encode("ascii")
        ) and self.server.vault.is_authenticated())

    def do_POST(self):
        try:
            body = self.get_body()
        except (ValueError, UnicodeError):
            self.send_json({"success": False, "message": "Invalid request."}, 400)
            return

        try:
            self.route_post(body)
        except Exception:
            self.send_json({"success": False, "message": "Vault engine error. Check the server."}, 500)

    def route_post(self, body):
        vault = self.server.vault
        if self.path == "/api/login":
            self.server.session = None
            result = vault.login(body.get("password", ""))
            if result["success"]:
                self.server.session = secrets.token_urlsafe(32)
                result["token"] = self.server.session
            self.send_json(result)
            return

        if not self.is_authenticated():
            self.send_json({"success": False, "message": "Authentication required."}, 401)
            return

        if self.path == "/api/add":
            result = vault.add_entry(body.get("name", ""), body.get("password", ""))
        elif self.path == "/api/delete":
            result = vault.delete_entry(body.get("index"))
        elif self.path == "/api/logout":
            result = vault.logout()
            self.server.session = None
        else:
            self.send_json({"success": False, "message": "Route not found."}, 404)
            return
        self.send_json(result)

    def do_GET(self):
        try:
            if self.path == "/api/view":
                if not self.is_authenticated():
                    self.send_json({"success": False, "message": "Authentication required."}, 401)
                else:
                    self.send_json(self.server.vault.view_entries())
            elif self.path == "/api/status":
                self.send_json({"success": True, "authenticated": self.is_authenticated()})
            elif self.path.startswith("/api/"):
                self.send_json({"success": False, "message": "Route not found."}, 404)
            else:
                super().do_GET()
        except Exception:
            self.send_json({"success": False, "message": "Vault engine error. Check the server."}, 500)


def create_server(host="127.0.0.1", port=8000, vault=None):
    # A single-threaded server serializes all reads and writes for this demo.
    server = HTTPServer((host, port), VaultServer)
    server.vault = vault if vault is not None else Vault()
    server.session = None
    return server


if __name__ == "__main__":
    try:
        server = create_server()
    except FileNotFoundError:
        raise SystemExit("Assembly binary missing. Run make first.") from None
    print("8086 Password Vault | http://127.0.0.1:8000")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
