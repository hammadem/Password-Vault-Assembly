"""Integration tests: all vault operations execute the compiled 8086 binary."""
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import json
from http.client import HTTPConnection
from threading import Thread

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from vault import Vault
from server import create_server


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.path = Path(self.temp.name) / "vault.bin"
        self.vault = Vault(self.path)

    def tearDown(self):
        self.temp.cleanup()

    def test_login_lockout_and_restart(self):
        self.assertFalse(self.vault.is_authenticated())
        self.assertFalse(self.vault.view_entries()["success"])
        self.assertEqual(self.vault.login("incorrect")["remaining"], 2)
        self.assertEqual(self.vault.login("vault123X")["remaining"], 1)
        self.assertTrue(self.vault.login("bad")["locked"])
        self.assertTrue(self.vault.login("vault123")["locked"])
        self.assertTrue(Vault(self.path).login("vault123")["success"])

    def test_success_resets_attempts_and_logout(self):
        self.vault.login("wrong")
        self.assertTrue(self.vault.login("vault123")["success"])
        self.assertTrue(self.vault.is_authenticated())
        self.assertTrue(self.vault.logout()["success"])
        self.assertFalse(self.vault.is_authenticated())
        self.assertEqual(self.vault.login("wrong")["remaining"], 2)

    def test_cipher_and_persistence(self):
        self.vault.login("vault123")
        self.assertTrue(self.vault.add_entry("Gmail", "abc")["success"])
        self.assertTrue(self.vault.add_entry("Test", "A!z 012345")["success"])
        entry = self.vault.view_entries()["entries"][0]
        self.assertEqual(entry["cipher"], [0xd9, 0xc1, 0xc9])
        self.assertEqual(entry["password"], "abc")
        self.assertNotIn(b"abc", self.path.read_bytes())
        self.assertEqual(self.path.stat().st_size, 111)
        restarted = Vault(self.path)
        self.assertFalse(restarted.is_authenticated())
        restarted.login("vault123")
        self.assertEqual(restarted.view_entries()["entries"][1]["password"], "A!z 012345")

    def test_limits_and_delete_compaction(self):
        self.vault.login("vault123")
        for name, password in [("", "one"), ("one", ""), ("a"*11, "a"), ("a", "x"*11), ("😀", "a"), ("a", "\n"), ("a", "\0")]:
            self.assertFalse(self.vault.add_entry(name, password)["success"])
        for i in range(5):
            self.assertTrue(self.vault.add_entry(f"site{i}", f"pass{i}")["success"])
        self.assertFalse(self.vault.add_entry("extra", "a")["success"])
        for index in [-1, 5, True, "1", None, 256]:
            self.assertFalse(self.vault.delete_entry(index)["success"])
        self.assertTrue(self.vault.delete_entry(1)["success"])
        self.assertEqual([x["name"] for x in self.vault.view_entries()["entries"]],
                         ["site0", "site2", "site3", "site4"])
        self.assertTrue(self.vault.delete_entry(3)["success"])
        self.assertTrue(self.vault.delete_entry(0)["success"])
        self.assertTrue(self.vault.add_entry("new", "X")["success"])
        self.assertEqual([x["name"] for x in self.vault.view_entries()["entries"]],
                         ["site2", "site3", "new"])

    def test_http(self):
        server = create_server(port=0, vault=self.vault)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        token = ""
        def request(method, url, payload=None):
            connection = HTTPConnection("127.0.0.1", server.server_port)
            connection.request(method, url,
                body=json.dumps(payload) if payload is not None else None,
                headers={"Content-Type": "application/json", "X-Session-Token": token})
            response = connection.getresponse()
            body = response.read()
            code = response.status
            connection.close()
            return code, body
        try:
            self.assertEqual(request("GET", "/index.html")[0], 200)
            self.assertEqual(request("GET", "/api/view")[0], 401)
            self.assertEqual(request("POST", "/api/login", [])[0], 400)
            code, body = request("POST", "/api/login", {"password":"vault123"})
            self.assertEqual(code, 200)
            token = json.loads(body)["token"]
            self.assertTrue(json.loads(request("GET", "/api/status")[1])["authenticated"])
            self.assertTrue(json.loads(request("POST", "/api/add", {"name":"GitHub","password":"demo"})[1])["success"])
            self.assertEqual(json.loads(request("GET", "/api/view")[1])["entries"][0]["password"], "demo")
            self.assertTrue(json.loads(request("POST", "/api/delete", {"index":0})[1])["success"])
            self.assertEqual(json.loads(request("GET", "/api/view")[1])["entries"], [])
            self.assertTrue(json.loads(request("POST", "/api/logout", {})[1])["success"])
            self.assertEqual(request("GET", "/api/view")[0], 401)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == "__main__":
    unittest.main()
