"""Güvenlik davranışları: python -m unittest discover tests"""
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import database
from app.server import app

UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}


class SecurityTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        database.DB_PATH = str(Path(self.dir.name) / "t.db")
        self.client = app.test_client()

    def tearDown(self):
        self.dir.cleanup()

    def rows(self):
        with closing(sqlite3.connect(database.DB_PATH)) as c:
            return c.execute("SELECT attack_type, ip, payload FROM attacks").fetchall()

    def login(self, user, password, headers=UA):
        self.client.post("/login", data={"username": user, "password": password}, headers=headers)
        return self.rows()[-1]

    def test_password_is_never_stored(self):
        self.assertNotIn("Gizli", self.login("ali", "Gizli;'123")[2])
        self.client.post("/admin/login", json={"user": "' OR 1=1", "Password": "Gizli456"}, headers=UA)
        self.assertNotIn("Gizli456", str(self.rows()))

    def test_attack_types(self):
        for user, expected in [("ali", "BruteForce"), ("' OR '1'='1'--", "SQLi"),
                               ("<script>alert(1)</script>", "XSS"),
                               ("../../etc/passwd", "PathTraversal"), ("corp/ali", "BruteForce")]:
            self.assertEqual(self.login(user, "x")[0], expected, user)
        self.assertEqual(self.login("ali", "x", {"User-Agent": "sqlmap/1.7"})[0], "Scanner")

    def test_forwarded_ip_is_not_trusted(self):
        self.assertEqual(self.login("ali", "x", {**UA, "X-Forwarded-For": "8.8.8.8"})[1], "127.0.0.1")

    def test_bad_json_does_not_crash(self):
        for body in ("[1]", "{bozuk", '"x"'):
            r = self.client.post("/admin/login", data=body, content_type="application/json")
            self.assertEqual(r.status_code, 401)

    def test_old_rows_are_dropped(self):
        limit, database.MAX_ROWS = database.MAX_ROWS, 3
        try:
            for i in range(6):
                self.login(f"u{i}", "x")
            self.assertEqual(len(self.rows()), 3)
        finally:
            database.MAX_ROWS = limit


if __name__ == "__main__":
    unittest.main()
