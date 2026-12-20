import re
import sqlite3
import tempfile
import unittest
from pathlib import Path

from argon2 import PasswordHasher

from app import create_app


class SecureLoginTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        database_path = str(Path(self.temp_dir.name) / "test.sqlite3")
        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE": database_path,
                "SESSION_COOKIE_SECURE": False,
                "PASSWORD_HASHER": PasswordHasher(
                    time_cost=1, memory_cost=8192, parallelism=1
                ),
            }
        )
        self.client = self.app.test_client()
        self.database_path = database_path

    def tearDown(self):
        self.temp_dir.cleanup()

    def csrf_token(self, path):
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200)
        match = re.search(
            r'name="csrf_token" value="([^"]+)"',
            response.get_data(as_text=True),
        )
        self.assertIsNotNone(match)
        return match.group(1)

    def register(self, username="alice", password="correct-horse-battery"):
        token = self.csrf_token("/register")
        return self.client.post(
            "/register",
            data={
                "csrf_token": token,
                "username": username,
                "password": password,
                "password_confirmation": password,
            },
        )

    def test_registration_hashes_password_and_rotates_into_authenticated_session(self):
        self.csrf_token("/register")
        response = self.register()
        self.assertEqual(response.status_code, 302)
        self.assertIn("HttpOnly", response.headers["Set-Cookie"])
        self.assertIn("SameSite=Lax", response.headers["Set-Cookie"])

        with sqlite3.connect(self.database_path) as db:
            password_hash = db.execute(
                "SELECT password_hash FROM users WHERE username = ?", ("alice",)
            ).fetchone()[0]
            session_count = db.execute(
                "SELECT COUNT(*) FROM sessions WHERE user_id IS NOT NULL"
            ).fetchone()[0]

        self.assertTrue(password_hash.startswith("$argon2id$"))
        self.assertNotEqual(password_hash, "correct-horse-battery")
        self.assertEqual(session_count, 1)
        dashboard = self.client.get("/")
        self.assertIn(b"Welcome, <strong>alice</strong>", dashboard.data)

    def test_registration_rejects_short_password_and_password_mismatch(self):
        token = self.csrf_token("/register")
        response = self.client.post(
            "/register",
            data={
                "csrf_token": token,
                "username": "bob",
                "password": "short",
                "password_confirmation": "different",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Choose a password between 12 and 128 characters", response.data)

    def test_login_uses_exact_username_match_and_logout_revokes_session(self):
        self.register()
        self.client.post("/logout", data={"csrf_token": self.csrf_token("/")})
        token = self.csrf_token("/login")
        rejected = self.client.post(
            "/login",
            data={
                "csrf_token": token,
                "username": "' OR 1=1 --",
                "password": "correct-horse-battery",
            },
        )
        self.assertEqual(rejected.status_code, 200)
        self.assertIn(b"Username or password is incorrect.", rejected.data)

        token = self.csrf_token("/login")
        logged_in = self.client.post(
            "/login",
            data={
                "csrf_token": token,
                "username": "ALICE",
                "password": "correct-horse-battery",
            },
        )
        self.assertEqual(logged_in.status_code, 302)
        self.assertIn("Set-Cookie", logged_in.headers)

        token = self.csrf_token("/")
        logged_out = self.client.post("/logout", data={"csrf_token": token})
        self.assertEqual(logged_out.status_code, 302)
        self.assertIn("Max-Age=0", logged_out.headers["Set-Cookie"])
        self.assertNotIn("You’re signed in".encode("utf-8"), self.client.get("/").data)

    def test_post_without_valid_csrf_token_is_rejected(self):
        response = self.client.post(
            "/register",
            data={
                "username": "mallory",
                "password": "correct-horse-battery",
                "password_confirmation": "correct-horse-battery",
            },
        )
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
