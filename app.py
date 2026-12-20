import hashlib
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from flask import (
    Flask,
    abort,
    current_app,
    g,
    redirect,
    render_template,
    request,
    url_for,
)


USERNAME_PATTERN = re.compile(r"^[a-z0-9_]{3,32}$")
PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128
SESSION_COOKIE_NAME = "secure_login_session"
SESSION_TTL_SECONDS = 12 * 60 * 60

def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_mapping(
        DATABASE=os.environ.get(
            "DATABASE_PATH", str(Path(app.instance_path) / "secure_login.sqlite3")
        ),
        PASSWORD_HASHER=PasswordHasher(),
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "").lower()
        in {"1", "true", "yes"},
        SESSION_TTL_SECONDS=SESSION_TTL_SECONDS,
    )
    if test_config:
        app.config.update(test_config)

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    with app.app_context():
        init_db()

    @app.before_request
    def load_session() -> None:
        g.session = None
        g.user = None
        g.session_token_hash = None

        token = request.cookies.get(SESSION_COOKIE_NAME)
        if not token:
            return

        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        row = get_db().execute(
            """
            SELECT s.token_hash, s.csrf_token, s.expires_at,
                   u.id AS user_id, u.username
            FROM sessions AS s
            LEFT JOIN users AS u ON u.id = s.user_id
            WHERE s.token_hash = ? AND s.expires_at > ?
            """,
            (token_hash, int(time.time())),
        ).fetchone()
        if row is None:
            return

        g.session = row
        g.session_token_hash = token_hash
        if row["user_id"] is not None:
            g.user = {"id": row["user_id"], "username": row["username"]}

    @app.after_request
    def update_session_cookie(response):
        token = getattr(g, "new_session_token", None)
        if token:
            response.set_cookie(
                SESSION_COOKIE_NAME,
                token,
                max_age=app.config["SESSION_TTL_SECONDS"],
                httponly=True,
                secure=app.config["SESSION_COOKIE_SECURE"],
                samesite="Lax",
                path="/",
            )
        elif getattr(g, "clear_session_cookie", False):
            response.delete_cookie(
                SESSION_COOKIE_NAME,
                httponly=True,
                secure=app.config["SESSION_COOKIE_SECURE"],
                samesite="Lax",
                path="/",
            )
        return response

    @app.get("/")
    def index():
        if g.user:
            return render_template("dashboard.html", username=g.user["username"])
        return render_template("login.html", csrf_token=ensure_session()["csrf_token"])

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            if g.user:
                return redirect(url_for("index"))
            return render_template(
                "login.html", csrf_token=ensure_session()["csrf_token"]
            )

        require_csrf()
        username = normalize_username(request.form.get("username", ""))
        password = request.form.get("password", "")
        user = None
        if USERNAME_PATTERN.fullmatch(username):
            user = get_db().execute(
                "SELECT id, username, password_hash FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        if user is None or not verify_password(user["password_hash"], password):
            return render_template(
                "login.html",
                csrf_token=g.session["csrf_token"],
                error="Username or password is incorrect.",
                username=username,
            )

        start_session(user["id"])
        return redirect(url_for("index"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "GET":
            if g.user:
                return redirect(url_for("index"))
            return render_template(
                "register.html", csrf_token=ensure_session()["csrf_token"]
            )

        require_csrf()
        username = normalize_username(request.form.get("username", ""))
        password = request.form.get("password", "")
        confirmation = request.form.get("password_confirmation", "")

        if not USERNAME_PATTERN.fullmatch(username):
            error = "Use 3–32 letters, numbers, or underscores for your username."
        elif not PASSWORD_MIN_LENGTH <= len(password) <= PASSWORD_MAX_LENGTH:
            error = (
                f"Choose a password between {PASSWORD_MIN_LENGTH} and "
                f"{PASSWORD_MAX_LENGTH} characters."
            )
        elif password != confirmation:
            error = "The password confirmation does not match."
        else:
            try:
                cursor = get_db().execute(
                    "INSERT INTO users (username, password_hash, created_at) "
                    "VALUES (?, ?, ?)",
                    (
                        username,
                        app.config["PASSWORD_HASHER"].hash(password),
                        int(time.time()),
                    ),
                )
                get_db().commit()
            except sqlite3.IntegrityError:
                return render_template(
                    "register.html",
                    csrf_token=g.session["csrf_token"],
                    error="That username is already registered.",
                    username=username,
                )

            start_session(cursor.lastrowid)
            return redirect(url_for("index"))

        return render_template(
            "register.html",
            csrf_token=g.session["csrf_token"],
            error=error,
            username=username,
        )

    @app.post("/logout")
    def logout():
        require_csrf()
        if g.session_token_hash:
            get_db().execute(
                "DELETE FROM sessions WHERE token_hash = ?",
                (g.session_token_hash,),
            )
            get_db().commit()
        g.clear_session_cookie = True
        return redirect(url_for("login"))

    @app.teardown_appcontext
    def close_db(_error: BaseException | None) -> None:
        db = g.pop("db", None)
        if db is not None:
            db.close()

    return app


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        db = sqlite3.connect(current_app.config["DATABASE"])
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        g.db = db
    return g.db


def init_db() -> None:
    get_db().executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            csrf_token TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON sessions(expires_at);
        """
    )
    get_db().commit()


def normalize_username(username: str) -> str:
    return username.strip().lower()


def ensure_session() -> Any:
    if g.session is not None:
        return g.session
    start_session(None)
    return g.session


def start_session(user_id: int | None) -> None:
    db = get_db()
    if g.session_token_hash:
        db.execute(
            "DELETE FROM sessions WHERE token_hash = ?",
            (g.session_token_hash,),
        )

    now = int(time.time())
    db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    csrf_token = secrets.token_urlsafe(32)
    db.execute(
        """
        INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            token_hash,
            user_id,
            csrf_token,
            now + current_app.config["SESSION_TTL_SECONDS"],
            now,
        ),
    )
    db.commit()

    g.session = {
        "token_hash": token_hash,
        "csrf_token": csrf_token,
        "expires_at": now + current_app.config["SESSION_TTL_SECONDS"],
    }
    g.session_token_hash = token_hash
    g.user = None
    if user_id is not None:
        user = db.execute(
            "SELECT id, username FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        g.user = {"id": user["id"], "username": user["username"]}
    g.new_session_token = token


def require_csrf() -> None:
    supplied_token = request.form.get("csrf_token", "")
    if (
        g.session is None
        or not supplied_token
        or not secrets.compare_digest(supplied_token, g.session["csrf_token"])
    ):
        abort(400, description="Your form session expired. Reload the page and retry.")


def verify_password(encoded_hash: str, password: str) -> bool:
    try:
        return current_app.config["PASSWORD_HASHER"].verify(encoded_hash, password)
    except VerificationError:
        return False


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
