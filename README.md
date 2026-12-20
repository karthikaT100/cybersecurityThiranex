# Secure Login System

A small Flask login app with local SQLite storage, Argon2id password hashing,
CSRF-protected forms, parameterized SQL queries, and revocable server-side
sessions.

## Run locally

From this directory in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000>, create an account, and sign in. The SQLite
database is created under `instance\secure_login.sqlite3`. Set `DATABASE_PATH`
to use a different location.

For HTTPS deployments, set `COOKIE_SECURE=true` so the session cookie is only
sent over HTTPS. The cookie is also HttpOnly and SameSite=Lax. Keep the
application behind HTTPS and a production WSGI server; the built-in Flask
development server is for local use only.

## Security behavior

- Passwords must be 12–128 characters and are hashed with Argon2id.
- Usernames are normalized and validated; password values are never logged.
- Database reads and writes use SQLite placeholders rather than SQL string
  interpolation.
- Session identifiers are generated randomly, stored only as SHA-256 digests,
  expire after 12 hours, and are rotated when a user registers or signs in.
- Logout removes the server-side session and expires the browser cookie.
- Mutating forms require a per-session CSRF token.

Optional two-factor authentication is not enabled. Before using this example
for a public service, add operational controls such as login rate limiting,
account recovery, monitoring, and an independently reviewed deployment setup.

## Tests

```powershell
python -m unittest discover -s tests -v
```
