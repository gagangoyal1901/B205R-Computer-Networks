"""SQLite persistence. Each operation owns its connection; SQL is parameterized."""
import sqlite3
import hashlib
import hmac
import secrets
import re
from pathlib import Path
from contextlib import contextmanager
from datetime import datetime, timezone

ITERATIONS = 600_000

def valid_user(name):
    return isinstance(name, str) and bool(re.fullmatch(r"[A-Za-z0-9_]{3,24}", name))

def stamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

class Database:
    def __init__(self, path):
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, salt BLOB NOT NULL, digest BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS contacts(owner TEXT REFERENCES users(name), peer TEXT REFERENCES users(name), PRIMARY KEY(owner,peer));
            CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, sender TEXT REFERENCES users(name), recipient TEXT REFERENCES users(name), body TEXT NOT NULL, created TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS conversation ON messages(sender, recipient, id);
            """)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.execute("PRAGMA foreign_keys=ON")
        try:
            with db:
                yield db
        finally:
            db.close()

    def register(self, name, password):
        if not valid_user(name) or not isinstance(password, str) or not 8 <= len(password) <= 128:
            raise ValueError("Username: 3–24 letters/digits/_; password: 8–128 characters")
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
        with self.connect() as db:
            try:
                db.execute("INSERT INTO users VALUES(?,?,?)", (name,salt,digest))
            except sqlite3.IntegrityError as exc:
                raise ValueError("Username already exists") from exc

    def authenticate(self, name, password):
        if not valid_user(name) or not isinstance(password,str) or not 8 <= len(password) <= 128:
            return False
        with self.connect() as db:
            row = db.execute("SELECT salt,digest FROM users WHERE name=?", (name,)).fetchone()
        salt, expected = row or (b"\x00"*16, b"\x00"*32)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
        return row is not None and hmac.compare_digest(actual, expected)

    def exists(self, name):
        with self.connect() as db:
            return db.execute("SELECT 1 FROM users WHERE name=?", (name,)).fetchone() is not None

    def contact(self, owner, peer, add):
        if owner == peer or not self.exists(peer):
            raise ValueError("Choose another registered user")
        with self.connect() as db:
            if add:
                db.execute("INSERT OR IGNORE INTO contacts VALUES(?,?)", (owner, peer))
            else:
                db.execute("DELETE FROM contacts WHERE owner=? AND peer=?", (owner, peer))

    def contacts(self, owner):
        with self.connect() as db:
            return [r[0] for r in db.execute("SELECT peer FROM contacts WHERE owner=? ORDER BY peer",(owner,))]

    def store(self, sender, recipient, body):
        created = stamp()
        with self.connect() as db:
            cur = db.execute("INSERT INTO messages(sender,recipient,body,created) VALUES(?,?,?,?)",(sender,recipient,body,created))
            return {"id":cur.lastrowid,"sender":sender,"recipient":recipient,"text":body,"created":created}

    def history(self, owner, peer):
        with self.connect() as db:
            rows = db.execute("SELECT id,sender,recipient,body,created FROM messages WHERE (sender=? AND recipient=?) OR (sender=? AND recipient=?) ORDER BY id DESC LIMIT 100",(owner,peer,peer,owner)).fetchall()
        return [dict(zip(("id","sender","recipient","text","created"),r)) for r in reversed(rows)]
