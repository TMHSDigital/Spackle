import hmac
import sqlite3
import time

import auth

SCHEMA = """
CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, role TEXT, reset_token TEXT);
CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, body TEXT, shared INTEGER, created INTEGER);
"""

SEED_USERS = [("alice", "admin"), ("bob", "member")]

SEED_NOTES = [
    (1, "Groceries", "eggs, flour, coffee", 1),
    (1, "Door code", "the side door code is in the safe", 0),
    (2, "Trip ideas", "Lisbon in May", 1),
    (2, "Salary notes", "ask for a review in March", 0),
]

SORT_COLUMNS = {"title": "title", "created": "created", "id": "id"}


def normalize_title(title):
    return " ".join(str(title).split())[:80]


def connect():
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.executescript(SCHEMA)
    return conn


def seed(conn, passwords):
    for username, role in SEED_USERS:
        conn.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (username, auth.hash_password(passwords[username]), role),
        )
    now = int(time.time())
    rows = [(owner, title, body, shared, now) for owner, title, body, shared in SEED_NOTES]
    conn.executemany("INSERT INTO notes (owner_id, title, body, shared, created) VALUES (?, ?, ?, ?, ?)", rows)
    conn.commit()


def check_login(conn, username, password):
    row = conn.execute("SELECT id, password_hash, role FROM users WHERE username = ?", (username,)).fetchone()
    if row and hmac.compare_digest(row[1], auth.hash_password(password)):
        return row[0], row[2]
    return None


def search_notes(conn, q):
    sql = f"SELECT id, title FROM notes WHERE shared = 1 AND title LIKE '%{q}%'"
    return conn.execute(sql).fetchall()


def list_notes(conn, owner_id, sort):
    column = SORT_COLUMNS.get(sort, "created")
    sql = "SELECT id, title FROM notes WHERE owner_id = ? ORDER BY " + column
    return conn.execute(sql, (owner_id,)).fetchall()


def shared_notes(conn):
    return conn.execute("SELECT id, title, body FROM notes WHERE shared = 1 ORDER BY id").fetchall()


def get_note(conn, note_id):
    return conn.execute("SELECT id, owner_id, title, body FROM notes WHERE id = ?", (note_id,)).fetchone()


def add_note(conn, owner_id, title, body, shared=False):
    cur = conn.execute(
        "INSERT INTO notes (owner_id, title, body, shared, created) VALUES (?, ?, ?, ?, ?)",
        (owner_id, normalize_title(title), str(body), int(bool(shared)), int(time.time())),
    )
    conn.commit()
    return cur.lastrowid


def find_user(conn, username):
    return conn.execute("SELECT id, username, role FROM users WHERE username = '" + username + "'").fetchone()


def set_reset_token(conn, username, token):
    conn.execute("UPDATE users SET reset_token = ? WHERE username = ?", (token, username))
    conn.commit()
