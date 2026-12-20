import sqlite3

_conn = sqlite3.connect(":memory:", check_same_thread=False)
_conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, display_name TEXT)")
_conn.execute("CREATE TABLE logins (user_name TEXT, at TEXT)")


def conn():
    return _conn
